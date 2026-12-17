//! `lpm catalog migrate`: hoist repeated registry dependencies across workspace
//! manifests into root `package.json > catalogs` with format-preserving edits,
//! transactional rollback, and resolution-neutral lockfile snapshot updates.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Component, Path, PathBuf};

use clap::{Args, ValueEnum};
use lpm_common::{
    CONFIG_FILE_SIZE_CAP_BYTES, JsonDocument, LpmError, ProjectLockDirectory, ProjectLockKind,
    read_text_file_capped_nofollow, with_project_exclusive_lock,
};
use lpm_semver::{CompactRange, Version};
use serde::Serialize;

use crate::manifest_tx::ManifestTransaction;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum CatalogWriteTarget {
    #[value(name = "package.json")]
    PackageJson,
}

#[derive(Clone, Debug, Args)]
pub struct CatalogMigrateArgs {
    /// Preview migration changes without modifying any files.
    #[arg(long)]
    pub dry_run: bool,
    /// Check whether any dependencies are eligible for migration without modifying files; exits non-zero when changes are needed.
    #[arg(long)]
    pub check: bool,
    /// Minimum distinct workspaces declaring a dependency before migrating it.
    #[arg(long, default_value_t = 2, value_name = "N")]
    pub min_workspaces: usize,
    /// Target catalog name (defaults to `default`, referenced as `catalog:`).
    #[arg(long, default_value = "default", value_name = "NAME")]
    pub catalog: String,
    /// Unify conflicting non-prerelease semver ranges across workspaces on the highest range instead of skipping.
    #[arg(long, conflicts_with = "skip_conflicts")]
    pub allow_conflict_latest: bool,
    /// Skip dependencies that have differing specifiers across workspaces (default).
    #[arg(long, conflicts_with = "allow_conflict_latest")]
    pub skip_conflicts: bool,
    /// Include `peerDependencies` when scanning for shared dependencies (excluded by default; never narrowed by `--allow-conflict-latest`).
    #[arg(long)]
    pub include_peer: bool,
    /// Explicitly select where to write catalog definitions (`package.json`) when `pnpm-workspace.yaml` already defines catalogs.
    #[arg(long, value_enum, value_name = "TARGET")]
    pub to: Option<CatalogWriteTarget>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum DepSection {
    Dependencies,
    DevDependencies,
    OptionalDependencies,
    PeerDependencies,
}

impl DepSection {
    fn json_key(self) -> &'static str {
        match self {
            Self::Dependencies => "dependencies",
            Self::DevDependencies => "devDependencies",
            Self::OptionalDependencies => "optionalDependencies",
            Self::PeerDependencies => "peerDependencies",
        }
    }
}

#[derive(Debug, Clone)]
struct WorkspaceTarget<'a> {
    importer: String,
    rel_manifest_path: String,
    abs_manifest_path: PathBuf,
    package: &'a lpm_workspace::PackageJson,
}

#[derive(Debug, Clone)]
struct Occurrence {
    importer: String,
    section: DepSection,
    specifier: String,
}

#[derive(Debug, Default)]
struct PackageScan {
    raw_occurrences: Vec<Occurrence>,
    peer_occurrences: Vec<Occurrence>,
    distinct_raw_workspaces: BTreeSet<String>,
    distinct_peer_workspaces: BTreeSet<String>,
    existing_catalog_workspaces: BTreeSet<String>,
    distinct_specifiers: BTreeMap<String, BTreeSet<String>>,
    peer_specifiers: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Debug, Serialize)]
struct MigratedCatalogEntry {
    package: String,
    specifier: String,
    catalog: String,
    reference: String,
    workspaces: Vec<String>,
    occurrences: usize,
    conflict_resolved: bool,
    previous_specifiers: Vec<String>,
}

#[derive(Debug, Serialize)]
struct CatalogConflictReport {
    package: String,
    reason: &'static str,
    specifiers: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Serialize)]
struct CatalogMigrateEnvelope {
    success: bool,
    mode: &'static str,
    catalog: String,
    reference: String,
    min_workspaces: usize,
    resolution_neutral: bool,
    lockfile_updated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    lockfile_skipped_reason: Option<&'static str>,
    changed: bool,
    migrated_count: usize,
    rewritten_occurrences: usize,
    conflict_count: usize,
    skipped_count: usize,
    migrated: Vec<MigratedCatalogEntry>,
    conflicts: Vec<CatalogConflictReport>,
    files_modified: Vec<String>,
}

enum LockfilePlan {
    NoLockfile,
    WouldUpdate,
    Update {
        original_bytes: Vec<u8>,
        updated_toml: String,
    },
    Skipped(&'static str),
}

pub(super) fn run_migrate(
    cwd: &Path,
    args: CatalogMigrateArgs,
    json_output: bool,
) -> Result<(), LpmError> {
    if args.min_workspaces == 0 {
        return Err(LpmError::Config(
            "`--min-workspaces` must be at least 1".to_string(),
        ));
    }

    let target_catalog = normalize_and_validate_catalog_name(&args.catalog)?;
    let catalog_ref = catalog_reference_string(&target_catalog);

    let apply_writes = !args.dry_run && !args.check;
    if apply_writes {
        let workspace_root = lpm_workspace::find_workspace_root(cwd)
            .map_err(|error| LpmError::Workspace(format!("failed to discover workspace: {error}")))?
            .ok_or_else(|| {
                LpmError::Workspace(
                    "`lpm catalog migrate` requires a workspace (no `workspaces` field in package.json or `pnpm-workspace.yaml` found)".to_string(),
                )
            })?;
        let canonical_root =
            std::fs::canonicalize(&workspace_root).unwrap_or_else(|_| workspace_root.clone());
        let project_directory =
            cap_std::fs::Dir::open_ambient_dir(&canonical_root, cap_std::ambient_authority())
                .map_err(|error| {
                    LpmError::Workspace(format!(
                        "failed to open workspace root {}: {error}",
                        canonical_root.display()
                    ))
                })?;
        let lock_dir = ProjectLockDirectory::open_or_create(&project_directory, &canonical_root)?;
        with_project_exclusive_lock(lock_dir, ProjectLockKind::Install, || {
            run_migrate_inner(
                &canonical_root,
                &args,
                &target_catalog,
                &catalog_ref,
                json_output,
            )
        })
    } else {
        run_migrate_inner(cwd, &args, &target_catalog, &catalog_ref, json_output)
    }
}

fn run_migrate_inner(
    cwd: &Path,
    args: &CatalogMigrateArgs,
    target_catalog: &str,
    catalog_ref: &str,
    json_output: bool,
) -> Result<(), LpmError> {
    let workspace = lpm_workspace::discover_workspace(cwd)
        .map_err(|error| LpmError::Workspace(format!("failed to discover workspace: {error}")))?
        .ok_or_else(|| {
            LpmError::Workspace(
                "`lpm catalog migrate` requires a workspace (no `workspaces` field in package.json or `pnpm-workspace.yaml` found)".to_string(),
            )
        })?;

    let pnpm_defines_catalogs = lpm_workspace::pnpm_workspace_defines_catalogs(&workspace.root)
        .map_err(|error| {
            LpmError::Workspace(format!("failed to inspect pnpm-workspace.yaml: {error}"))
        })?;
    if pnpm_defines_catalogs && args.to != Some(CatalogWriteTarget::PackageJson) {
        return Err(LpmError::Workspace(
            "catalogs are currently defined in `pnpm-workspace.yaml`; LPM will not rewrite YAML files to avoid stripping comments. Re-run with `--to package.json` to write migrated catalog entries to the root `package.json` instead.".to_string(),
        ));
    }

    let targets = collect_workspace_targets(&workspace)?;
    let workspace_member_names: BTreeSet<&str> = workspace
        .members
        .iter()
        .filter_map(|member| member.package.name.as_deref())
        .collect();
    let existing_target_catalog: HashMap<String, String> = workspace
        .root_package
        .catalogs
        .get(target_catalog)
        .cloned()
        .unwrap_or_default();

    let sections = scan_sections(args.include_peer);
    let mut scans: BTreeMap<String, PackageScan> = BTreeMap::new();
    let mut skipped_non_registry_total = 0usize;

    for target in &targets {
        for &section in &sections {
            for (pkg_name, raw_spec) in section_map(target.package, section) {
                if let Some(referenced_catalog) = catalog_name_from_ref(raw_spec) {
                    if referenced_catalog == target_catalog {
                        let scan = scans.entry(pkg_name.clone()).or_default();
                        scan.existing_catalog_workspaces
                            .insert(target.importer.clone());
                    } else {
                        skipped_non_registry_total += 1;
                    }
                    continue;
                }
                if workspace_member_names.contains(pkg_name.as_str())
                    || !is_migratable_registry_spec(raw_spec)
                {
                    skipped_non_registry_total += 1;
                    continue;
                }
                let scan = scans.entry(pkg_name.clone()).or_default();
                let occ = Occurrence {
                    importer: target.importer.clone(),
                    section,
                    specifier: raw_spec.clone(),
                };
                if section == DepSection::PeerDependencies {
                    scan.distinct_peer_workspaces
                        .insert(target.importer.clone());
                    scan.peer_specifiers
                        .entry(raw_spec.clone())
                        .or_default()
                        .insert(target.importer.clone());
                    scan.peer_occurrences.push(occ);
                } else {
                    scan.distinct_raw_workspaces.insert(target.importer.clone());
                    scan.distinct_specifiers
                        .entry(raw_spec.clone())
                        .or_default()
                        .insert(target.importer.clone());
                    scan.raw_occurrences.push(occ);
                }
            }
        }
    }

    let mut migrated_entries = Vec::new();
    let mut conflicts = Vec::new();
    let mut planned_catalog_writes: BTreeMap<String, String> = BTreeMap::new();
    let mut planned_rewrites: BTreeMap<String, Vec<(DepSection, String, String)>> = BTreeMap::new();
    let mut resolution_neutral = true;
    let mut rewritten_occurrences = 0usize;

    for (pkg_name, scan) in scans {
        if scan.raw_occurrences.is_empty() && scan.peer_occurrences.is_empty() {
            continue;
        }
        let existing_catalog_spec = existing_target_catalog.get(&pkg_name).cloned();

        // Peer dependencies are never narrowed by `--allow-conflict-latest`:
        // - If non-peer occurrences exist, choose the catalog specifier from non-peer
        //   occurrences + existing catalog, and only also rewrite peer occurrences
        //   whose specifier already equals the chosen specifier.
        // - If only peer occurrences exist (with `--include-peer`), only migrate when
        //   every peer occurrence (and existing catalog, if any) shares one exact specifier.
        let (
            chosen_spec,
            conflict_resolved,
            previous_specifiers,
            selected_occurrences,
            selected_workspaces,
        ) = if !scan.raw_occurrences.is_empty() {
            let mut specifier_map = scan.distinct_specifiers.clone();
            if let Some(ref existing_spec) = existing_catalog_spec {
                specifier_map
                    .entry(existing_spec.clone())
                    .or_default()
                    .insert(format!("catalog:{target_catalog}"));
            }

            let mut candidate_workspaces = scan.distinct_raw_workspaces.clone();
            candidate_workspaces.extend(scan.existing_catalog_workspaces.iter().cloned());
            // Matching peer workspaces also count when their specifier matches the single candidate.
            if specifier_map.len() == 1 {
                let only_spec = specifier_map.keys().next().expect("len == 1");
                if let Some(matching_peer_ws) = scan.peer_specifiers.get(only_spec) {
                    candidate_workspaces.extend(matching_peer_ws.iter().cloned());
                }
            }
            if candidate_workspaces.len() < args.min_workspaces {
                continue;
            }

            let (chosen, resolved, prev) = if specifier_map.len() == 1 {
                let only_spec = specifier_map.keys().next().expect("len == 1").clone();
                (only_spec, false, Vec::new())
            } else if args.allow_conflict_latest {
                let distinct_specs: Vec<String> = specifier_map.keys().cloned().collect();
                match select_latest_semver_spec(&distinct_specs) {
                    Some(winner) => {
                        let prev: Vec<String> = distinct_specs
                            .into_iter()
                            .filter(|spec| spec != &winner)
                            .collect();
                        if !prev.is_empty() {
                            resolution_neutral = false;
                        }
                        (winner, true, prev)
                    }
                    None => {
                        conflicts.push(CatalogConflictReport {
                            package: pkg_name,
                            reason: "non_comparable_specifiers",
                            specifiers: redact_conflict_specifiers(specifier_map),
                        });
                        continue;
                    }
                }
            } else {
                let reason = if existing_catalog_spec.is_some() {
                    "existing_catalog_conflict"
                } else {
                    "version_conflict"
                };
                conflicts.push(CatalogConflictReport {
                    package: pkg_name,
                    reason,
                    specifiers: redact_conflict_specifiers(specifier_map),
                });
                continue;
            };

            let mut occs = scan.raw_occurrences;
            let mut ws_set = scan.distinct_raw_workspaces;
            for peer_occ in scan.peer_occurrences {
                if peer_occ.specifier == chosen {
                    ws_set.insert(peer_occ.importer.clone());
                    occs.push(peer_occ);
                }
            }
            (chosen, resolved, prev, occs, ws_set)
        } else {
            let mut peer_spec_map = scan.peer_specifiers.clone();
            if let Some(ref existing_spec) = existing_catalog_spec {
                peer_spec_map
                    .entry(existing_spec.clone())
                    .or_default()
                    .insert(format!("catalog:{target_catalog}"));
            }
            let mut all_ws = scan.distinct_peer_workspaces.clone();
            all_ws.extend(scan.existing_catalog_workspaces.iter().cloned());
            if all_ws.len() < args.min_workspaces {
                continue;
            }
            if peer_spec_map.len() != 1 {
                let reason = if existing_catalog_spec.is_some() {
                    "existing_catalog_conflict"
                } else {
                    "version_conflict"
                };
                conflicts.push(CatalogConflictReport {
                    package: pkg_name,
                    reason,
                    specifiers: redact_conflict_specifiers(peer_spec_map),
                });
                continue;
            }
            let only_spec = peer_spec_map.keys().next().expect("len == 1").clone();
            (
                only_spec,
                false,
                Vec::new(),
                scan.peer_occurrences,
                scan.distinct_peer_workspaces,
            )
        };

        if existing_catalog_spec.as_deref() != Some(chosen_spec.as_str()) {
            planned_catalog_writes.insert(pkg_name.clone(), chosen_spec.clone());
        }

        let occ_count = selected_occurrences.len();
        for occ in selected_occurrences {
            planned_rewrites.entry(occ.importer).or_default().push((
                occ.section,
                pkg_name.clone(),
                occ.specifier,
            ));
            rewritten_occurrences += 1;
        }

        let workspaces: Vec<String> = selected_workspaces.into_iter().collect();
        migrated_entries.push(MigratedCatalogEntry {
            package: pkg_name,
            specifier: chosen_spec,
            catalog: target_catalog.to_string(),
            reference: catalog_ref.to_string(),
            workspaces,
            occurrences: occ_count,
            conflict_resolved,
            previous_specifiers,
        });
    }

    // Validate root `package.json` raw catalogs structure and prepare batched
    // format-preserving edits ONLY for manifests that actually need changes.
    let mut edited_manifests: Vec<(&WorkspaceTarget<'_>, String, String)> = Vec::new();
    for target in &targets {
        let is_root = target.importer == ".";
        let has_catalog_writes = is_root && !planned_catalog_writes.is_empty();
        let rewrites = planned_rewrites.get(&target.importer);
        if !has_catalog_writes && rewrites.is_none() {
            continue;
        }

        let raw_content =
            read_text_file_capped_nofollow(&target.abs_manifest_path, CONFIG_FILE_SIZE_CAP_BYTES)
                .map_err(|error| {
                LpmError::PackageJson(format!(
                    "failed to read {}: {error}",
                    target.abs_manifest_path.display()
                ))
            })?;
        let mut doc = JsonDocument::parse(&raw_content).map_err(|error| {
            LpmError::PackageJson(format!(
                "failed to prepare format-preserving edit for {}: {error}",
                target.abs_manifest_path.display()
            ))
        })?;
        if is_root {
            doc.ensure_unique_keys_at_path(&["catalogs", target_catalog])
                .map_err(|error| {
                    LpmError::PackageJson(format!(
                        "invalid catalogs object in {}: {error}",
                        target.abs_manifest_path.display()
                    ))
                })?;
        }

        let mut owned_paths: Vec<(Vec<&str>, &str)> = Vec::new();
        if has_catalog_writes {
            for (pkg_name, spec) in &planned_catalog_writes {
                owned_paths.push((vec!["catalogs", target_catalog, pkg_name.as_str()], spec));
            }
        }
        if let Some(rewrites) = rewrites {
            for (section, pkg_name, _old_spec) in rewrites {
                owned_paths.push((vec![section.json_key(), pkg_name.as_str()], catalog_ref));
            }
        }
        let batch: Vec<(&[&str], &str)> = owned_paths
            .iter()
            .map(|(path, val)| (path.as_slice(), *val))
            .collect();
        let modified = doc.set_strings_at_paths(&batch).map_err(|error| {
            LpmError::PackageJson(format!(
                "failed to apply catalog edits in {}: {error}",
                target.abs_manifest_path.display()
            ))
        })?;
        if modified {
            let updated_text = doc.into_string();
            if updated_text.len() as u64 > CONFIG_FILE_SIZE_CAP_BYTES {
                return Err(LpmError::PackageJson(format!(
                    "edited manifest {} exceeds the {} byte size limit",
                    target.rel_manifest_path, CONFIG_FILE_SIZE_CAP_BYTES
                )));
            }
            edited_manifests.push((target, raw_content, updated_text));
        }
    }

    // Verify every edited manifest parses cleanly and resolves identically
    // (using the ACTUAL parsed root `package.json > catalogs`!) before touching disk.
    verify_edited_manifests_resolution(
        &workspace,
        &edited_manifests,
        &planned_catalog_writes,
        target_catalog,
        resolution_neutral,
    )?;

    let lock_path = workspace.root.join(lpm_lockfile::LOCKFILE_NAME);
    let serialize_lockfile = !args.dry_run && !args.check;
    let lockfile_plan = if edited_manifests.is_empty() {
        LockfilePlan::NoLockfile
    } else if !resolution_neutral {
        if lock_path.is_file() {
            LockfilePlan::Skipped("non_resolution_neutral")
        } else {
            LockfilePlan::NoLockfile
        }
    } else {
        prepare_lockfile_plan(
            &workspace,
            &targets,
            &lock_path,
            target_catalog,
            catalog_ref,
            &planned_catalog_writes,
            &planned_rewrites,
            serialize_lockfile,
        )
    };

    let mut files_modified: Vec<String> = edited_manifests
        .iter()
        .map(|(target, _, _)| target.rel_manifest_path.clone())
        .collect();
    if matches!(
        lockfile_plan,
        LockfilePlan::WouldUpdate | LockfilePlan::Update { .. }
    ) {
        files_modified.push(lpm_lockfile::LOCKFILE_NAME.to_string());
    }
    files_modified.sort_unstable();

    let changed = !edited_manifests.is_empty();
    let mode = if args.check {
        "check"
    } else if args.dry_run {
        "dry_run"
    } else {
        "apply"
    };

    let lockfile_skipped_reason = match &lockfile_plan {
        LockfilePlan::Skipped(reason) => Some(*reason),
        _ => None,
    };

    let mut lockfile_updated = false;
    if changed && !args.dry_run && !args.check {
        let mut required: Vec<(&Path, &[u8])> = edited_manifests
            .iter()
            .map(|(target, raw_content, _)| {
                (target.abs_manifest_path.as_path(), raw_content.as_bytes())
            })
            .collect();
        if let LockfilePlan::Update { original_bytes, .. } = &lockfile_plan {
            required.push((lock_path.as_path(), original_bytes.as_slice()));
        }

        let mut invalidate_paths: Vec<PathBuf> = vec![
            workspace.root.join(".lpm").join("workspace-sync-noop.json"),
            workspace.root.join(".lpm").join("install-hash"),
        ];
        for (target, _, _) in &edited_manifests {
            if let Some(dir) = target.abs_manifest_path.parent() {
                invalidate_paths.push(dir.join(".lpm").join("install-hash"));
            }
        }
        invalidate_paths.sort();
        invalidate_paths.dedup();
        let invalidate_refs: Vec<&Path> = invalidate_paths.iter().map(PathBuf::as_path).collect();

        let mut tx = ManifestTransaction::snapshot_install_state_if_unchanged(
            &required,
            &[],
            &invalidate_refs,
        )
        .map_err(|error| {
            LpmError::PackageJson(format!(
                "failed to start manifest transaction for catalog migrate: {error}"
            ))
        })?;

        // Arm restore guards with original bytes first so rollback never clobbers
        // files this transaction has not yet written.
        for &(path, orig_bytes) in &required {
            tx.restore_only_if_unchanged(path, orig_bytes)
                .map_err(|error| {
                    LpmError::PackageJson(format!(
                        "failed to guard transaction path {}: {error}",
                        path.display()
                    ))
                })?;
        }

        for (target, _, updated_text) in &edited_manifests {
            tx.restore_only_if_unchanged(&target.abs_manifest_path, updated_text.as_bytes())
                .map_err(|error| {
                    LpmError::PackageJson(format!(
                        "failed to update rollback guard for {}: {error}",
                        target.abs_manifest_path.display()
                    ))
                })?;
            lpm_common::write_file_atomic(&target.abs_manifest_path, updated_text.as_bytes())
                .map_err(|error| {
                    LpmError::PackageJson(format!(
                        "failed to write {}: {error}",
                        target.abs_manifest_path.display()
                    ))
                })?;
        }
        if let LockfilePlan::Update { updated_toml, .. } = &lockfile_plan {
            tx.restore_only_if_unchanged(&lock_path, updated_toml.as_bytes())
                .map_err(|error| {
                    LpmError::Lockfile(format!(
                        "failed to update rollback guard for {}: {error}",
                        lock_path.display()
                    ))
                })?;
            lpm_common::write_file_atomic(&lock_path, updated_toml.as_bytes()).map_err(
                |error| {
                    LpmError::Lockfile(format!("failed to update {}: {error}", lock_path.display()))
                },
            )?;
            lockfile_updated = true;
        }
        tx.verify_guarded_paths().map_err(|error| {
            LpmError::PackageJson(format!(
                "concurrent modification detected during catalog migrate: {error}"
            ))
        })?;
        tx.commit();

        // Explicitly invalidate stale fast-lane caches now that manifests/lockfile changed.
        for path in &invalidate_paths {
            let _ = std::fs::remove_file(path);
        }
    }

    let check_failed = args.check && changed;
    let envelope = CatalogMigrateEnvelope {
        success: !check_failed,
        mode,
        catalog: target_catalog.to_string(),
        reference: catalog_ref.to_string(),
        min_workspaces: args.min_workspaces,
        resolution_neutral,
        lockfile_updated,
        lockfile_skipped_reason,
        changed,
        migrated_count: migrated_entries.len(),
        rewritten_occurrences,
        conflict_count: conflicts.len(),
        skipped_count: skipped_non_registry_total,
        migrated: migrated_entries,
        conflicts,
        files_modified,
    };

    if json_output {
        let json = serde_json::to_string_pretty(&envelope)?;
        println!("{json}");
    } else {
        print_human_report(&envelope);
    }

    if check_failed {
        return Err(LpmError::ExitCode(1));
    }
    Ok(())
}

fn redact_conflict_specifiers(
    raw_map: BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<String, Vec<String>> {
    let mut redacted: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (spec, workspaces) in raw_map {
        let safe_spec = lpm_resolver::spec_without_url_secrets(&spec).into_owned();
        redacted.entry(safe_spec).or_default().extend(workspaces);
    }
    redacted
        .into_iter()
        .map(|(spec, ws)| (spec, ws.into_iter().collect()))
        .collect()
}

fn normalize_and_validate_catalog_name(raw: &str) -> Result<String, LpmError> {
    if raw.trim() != raw {
        return Err(LpmError::Config(format!(
            "invalid catalog name `{raw}`: must not have leading or trailing whitespace"
        )));
    }
    if raw.chars().any(char::is_control) {
        return Err(LpmError::Config(
            "invalid catalog name: must not contain control characters".to_string(),
        ));
    }
    if raw.starts_with("catalog:") {
        return Err(LpmError::Config(format!(
            "invalid catalog name `{raw}`: pass the catalog name without the `catalog:` prefix"
        )));
    }
    if raw.is_empty() || raw == "default" {
        Ok("default".to_string())
    } else {
        Ok(raw.to_string())
    }
}

fn catalog_reference_string(catalog_name: &str) -> String {
    if catalog_name == "default" {
        "catalog:".to_string()
    } else {
        format!("catalog:{catalog_name}")
    }
}

fn catalog_name_from_ref(spec: &str) -> Option<&str> {
    let rest = spec.strip_prefix("catalog:")?;
    if rest.is_empty() {
        Some("default")
    } else {
        Some(rest)
    }
}

fn is_migratable_registry_spec(spec: &str) -> bool {
    let trimmed = spec.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(char::is_control)
        || trimmed.contains(':')
        || trimmed.contains('/')
        || trimmed.contains('\\')
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.ends_with(".tgz") || lower.ends_with(".tar.gz") {
        return false;
    }
    matches!(
        lpm_resolver::Specifier::parse(trimmed),
        Ok(lpm_resolver::Specifier::SemverRange(_))
    )
}

fn select_latest_semver_spec(specs: &[String]) -> Option<String> {
    let mut ranked: Vec<(Version, u8, &String)> = Vec::with_capacity(specs.len());
    for spec in specs {
        let trimmed = spec.trim();
        if trimmed.is_empty()
            || trimmed.contains("||")
            || trimmed.starts_with('<')
            || matches!(trimmed, "*" | "x" | "X")
        {
            return None;
        }
        let req = CompactRange::parse(trimmed).ok()?;
        let min_version = req.min_version()?;
        // Never silently unify workspaces onto a prerelease range.
        if min_version.is_prerelease() {
            return None;
        }
        // Only unify plain caret (`^`), tilde (`~`), or exact non-prerelease ranges.
        let is_plain_simple =
            trimmed.starts_with('^') || trimmed.starts_with('~') || req.exact_version().is_some();
        if !is_plain_simple {
            return None;
        }
        // Reject wildcard / upper-only ranges whose minimum collapses to 0.0.0
        // unless the specifier explicitly names 0.0.0.
        if min_version.major() == 0
            && min_version.minor() == 0
            && min_version.patch() == 0
            && !trimmed.contains("0.0.0")
        {
            return None;
        }
        let kind_rank = if min_version.major() == 0 && min_version.minor() == 0 {
            // For 0.0.x, `~0.0.3` (>=0.0.3 <0.1.0) is wider than `^0.0.3` (=0.0.3).
            if trimmed.starts_with('~') {
                3
            } else if trimmed.starts_with('^') {
                2
            } else if req.exact_version().is_some() {
                1
            } else {
                0
            }
        } else if trimmed.starts_with('^') {
            3
        } else if trimmed.starts_with('~') {
            2
        } else if req.exact_version().is_some() {
            1
        } else {
            0
        };
        ranked.push((min_version, kind_rank, spec));
    }
    ranked.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(b.2)));
    ranked.last().map(|entry| entry.2.clone())
}

fn scan_sections(include_peer: bool) -> Vec<DepSection> {
    let mut sections = vec![
        DepSection::Dependencies,
        DepSection::DevDependencies,
        DepSection::OptionalDependencies,
    ];
    if include_peer {
        sections.push(DepSection::PeerDependencies);
    }
    sections
}

fn section_map(pkg: &lpm_workspace::PackageJson, section: DepSection) -> &HashMap<String, String> {
    match section {
        DepSection::Dependencies => &pkg.dependencies,
        DepSection::DevDependencies => &pkg.dev_dependencies,
        DepSection::OptionalDependencies => &pkg.optional_dependencies,
        DepSection::PeerDependencies => &pkg.peer_dependencies,
    }
}

fn strict_importer_key(root: &Path, target: &Path) -> Result<String, LpmError> {
    let relative = target.strip_prefix(root).map_err(|_| {
        LpmError::Workspace(format!(
            "workspace member '{}' is outside workspace root '{}'",
            target.display(),
            root.display()
        ))
    })?;
    let mut importer = String::new();
    for component in relative.components() {
        match component {
            Component::Normal(part) => {
                let value = part.to_str().ok_or_else(|| {
                    LpmError::Workspace(format!(
                        "workspace member path '{}' is not valid UTF-8",
                        target.display()
                    ))
                })?;
                if !importer.is_empty() {
                    importer.push('/');
                }
                importer.push_str(value);
            }
            Component::CurDir => {}
            _ => {
                return Err(LpmError::Workspace(format!(
                    "workspace member path '{}' contains unsupported path component",
                    target.display()
                )));
            }
        }
    }
    if importer.is_empty() {
        importer.push('.');
    }
    Ok(importer)
}

fn collect_workspace_targets(
    workspace: &lpm_workspace::Workspace,
) -> Result<Vec<WorkspaceTarget<'_>>, LpmError> {
    let mut targets = Vec::with_capacity(workspace.members.len() + 1);
    targets.push(WorkspaceTarget {
        importer: ".".to_string(),
        rel_manifest_path: "package.json".to_string(),
        abs_manifest_path: workspace.root.join("package.json"),
        package: &workspace.root_package,
    });

    let mut seen_importers = BTreeSet::from([".".to_string()]);
    let mut members: Vec<WorkspaceTarget<'_>> = Vec::with_capacity(workspace.members.len());
    for member in &workspace.members {
        let importer = strict_importer_key(&workspace.root, &member.path)?;
        if !seen_importers.insert(importer.clone()) {
            return Err(LpmError::Workspace(format!(
                "duplicate workspace importer path `{importer}`"
            )));
        }
        let rel_manifest_path = format!("{importer}/package.json");
        members.push(WorkspaceTarget {
            importer,
            rel_manifest_path,
            abs_manifest_path: member.path.join("package.json"),
            package: &member.package,
        });
    }
    members.sort_by(|a, b| a.importer.cmp(&b.importer));
    targets.extend(members);
    Ok(targets)
}

fn verify_edited_manifests_resolution(
    workspace: &lpm_workspace::Workspace,
    edited: &[(&WorkspaceTarget<'_>, String, String)],
    planned_catalog_writes: &BTreeMap<String, String>,
    target_catalog: &str,
    resolution_neutral: bool,
) -> Result<(), LpmError> {
    // Parse edited root package.json first so post_catalogs comes from the ACTUAL
    // serialized root JSON (overlayed onto pnpm-workspace.yaml fallbacks), not an
    // in-memory synthesis.
    let mut post_catalogs = workspace.root_package.catalogs.clone();
    if let Some((root_target, _, updated_root_text)) =
        edited.iter().find(|(target, _, _)| target.importer == ".")
    {
        let parsed_root: lpm_workspace::PackageJson = serde_json::from_str(
            lpm_common::strip_utf8_bom_str(updated_root_text),
        )
        .map_err(|error| {
            LpmError::PackageJson(format!(
                "post-migration validation failed to parse {}: {error}",
                root_target.rel_manifest_path
            ))
        })?;
        let parsed_target_cat = parsed_root.catalogs.get(target_catalog);
        for (pkg, expected_spec) in planned_catalog_writes {
            if parsed_target_cat.and_then(|m| m.get(pkg)) != Some(expected_spec) {
                return Err(LpmError::Workspace(format!(
                    "aborting catalog migration: written root catalog entry `{target_catalog}.{pkg}` did not match expected specifier"
                )));
            }
        }
        for (cat_name, entries) in parsed_root.catalogs {
            post_catalogs.entry(cat_name).or_default().extend(entries);
        }
    }

    for (target, _, updated_text) in edited {
        let post_pkg: lpm_workspace::PackageJson = serde_json::from_str(
            lpm_common::strip_utf8_bom_str(updated_text),
        )
        .map_err(|error| {
            LpmError::PackageJson(format!(
                "post-migration validation failed to parse {}: {error}",
                target.rel_manifest_path
            ))
        })?;

        if !resolution_neutral {
            continue;
        }

        for section in [
            DepSection::Dependencies,
            DepSection::DevDependencies,
            DepSection::OptionalDependencies,
            DepSection::PeerDependencies,
        ] {
            let pre_section = section_map(target.package, section);
            let post_section = section_map(&post_pkg, section);
            if pre_section == post_section {
                continue;
            }
            let mut pre_resolved = pre_section.clone();
            lpm_workspace::resolve_catalog_protocol(
                &mut pre_resolved,
                &workspace.root_package.catalogs,
            )
            .map_err(|error| {
                LpmError::Workspace(format!(
                    "pre-migration catalog resolution check failed in {} (`{}`): {error}",
                    target.rel_manifest_path,
                    section.json_key(),
                ))
            })?;

            let mut post_resolved = post_section.clone();
            lpm_workspace::resolve_catalog_protocol(&mut post_resolved, &post_catalogs).map_err(
                |error| {
                    LpmError::Workspace(format!(
                        "post-migration catalog resolution check failed in {} (`{}`): {error}",
                        target.rel_manifest_path,
                        section.json_key(),
                    ))
                },
            )?;

            if pre_resolved != post_resolved {
                return Err(LpmError::Workspace(format!(
                    "aborting catalog migration: resolved `{}` in {} changed unexpectedly",
                    section.json_key(),
                    target.rel_manifest_path
                )));
            }
        }
    }

    Ok(())
}

/// Winning non-peer dependency section for `pkg_name` matching LPM's install
/// precedence (`optionalDependencies` > `dependencies` > `devDependencies`).
fn winning_install_section(pkg: &lpm_workspace::PackageJson, pkg_name: &str) -> Option<DepSection> {
    if pkg.optional_dependencies.contains_key(pkg_name) {
        Some(DepSection::OptionalDependencies)
    } else if pkg.dependencies.contains_key(pkg_name) {
        Some(DepSection::Dependencies)
    } else if pkg.dev_dependencies.contains_key(pkg_name) {
        Some(DepSection::DevDependencies)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn prepare_lockfile_plan(
    workspace: &lpm_workspace::Workspace,
    targets: &[WorkspaceTarget<'_>],
    lock_path: &Path,
    target_catalog: &str,
    catalog_ref: &str,
    planned_catalog_writes: &BTreeMap<String, String>,
    planned_rewrites: &BTreeMap<String, Vec<(DepSection, String, String)>>,
    serialize: bool,
) -> LockfilePlan {
    let raw_lock =
        match read_text_file_capped_nofollow(lock_path, lpm_lockfile::TOML_LOCKFILE_SIZE_CAP_BYTES)
        {
            Ok(content) => content,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => return LockfilePlan::NoLockfile,
            Err(_) => return LockfilePlan::Skipped("lockfile_unreadable"),
        };

    let Ok(mut lockfile) = lpm_lockfile::Lockfile::from_toml(&raw_lock) else {
        return LockfilePlan::Skipped("lockfile_parse_error");
    };

    let pre_root_catalogs: BTreeMap<String, BTreeMap<String, String>> = workspace
        .root_package
        .catalogs
        .iter()
        .map(|(cat, entries)| {
            (
                cat.clone(),
                entries
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            )
        })
        .collect();

    let target_by_importer: HashMap<&str, &lpm_workspace::PackageJson> = targets
        .iter()
        .map(|t| (t.importer.as_str(), t.package))
        .collect();

    if lockfile.has_workspace_projections() {
        // 1. Verify existing lockfile catalogs match pre-migration catalogs across all importers.
        for snapshot in lockfile.importers.values() {
            if snapshot.catalogs != pre_root_catalogs {
                return LockfilePlan::Skipped("stale_catalogs");
            }
        }

        // 2. Verify rewritten occurrences match pre-migration lockfile state,
        //    required winning deps have locked root resolutions, and all importers
        //    agree on the locked version for each migrated catalog package.
        let mut agreed_versions: HashMap<&str, String> = HashMap::new();
        for (importer_key, snapshot) in &lockfile.importers {
            if let Some(existing_cat) = snapshot.catalog_resolutions.get(target_catalog) {
                for (pkg_name, entry) in existing_cat {
                    if let Some(prev_ver) = agreed_versions.get(pkg_name.as_str()) {
                        if prev_ver != &entry.version {
                            return LockfilePlan::Skipped("divergent_locked_versions");
                        }
                    } else {
                        agreed_versions.insert(pkg_name.as_str(), entry.version.clone());
                    }
                }
            }
            let Some(rewrites) = planned_rewrites.get(importer_key) else {
                continue;
            };
            let Some(pkg) = target_by_importer.get(importer_key.as_str()) else {
                return LockfilePlan::Skipped("stale_importers");
            };
            for (section, pkg_name, old_spec) in rewrites {
                let locked_map = match section {
                    DepSection::Dependencies => &snapshot.dependencies,
                    DepSection::DevDependencies => &snapshot.dev_dependencies,
                    DepSection::OptionalDependencies => &snapshot.optional_dependencies,
                    DepSection::PeerDependencies => &snapshot.peer_dependencies,
                };
                if locked_map.get(pkg_name).map(String::as_str) != Some(old_spec.as_str()) {
                    return LockfilePlan::Skipped("stale_importers");
                }
                if winning_install_section(pkg, pkg_name) != Some(*section) {
                    continue;
                }
                let is_optional = matches!(section, DepSection::OptionalDependencies);
                let resolved_root = snapshot
                    .root_resolutions
                    .get(pkg_name)
                    .filter(|_| !snapshot.ambient_peer_installs.contains(pkg_name));
                match resolved_root {
                    Some(root_res) => {
                        if let Some(prev_ver) = agreed_versions.get(pkg_name.as_str()) {
                            if prev_ver != &root_res.version {
                                return LockfilePlan::Skipped("divergent_locked_versions");
                            }
                        } else {
                            agreed_versions.insert(pkg_name.as_str(), root_res.version.clone());
                        }
                    }
                    None if is_optional => {}
                    None => return LockfilePlan::Skipped("missing_root_resolution"),
                }
            }
        }
        // Also ensure every rewritten importer exists in the lockfile.
        for importer_key in planned_rewrites.keys() {
            if !lockfile.importers.contains_key(importer_key) {
                return LockfilePlan::Skipped("stale_importers");
            }
        }

        if !serialize {
            return LockfilePlan::WouldUpdate;
        }

        let mut changed = false;
        for (importer_key, snapshot) in &mut lockfile.importers {
            if !planned_catalog_writes.is_empty() {
                let cat_map = snapshot
                    .catalogs
                    .entry(target_catalog.to_string())
                    .or_default();
                for (pkg, spec) in planned_catalog_writes {
                    if cat_map.get(pkg) != Some(spec) {
                        cat_map.insert(pkg.clone(), spec.clone());
                        changed = true;
                    }
                }
            }
            let Some(rewrites) = planned_rewrites.get(importer_key) else {
                continue;
            };
            let pkg = target_by_importer[importer_key.as_str()];
            for (section, pkg_name, old_spec) in rewrites {
                let target_map = match section {
                    DepSection::Dependencies => &mut snapshot.dependencies,
                    DepSection::DevDependencies => &mut snapshot.dev_dependencies,
                    DepSection::OptionalDependencies => &mut snapshot.optional_dependencies,
                    DepSection::PeerDependencies => &mut snapshot.peer_dependencies,
                };
                if target_map.get(pkg_name).map(String::as_str) != Some(catalog_ref) {
                    target_map.insert(pkg_name.clone(), catalog_ref.to_string());
                    changed = true;
                }
                if winning_install_section(pkg, pkg_name) == Some(*section)
                    && let Some(root_res) = snapshot.root_resolutions.get(pkg_name)
                    && !snapshot.ambient_peer_installs.contains(pkg_name)
                {
                    let entry = lpm_lockfile::CatalogSnapshotEntry {
                        specifier: old_spec.clone(),
                        version: root_res.version.clone(),
                        reference: catalog_ref.to_string(),
                    };
                    let cat_entries = snapshot
                        .catalog_resolutions
                        .entry(target_catalog.to_string())
                        .or_default();
                    if cat_entries.get(pkg_name) != Some(&entry) {
                        cat_entries.insert(pkg_name.clone(), entry);
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            return LockfilePlan::NoLockfile;
        }
    } else {
        let Some(snapshot) = lockfile.importers.get_mut(".") else {
            return LockfilePlan::Skipped("stale_importers");
        };
        if planned_rewrites.keys().any(|key| key != ".") {
            return LockfilePlan::Skipped("stale_importers");
        }
        if snapshot.catalogs != pre_root_catalogs {
            return LockfilePlan::Skipped("stale_catalogs");
        }
        let Some(root_pkg) = target_by_importer.get(".") else {
            return LockfilePlan::Skipped("stale_importers");
        };
        if let Some(rewrites) = planned_rewrites.get(".") {
            for (section, pkg_name, old_spec) in rewrites {
                let locked_map = match section {
                    DepSection::Dependencies => &snapshot.dependencies,
                    DepSection::DevDependencies => &snapshot.dev_dependencies,
                    DepSection::OptionalDependencies => &snapshot.optional_dependencies,
                    DepSection::PeerDependencies => &snapshot.peer_dependencies,
                };
                if locked_map.get(pkg_name).map(String::as_str) != Some(old_spec.as_str()) {
                    return LockfilePlan::Skipped("stale_importers");
                }
                if winning_install_section(root_pkg, pkg_name) == Some(*section)
                    && !matches!(section, DepSection::OptionalDependencies)
                    && (!lockfile.root_resolutions.contains_key(pkg_name)
                        || lockfile.ambient_peer_installs.contains(pkg_name))
                {
                    return LockfilePlan::Skipped("missing_root_resolution");
                }
            }
        }

        if !serialize {
            return LockfilePlan::WouldUpdate;
        }

        let mut changed = false;
        if !planned_catalog_writes.is_empty() {
            let cat_map = snapshot
                .catalogs
                .entry(target_catalog.to_string())
                .or_default();
            for (pkg, spec) in planned_catalog_writes {
                if cat_map.get(pkg) != Some(spec) {
                    cat_map.insert(pkg.clone(), spec.clone());
                    changed = true;
                }
            }
        }
        if let Some(rewrites) = planned_rewrites.get(".") {
            for (section, pkg_name, old_spec) in rewrites {
                let target_map = match section {
                    DepSection::Dependencies => &mut snapshot.dependencies,
                    DepSection::DevDependencies => &mut snapshot.dev_dependencies,
                    DepSection::OptionalDependencies => &mut snapshot.optional_dependencies,
                    DepSection::PeerDependencies => &mut snapshot.peer_dependencies,
                };
                if target_map.get(pkg_name).map(String::as_str) != Some(catalog_ref) {
                    target_map.insert(pkg_name.clone(), catalog_ref.to_string());
                    changed = true;
                }
                if winning_install_section(root_pkg, pkg_name) == Some(*section)
                    && let Some(root_res) = lockfile.root_resolutions.get(pkg_name)
                    && !lockfile.ambient_peer_installs.contains(pkg_name)
                {
                    let entry = lpm_lockfile::CatalogSnapshotEntry {
                        specifier: old_spec.clone(),
                        version: root_res.version.clone(),
                        reference: catalog_ref.to_string(),
                    };
                    let cat_entries = lockfile
                        .catalogs
                        .entry(target_catalog.to_string())
                        .or_default();
                    if cat_entries.get(pkg_name) != Some(&entry) {
                        cat_entries.insert(pkg_name.clone(), entry);
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            return LockfilePlan::NoLockfile;
        }
    }

    let Ok(updated_toml) = lockfile.to_toml() else {
        return LockfilePlan::Skipped("lockfile_serialize_error");
    };
    if updated_toml.len() as u64 > lpm_lockfile::TOML_LOCKFILE_SIZE_CAP_BYTES {
        return LockfilePlan::Skipped("size_cap_exceeded");
    }
    LockfilePlan::Update {
        original_bytes: raw_lock.into_bytes(),
        updated_toml,
    }
}

fn print_human_report(report: &CatalogMigrateEnvelope) {
    if !report.changed {
        if report.conflicts.is_empty() {
            println!("No dependencies eligible for catalog migration.");
        } else {
            println!(
                "No dependencies migrated ({} skipped due to specifier conflicts).",
                report.conflict_count
            );
        }
    } else {
        let verb = match report.mode {
            "dry_run" => "Would migrate",
            "check" => "Needs catalog migration:",
            _ => "Migrated",
        };
        println!(
            "{} {} package(s) ({} occurrence(s)) into catalog `{}` ({})",
            verb,
            report.migrated_count,
            report.rewritten_occurrences,
            report.catalog,
            report.reference,
        );
        for entry in &report.migrated {
            let suffix = if entry.conflict_resolved {
                format!(" (unified from {})", entry.previous_specifiers.join(", "))
            } else {
                String::new()
            };
            println!(
                "{}",
                crate::install_ui::terminal_line!(
                    "  {} {} -> {} ({} workspace(s)){}",
                    &entry.package,
                    &entry.specifier,
                    &entry.reference,
                    entry.workspaces.len(),
                    &suffix,
                )
            );
        }
        if report.mode == "apply" {
            if report.lockfile_updated {
                println!(
                    "Updated {} file(s) including lpm.lock (resolution-neutral).",
                    report.files_modified.len()
                );
            } else if let Some(reason) = report.lockfile_skipped_reason {
                println!(
                    "Updated {} manifest(s). lpm.lock was not updated ({reason}); run `lpm install` to reconcile.",
                    report.files_modified.len()
                );
            } else {
                println!("Updated {} file(s).", report.files_modified.len());
            }
        }
    }

    if !report.conflicts.is_empty() {
        println!("\nConflicts skipped ({}):", report.conflict_count);
        for conflict in &report.conflicts {
            let details: Vec<String> = conflict
                .specifiers
                .iter()
                .map(|(spec, ws)| format!("{spec} [{}]", ws.join(", ")))
                .collect();
            println!(
                "{}",
                crate::install_ui::terminal_line!(
                    "  {} ({}): {}",
                    &conflict.package,
                    conflict.reason,
                    details.join(" vs "),
                )
            );
        }
        println!("Hint: pass `--allow-conflict-latest` to unify comparable semver ranges.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_registry_specifier_classifier_rejects_protocols_paths_and_git_shorthand() {
        for rejected in [
            "",
            "   ",
            "workspace:*",
            "workspace:^",
            "catalog:",
            "catalog:testing",
            "file:../local",
            "link:../local",
            "portal:../local",
            "patch:foo@1.0.0#./x.patch",
            "npm:other@^1.0.0",
            "jsr:@std/path@^1.0.0",
            "github:user/repo",
            "gitlab:user/repo",
            "bitbucket:user/repo",
            "git+https://example.com/repo.git",
            "https://example.com/pkg.tgz",
            "./local.tgz",
            "../local.tar.gz",
            "..\\local",
            "C:\\local\\pkg",
            "unknown:package",
            "user/repo#main",
        ] {
            assert!(
                !is_migratable_registry_spec(rejected),
                "spec `{rejected}` must not be treated as a migratable registry range"
            );
        }

        for accepted in [
            "^18.2.0",
            "~1.4.0",
            "1.2.3",
            ">=1.0.0 <2.0.0",
            "2.x",
            "latest",
        ] {
            assert!(
                is_migratable_registry_spec(accepted),
                "spec `{accepted}` should be accepted"
            );
        }
    }

    #[test]
    fn conflict_latest_picks_highest_semver_and_rejects_incomparable_ranges() {
        assert_eq!(
            select_latest_semver_spec(&["^18.2.0".into(), "^18.3.1".into()]),
            Some("^18.3.1".into())
        );
        assert_eq!(
            select_latest_semver_spec(&["~1.2.0".into(), "^1.2.0".into()]),
            Some("^1.2.0".into())
        );
        // For 0.0.x, ~0.0.3 (>=0.0.3 <0.1.0) is wider than ^0.0.3 (=0.0.3).
        assert_eq!(
            select_latest_semver_spec(&["^0.0.3".into(), "~0.0.3".into()]),
            Some("~0.0.3".into())
        );
        // Reject wildcards, upper-only ranges, disjunctions, and dist-tags.
        assert_eq!(
            select_latest_semver_spec(&["^1.0.0".into(), "*".into()]),
            None
        );
        assert_eq!(
            select_latest_semver_spec(&["^1.0.0".into(), "*.*.*".into()]),
            None
        );
        assert_eq!(
            select_latest_semver_spec(&["<10.0.0".into(), "<2.0.0".into()]),
            None
        );
        assert_eq!(
            select_latest_semver_spec(&["^1.0.0 || ^2.0.0".into(), "^1.5.0".into()]),
            None
        );
        assert_eq!(
            select_latest_semver_spec(&["^1.0.0".into(), "^2.0.0-beta.1".into()]),
            None
        );
        assert_eq!(
            select_latest_semver_spec(&["^1.0.0".into(), "latest".into()]),
            None
        );
    }

    #[test]
    fn conflict_report_redacts_embedded_url_secrets() {
        let map = BTreeMap::from([
            (
                "https://user:supersecret@example.com/pkg.tgz".to_string(),
                BTreeSet::from(["catalog:default".to_string()]),
            ),
            (
                "^1.0.0".to_string(),
                BTreeSet::from(["packages/a".to_string(), "packages/b".to_string()]),
            ),
        ]);
        let redacted = redact_conflict_specifiers(map);
        let serialized = serde_json::to_string(&redacted).unwrap();
        assert!(!serialized.contains("supersecret"));
        assert!(!serialized.contains("user:"));
    }

    #[test]
    fn catalog_name_validation_normalizes_default_and_rejects_whitespace_or_prefix() {
        assert_eq!(
            normalize_and_validate_catalog_name("default").unwrap(),
            "default"
        );
        assert_eq!(normalize_and_validate_catalog_name("").unwrap(), "default");
        assert_eq!(
            normalize_and_validate_catalog_name("testing").unwrap(),
            "testing"
        );
        assert!(normalize_and_validate_catalog_name(" testing").is_err());
        assert!(normalize_and_validate_catalog_name("catalog:testing").is_err());
    }
}
