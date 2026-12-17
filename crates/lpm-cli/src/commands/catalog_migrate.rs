//! `lpm catalog migrate`: hoist repeated registry dependencies across workspace
//! manifests into root `package.json > catalogs` with format-preserving edits,
//! transactional rollback, and resolution-neutral lockfile snapshot updates.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use clap::Args;
use lpm_common::{
    CONFIG_FILE_SIZE_CAP_BYTES, JsonDocument, LpmError, read_text_file_capped_nofollow,
};
use lpm_semver::{CompactRange, Version};
use serde::Serialize;

use crate::manifest_tx::ManifestTransaction;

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
    /// Unify conflicting semver ranges across workspaces on the highest range instead of skipping.
    #[arg(long, conflicts_with = "skip_conflicts")]
    pub allow_conflict_latest: bool,
    /// Skip dependencies that have differing specifiers across workspaces (default).
    #[arg(long, conflicts_with = "allow_conflict_latest")]
    pub skip_conflicts: bool,
    /// Include `peerDependencies` when scanning for shared dependencies (excluded by default).
    #[arg(long)]
    pub include_peer: bool,
    /// Explicitly select where to write catalog definitions (`package.json`) when `pnpm-workspace.yaml` already defines catalogs.
    #[arg(long, value_name = "TARGET")]
    pub to: Option<String>,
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
struct WorkspaceManifest {
    importer: String,
    rel_manifest_path: String,
    abs_manifest_path: PathBuf,
    raw_content: String,
    package: lpm_workspace::PackageJson,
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
    distinct_raw_workspaces: BTreeSet<String>,
    existing_catalog_workspaces: BTreeSet<String>,
    distinct_specifiers: BTreeMap<String, BTreeSet<String>>,
    skipped_non_registry: usize,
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
    changed: bool,
    migrated_count: usize,
    rewritten_occurrences: usize,
    conflict_count: usize,
    skipped_count: usize,
    migrated: Vec<MigratedCatalogEntry>,
    conflicts: Vec<CatalogConflictReport>,
    files_modified: Vec<String>,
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

    if let Some(target) = args.to.as_deref()
        && target.trim() != "package.json"
    {
        return Err(LpmError::Config(format!(
            "unsupported `--to` target `{target}`; only `package.json` is supported (LPM does not rewrite `pnpm-workspace.yaml` to preserve comments)"
        )));
    }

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
    if pnpm_defines_catalogs && args.to.as_deref().map(str::trim) != Some("package.json") {
        return Err(LpmError::Workspace(
            "catalogs are currently defined in `pnpm-workspace.yaml`; LPM will not rewrite YAML files to avoid stripping comments. Re-run with `--to package.json` to write migrated catalog entries to the root `package.json` instead.".to_string(),
        ));
    }

    let manifests = load_workspace_manifests(&workspace)?;
    let existing_target_catalog: HashMap<String, String> = workspace
        .root_package
        .catalogs
        .get(&target_catalog)
        .cloned()
        .unwrap_or_default();

    let sections = scan_sections(args.include_peer);
    let mut scans: BTreeMap<String, PackageScan> = BTreeMap::new();
    let mut skipped_non_registry_total = 0usize;

    for manifest in &manifests {
        for &section in &sections {
            for (pkg_name, raw_spec) in section_map(&manifest.package, section) {
                if let Some(referenced_catalog) = catalog_name_from_ref(raw_spec) {
                    if referenced_catalog == target_catalog {
                        let scan = scans.entry(pkg_name.clone()).or_default();
                        scan.existing_catalog_workspaces
                            .insert(manifest.importer.clone());
                    } else {
                        skipped_non_registry_total += 1;
                    }
                    continue;
                }
                if !is_migratable_registry_spec(raw_spec) {
                    let scan = scans.entry(pkg_name.clone()).or_default();
                    scan.skipped_non_registry += 1;
                    skipped_non_registry_total += 1;
                    continue;
                }
                let scan = scans.entry(pkg_name.clone()).or_default();
                scan.distinct_raw_workspaces
                    .insert(manifest.importer.clone());
                scan.distinct_specifiers
                    .entry(raw_spec.clone())
                    .or_default()
                    .insert(manifest.importer.clone());
                scan.raw_occurrences.push(Occurrence {
                    importer: manifest.importer.clone(),
                    section,
                    specifier: raw_spec.clone(),
                });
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
        if scan.raw_occurrences.is_empty() {
            continue;
        }
        let mut all_distinct_workspaces = scan.distinct_raw_workspaces.clone();
        all_distinct_workspaces.extend(scan.existing_catalog_workspaces.iter().cloned());
        if all_distinct_workspaces.len() < args.min_workspaces {
            continue;
        }

        let mut specifier_map = scan.distinct_specifiers.clone();
        let existing_catalog_spec = existing_target_catalog.get(&pkg_name).cloned();
        if let Some(ref existing_spec) = existing_catalog_spec {
            specifier_map
                .entry(existing_spec.clone())
                .or_default()
                .insert(format!("catalog:{target_catalog}"));
        }

        let (chosen_spec, conflict_resolved, previous_specifiers) = if specifier_map.len() == 1 {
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
                        specifiers: specifier_map
                            .into_iter()
                            .map(|(spec, ws)| (spec, ws.into_iter().collect()))
                            .collect(),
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
                specifiers: specifier_map
                    .into_iter()
                    .map(|(spec, ws)| (spec, ws.into_iter().collect()))
                    .collect(),
            });
            continue;
        };

        let needs_catalog_write = existing_catalog_spec.as_deref() != Some(chosen_spec.as_str())
            || workspace
                .root_package
                .catalogs
                .get(&target_catalog)
                .and_then(|cat| cat.get(&pkg_name))
                .map(String::as_str)
                != Some(chosen_spec.as_str());
        if needs_catalog_write
            || !root_package_json_has_catalog_entry(
                &manifests[0],
                &target_catalog,
                &pkg_name,
                &chosen_spec,
            )
        {
            planned_catalog_writes.insert(pkg_name.clone(), chosen_spec.clone());
        }

        for occ in &scan.raw_occurrences {
            planned_rewrites
                .entry(occ.importer.clone())
                .or_default()
                .push((occ.section, pkg_name.clone(), occ.specifier.clone()));
            rewritten_occurrences += 1;
        }

        let mut workspaces: Vec<String> = scan.distinct_raw_workspaces.into_iter().collect();
        workspaces.sort_unstable();
        migrated_entries.push(MigratedCatalogEntry {
            package: pkg_name,
            specifier: chosen_spec,
            catalog: target_catalog.clone(),
            reference: catalog_ref.clone(),
            workspaces,
            occurrences: scan.raw_occurrences.len(),
            conflict_resolved,
            previous_specifiers,
        });
    }

    let mut edited_manifests: Vec<(&WorkspaceManifest, String)> = Vec::new();
    for manifest in &manifests {
        let mut doc = JsonDocument::parse(&manifest.raw_content).map_err(|error| {
            LpmError::PackageJson(format!(
                "failed to prepare format-preserving edit for {}: {error}",
                manifest.abs_manifest_path.display()
            ))
        })?;
        let mut modified = false;

        if manifest.importer == "." {
            for (pkg_name, spec) in &planned_catalog_writes {
                modified |= doc
                    .set_string_at_path(&["catalogs", &target_catalog, pkg_name], spec)
                    .map_err(|error| {
                        LpmError::PackageJson(format!(
                            "failed to write catalog entry `{pkg_name}` in {}: {error}",
                            manifest.abs_manifest_path.display()
                        ))
                    })?;
            }
        }

        if let Some(rewrites) = planned_rewrites.get(&manifest.importer) {
            for (section, pkg_name, _old_spec) in rewrites {
                modified |= doc
                    .set_string_at_path(&[section.json_key(), pkg_name], &catalog_ref)
                    .map_err(|error| {
                        LpmError::PackageJson(format!(
                            "failed to rewrite `{pkg_name}` in {}: {error}",
                            manifest.abs_manifest_path.display()
                        ))
                    })?;
            }
        }

        if modified {
            edited_manifests.push((manifest, doc.into_string()));
        }
    }

    // Verify every edited manifest parses cleanly and resolves identically
    // before touching any file on disk.
    verify_edited_manifests_resolution(
        &workspace,
        &manifests,
        &edited_manifests,
        &planned_catalog_writes,
        &target_catalog,
        resolution_neutral,
    )?;

    let lock_path = workspace.root.join(lpm_lockfile::LOCKFILE_NAME);
    let edited_lockfile_toml = if !edited_manifests.is_empty() && resolution_neutral {
        prepare_updated_lockfile_toml(
            &workspace,
            &lock_path,
            &target_catalog,
            &catalog_ref,
            &planned_catalog_writes,
            &planned_rewrites,
        )?
    } else {
        None
    };

    let mut files_modified: Vec<String> = edited_manifests
        .iter()
        .map(|(manifest, _)| manifest.rel_manifest_path.clone())
        .collect();
    if edited_lockfile_toml.is_some() {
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

    let mut lockfile_updated = false;
    if changed && !args.dry_run && !args.check {
        let required: Vec<(&Path, &[u8])> = edited_manifests
            .iter()
            .map(|(manifest, _)| {
                (
                    manifest.abs_manifest_path.as_path(),
                    manifest.raw_content.as_bytes(),
                )
            })
            .collect();
        let optional_lock: Vec<&Path> = if edited_lockfile_toml.is_some() {
            vec![lock_path.as_path()]
        } else {
            Vec::new()
        };
        let sync_noop_path = workspace.root.join(".lpm").join("workspace-sync-noop.json");
        let mut invalidate_paths: Vec<PathBuf> = vec![sync_noop_path];
        for (manifest, _) in &edited_manifests {
            if let Some(dir) = manifest.abs_manifest_path.parent() {
                invalidate_paths.push(dir.join(".lpm").join("install-hash"));
            }
        }
        let invalidate_refs: Vec<&Path> = invalidate_paths.iter().map(PathBuf::as_path).collect();

        let tx = ManifestTransaction::snapshot_install_state_if_unchanged(
            &required,
            &optional_lock,
            &invalidate_refs,
        )
        .map_err(|error| {
            LpmError::PackageJson(format!(
                "failed to start manifest transaction for catalog migrate: {error}"
            ))
        })?;

        for (manifest, updated_text) in &edited_manifests {
            lpm_common::write_file_atomic(&manifest.abs_manifest_path, updated_text.as_bytes())
                .map_err(|error| {
                    LpmError::PackageJson(format!(
                        "failed to write {}: {error}",
                        manifest.abs_manifest_path.display()
                    ))
                })?;
        }
        if let Some(updated_lock) = &edited_lockfile_toml {
            lpm_common::write_file_atomic(&lock_path, updated_lock.as_bytes()).map_err(
                |error| {
                    LpmError::Lockfile(format!("failed to update {}: {error}", lock_path.display()))
                },
            )?;
            lockfile_updated = true;
        }
        tx.commit();
    } else if edited_lockfile_toml.is_some() {
        lockfile_updated = false;
    }

    let check_failed = args.check && changed;
    let envelope = CatalogMigrateEnvelope {
        success: !check_failed,
        mode,
        catalog: target_catalog,
        reference: catalog_ref,
        min_workspaces: args.min_workspaces,
        resolution_neutral,
        lockfile_updated,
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
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    for prefix in [
        "workspace:",
        "catalog:",
        "file:",
        "link:",
        "portal:",
        "patch:",
        "npm:",
        "jsr:",
        "github:",
        "gitlab:",
        "bitbucket:",
        "git+",
        "git://",
        "http://",
        "https://",
        "ssh://",
        "gist:",
        "exec:",
    ] {
        if lower.starts_with(prefix) {
            return false;
        }
    }
    if trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with('/')
        || trimmed.starts_with("~/")
        || trimmed.contains('/')
        || lower.ends_with(".tgz")
        || lower.ends_with(".tar.gz")
    {
        return false;
    }
    true
}

fn select_latest_semver_spec(specs: &[String]) -> Option<String> {
    let mut ranked: Vec<(Version, u8, &String)> = Vec::with_capacity(specs.len());
    for spec in specs {
        let trimmed = spec.trim();
        if matches!(trimmed, "" | "*" | "x" | "X") {
            return None;
        }
        let req = CompactRange::parse(trimmed).ok()?;
        let min_version = req.min_version()?;
        let kind_rank = if trimmed.starts_with('^') {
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

fn root_package_json_has_catalog_entry(
    root_manifest: &WorkspaceManifest,
    catalog: &str,
    package: &str,
    expected_spec: &str,
) -> bool {
    root_manifest
        .package
        .catalogs
        .get(catalog)
        .and_then(|entries| entries.get(package))
        .map(String::as_str)
        == Some(expected_spec)
}

fn load_workspace_manifests(
    workspace: &lpm_workspace::Workspace,
) -> Result<Vec<WorkspaceManifest>, LpmError> {
    let mut manifests = Vec::with_capacity(workspace.members.len() + 1);

    let root_path = workspace.root.join("package.json");
    let root_raw = read_text_file_capped_nofollow(&root_path, CONFIG_FILE_SIZE_CAP_BYTES).map_err(
        |error| {
            LpmError::PackageJson(format!(
                "failed to read root manifest {}: {error}",
                root_path.display()
            ))
        },
    )?;
    let root_pkg: lpm_workspace::PackageJson =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&root_raw)).map_err(|error| {
            LpmError::PackageJson(format!(
                "failed to parse root manifest {}: {error}",
                root_path.display()
            ))
        })?;
    manifests.push(WorkspaceManifest {
        importer: ".".to_string(),
        rel_manifest_path: "package.json".to_string(),
        abs_manifest_path: root_path,
        raw_content: root_raw,
        package: root_pkg,
    });

    let mut members: Vec<(String, PathBuf)> = Vec::with_capacity(workspace.members.len());
    for member in &workspace.members {
        let rel = member.path.strip_prefix(&workspace.root).map_err(|_| {
            LpmError::Workspace(format!(
                "workspace member '{}' is outside workspace root '{}'",
                member.path.display(),
                workspace.root.display()
            ))
        })?;
        let importer = rel.to_string_lossy().replace('\\', "/");
        members.push((importer, member.path.clone()));
    }
    members.sort_by(|a, b| a.0.cmp(&b.0));

    for (importer, member_dir) in members {
        let abs_path = member_dir.join("package.json");
        let raw = read_text_file_capped_nofollow(&abs_path, CONFIG_FILE_SIZE_CAP_BYTES).map_err(
            |error| {
                LpmError::PackageJson(format!(
                    "failed to read member manifest {}: {error}",
                    abs_path.display()
                ))
            },
        )?;
        let pkg: lpm_workspace::PackageJson =
            serde_json::from_str(lpm_common::strip_utf8_bom_str(&raw)).map_err(|error| {
                LpmError::PackageJson(format!(
                    "failed to parse member manifest {}: {error}",
                    abs_path.display()
                ))
            })?;
        let rel_manifest_path = format!("{importer}/package.json");
        manifests.push(WorkspaceManifest {
            importer,
            rel_manifest_path,
            abs_manifest_path: abs_path,
            raw_content: raw,
            package: pkg,
        });
    }

    Ok(manifests)
}

fn verify_edited_manifests_resolution(
    workspace: &lpm_workspace::Workspace,
    manifests: &[WorkspaceManifest],
    edited: &[(&WorkspaceManifest, String)],
    planned_catalog_writes: &BTreeMap<String, String>,
    target_catalog: &str,
    resolution_neutral: bool,
) -> Result<(), LpmError> {
    let edited_by_importer: HashMap<&str, &str> = edited
        .iter()
        .map(|(manifest, text)| (manifest.importer.as_str(), text.as_str()))
        .collect();

    let mut post_catalogs = workspace.root_package.catalogs.clone();
    let target_entries = post_catalogs.entry(target_catalog.to_string()).or_default();
    for (pkg, spec) in planned_catalog_writes {
        target_entries.insert(pkg.clone(), spec.clone());
    }

    for manifest in manifests {
        let Some(updated_text) = edited_by_importer.get(manifest.importer.as_str()) else {
            continue;
        };
        let post_pkg: lpm_workspace::PackageJson = serde_json::from_str(
            lpm_common::strip_utf8_bom_str(updated_text),
        )
        .map_err(|error| {
            LpmError::PackageJson(format!(
                "post-migration validation failed to parse {}: {error}",
                manifest.rel_manifest_path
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
            let mut pre_resolved = section_map(&manifest.package, section).clone();
            lpm_workspace::resolve_catalog_protocol(
                &mut pre_resolved,
                &workspace.root_package.catalogs,
            )
            .map_err(|error| {
                LpmError::Workspace(format!(
                    "pre-migration catalog resolution check failed for {}: {error}",
                    manifest.rel_manifest_path
                ))
            })?;

            let mut post_resolved = section_map(&post_pkg, section).clone();
            lpm_workspace::resolve_catalog_protocol(&mut post_resolved, &post_catalogs).map_err(
                |error| {
                    LpmError::Workspace(format!(
                        "post-migration catalog resolution check failed for {}: {error}",
                        manifest.rel_manifest_path
                    ))
                },
            )?;

            if pre_resolved != post_resolved {
                return Err(LpmError::Workspace(format!(
                    "aborting catalog migration: resolved `{}` in {} changed unexpectedly",
                    section.json_key(),
                    manifest.rel_manifest_path
                )));
            }
        }
    }

    Ok(())
}

fn prepare_updated_lockfile_toml(
    workspace: &lpm_workspace::Workspace,
    lock_path: &Path,
    target_catalog: &str,
    catalog_ref: &str,
    planned_catalog_writes: &BTreeMap<String, String>,
    planned_rewrites: &BTreeMap<String, Vec<(DepSection, String, String)>>,
) -> Result<Option<String>, LpmError> {
    let Ok(meta) = std::fs::symlink_metadata(lock_path) else {
        return Ok(None);
    };
    if lpm_common::is_symlink_or_junction(&meta) || !meta.is_file() {
        return Ok(None);
    }

    let Ok(mut lockfile) = lpm_lockfile::Lockfile::read_full_for_project(&workspace.root) else {
        return Ok(None);
    };

    let mut updated_root_catalogs: BTreeMap<String, BTreeMap<String, String>> = workspace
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
    let target_cat_map = updated_root_catalogs
        .entry(target_catalog.to_string())
        .or_default();
    for (pkg, spec) in planned_catalog_writes {
        target_cat_map.insert(pkg.clone(), spec.clone());
    }

    let mut changed = false;
    if lockfile.has_workspace_projections() {
        // Only synchronize lpm.lock when every migrated occurrence matches the
        // pre-migration specifier currently recorded in the lockfile.
        for (importer_key, rewrites) in planned_rewrites {
            let Some(snapshot) = lockfile.importers.get(importer_key) else {
                return Ok(None);
            };
            for (section, pkg_name, old_spec) in rewrites {
                let locked_map = match section {
                    DepSection::Dependencies => &snapshot.dependencies,
                    DepSection::DevDependencies => &snapshot.dev_dependencies,
                    DepSection::OptionalDependencies => &snapshot.optional_dependencies,
                    DepSection::PeerDependencies => &snapshot.peer_dependencies,
                };
                if locked_map.get(pkg_name).map(String::as_str) != Some(old_spec.as_str()) {
                    return Ok(None);
                }
            }
        }
        for (importer_key, snapshot) in &mut lockfile.importers {
            if snapshot.catalogs != updated_root_catalogs {
                snapshot.catalogs = updated_root_catalogs.clone();
                changed = true;
            }
            let Some(rewrites) = planned_rewrites.get(importer_key) else {
                continue;
            };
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
                if !matches!(section, DepSection::PeerDependencies)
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
    } else if let Some(snapshot) = lockfile.importers.get_mut(".") {
        if planned_rewrites.keys().any(|key| key != ".") {
            return Ok(None);
        }
        if let Some(rewrites) = planned_rewrites.get(".") {
            for (section, pkg_name, old_spec) in rewrites {
                let locked_map = match section {
                    DepSection::Dependencies => &snapshot.dependencies,
                    DepSection::DevDependencies => &snapshot.dev_dependencies,
                    DepSection::OptionalDependencies => &snapshot.optional_dependencies,
                    DepSection::PeerDependencies => &snapshot.peer_dependencies,
                };
                if locked_map.get(pkg_name).map(String::as_str) != Some(old_spec.as_str()) {
                    return Ok(None);
                }
            }
        }
        if snapshot.catalogs != updated_root_catalogs {
            snapshot.catalogs = updated_root_catalogs.clone();
            changed = true;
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
                if !matches!(section, DepSection::PeerDependencies)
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
    }

    if !changed {
        return Ok(None);
    }

    let serialized = lockfile.to_toml().map_err(|error| {
        LpmError::Lockfile(format!(
            "failed to serialize updated {}: {error}",
            lock_path.display()
        ))
    })?;
    Ok(Some(serialized))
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
            } else if !report.resolution_neutral {
                println!(
                    "Updated {} manifest(s). Run `lpm install` to reconcile lpm.lock with unified specifiers.",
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
    fn conflict_latest_picks_highest_semver_and_rejects_wildcards_or_tags() {
        assert_eq!(
            select_latest_semver_spec(&["^18.2.0".into(), "^18.3.1".into()]),
            Some("^18.3.1".into())
        );
        assert_eq!(
            select_latest_semver_spec(&["~1.2.0".into(), "^1.2.0".into()]),
            Some("^1.2.0".into())
        );
        assert_eq!(
            select_latest_semver_spec(&["^1.0.0".into(), "*".into()]),
            None
        );
        assert_eq!(
            select_latest_semver_spec(&["^1.0.0".into(), "latest".into()]),
            None
        );
    }

    #[test]
    fn catalog_name_normalization_and_validation() {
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
