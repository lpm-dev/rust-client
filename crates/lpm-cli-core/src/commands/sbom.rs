use crate::commands::manifest_metadata::graph::{
    PackageIndexes, PackageScope as ComponentScope, package_adjacency, package_scopes_from_graph,
    selected_roots,
};
use crate::commands::manifest_metadata::{
    ManifestMetadata, extract_manifest_metadata, extract_manifest_metadata_from_registry,
    license_expression_from_list, package_artifact_key,
    read_installed_manifest_metadata_with_graph, read_json_file,
};
use crate::commands::registry_reads::prepare_locked_read_context;
use crate::install_ui;
use crate::provenance_fetch;
use clap::ValueEnum;
use futures::stream::{self, StreamExt as _};
use lpm_common::provenance::{ProvenanceSnapshot, ProvenanceStatus};
use lpm_common::{LpmError, LpmRoot};
use lpm_lockfile::{ImporterScope, ImporterSet, LockedPackage, Lockfile};
use lpm_registry::RegistryClient;
use serde::ser::{SerializeMap as _, SerializeSeq as _};
use serde::{Serialize, Serializer};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::io::BufWriter;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

const CYCLONEDX_SPEC_VERSION: &str = "1.7";
const SPDX_SPEC_VERSION: &str = "SPDX-2.3";
const SBOM_SCHEMA_VERSION: u32 = 1;
const PACKUMENT_ENRICHMENT_CONCURRENCY: usize = 24;
const PROVENANCE_ENRICHMENT_CONCURRENCY: usize = 12;
const PROVENANCE_CACHE_PARALLEL_THRESHOLD: usize = 16;
const PROVENANCE_CACHE_MAX_WORKERS: usize = 4;

fn provenance_cache_pool() -> Option<&'static rayon::ThreadPool> {
    static POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        let threads =
            lpm_common::resources::effective_cpu_count().clamp(1, PROVENANCE_CACHE_MAX_WORKERS);
        if threads <= 1 {
            return None;
        }
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|index| format!("lpm-sbom-prov-{index}"))
            .build()
            .ok()
    })
    .as_ref()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum SbomFormat {
    Cyclonedx,
    Spdx,
}

#[derive(Debug, Clone)]
struct PatchMetadata {
    path: String,
    original_integrity: Option<String>,
    patch_sha256: String,
}

#[derive(Debug, Clone)]
struct ProvenanceMetadata {
    status: &'static str,
    snapshot: Option<ProvenanceSnapshot>,
    reason: Option<String>,
}

#[derive(Debug, Clone)]
struct SbomComponent {
    package: LockedPackage,
    bom_ref: String,
    spdx_id: String,
    purl: Option<String>,
    scope: ComponentScope,
    metadata: ManifestMetadata,
    patch: Option<PatchMetadata>,
    provenance: Option<Arc<ProvenanceMetadata>>,
}

#[derive(Debug)]
struct SbomDocument {
    root_name: String,
    root_version: String,
    root_metadata: ManifestMetadata,
    root_dependency_indices: Vec<usize>,
    components: Vec<SbomComponent>,
    dependencies: Vec<(usize, Vec<usize>)>,
    generated_at: String,
}

pub async fn run(
    client: &RegistryClient,
    project_dir: &Path,
    format: SbomFormat,
    output: Option<&Path>,
    registry: bool,
    query: Option<&crate::commands::query::QuerySelector>,
) -> Result<(), LpmError> {
    let start = Instant::now();
    install_ui::phase_line(crate::install_ui::terminal_line!(
        "Generating {} SBOM from lpm.lock",
        install_ui::yellow(sbom_format_title(format)),
    ));

    let mut importer_set = ImporterSet::read(project_dir, ImporterScope::SelectedOrAllAtRoot)
        .map_err(|e| {
            LpmError::NotFound(format!(
                "no usable lpm.lock found. Run `lpm install` before generating an SBOM: {e}"
            ))
        })?;
    let selected_dir = importer_set.selected_dir();
    if importer_set.selected_importer() == "." {
        crate::commands::licenses::apply_workspace_focus_and_verify_installed(&mut importer_set)?;
    }
    let query_match_set = match query {
        Some(selector) => {
            let evaluation = crate::commands::query::evaluate_project_query_with_inventory(
                client,
                &selected_dir,
                selector,
                crate::commands::query::QueryEvalOptions {
                    keep_omitted_rows: true,
                    populate_lpm_dependencies: false,
                    include_workspace_members: importer_set.covers_workspace(),
                },
            )
            .await?;
            evaluation.match_set.require_decided()?;
            Some(evaluation.match_set)
        }
        None => None,
    };
    let root_json = read_json_file(&selected_dir.join("package.json"))?;
    let document = if importer_set.covers_workspace() {
        build_workspace_document(
            client,
            &importer_set,
            root_json,
            format,
            registry,
            query_match_set.as_ref(),
        )
        .await?
    } else {
        let lockfile = importer_set
            .project(importer_set.selected_importer())
            .map_err(|e| {
                LpmError::NotFound(format!(
                    "no usable lpm.lock found. Run `lpm install` before generating an SBOM: {e}"
                ))
            })?;
        build_document(
            client,
            &selected_dir,
            root_json,
            lockfile,
            format,
            registry,
            query_match_set.as_ref(),
        )
        .await?
    };
    print_sbom_summary(project_dir, &document, format, output);
    emit_sbom(project_dir, &document, format, output)?;

    install_ui::done_untrusted(metadata_inclusion_line(&document));
    let verb = if output.is_some() { "wrote" } else { "printed" };
    install_ui::done_line(crate::install_ui::terminal_line!(
        "Done · {} SBOM in {}",
        verb,
        install_ui::green(&install_ui::format_duration(start.elapsed())),
    ));
    Ok(())
}

fn sbom_format_title(format: SbomFormat) -> &'static str {
    match format {
        SbomFormat::Cyclonedx => "CycloneDX",
        SbomFormat::Spdx => "SPDX",
    }
}

fn sbom_format_id(format: SbomFormat) -> &'static str {
    match format {
        SbomFormat::Cyclonedx => "cyclonedx",
        SbomFormat::Spdx => "spdx",
    }
}

fn print_sbom_summary(
    project_dir: &Path,
    document: &SbomDocument,
    format: SbomFormat,
    output: Option<&Path>,
) {
    install_ui::detail_line(crate::install_ui::terminal_line!(
        "    {} {}",
        install_ui::dim(&format!("{:<8}", "packages")),
        document.components.len(),
    ));
    install_ui::detail_line(crate::install_ui::terminal_line!(
        "    {} {}",
        install_ui::dim(&format!("{:<8}", "format")),
        sbom_format_id(format),
    ));
    if let Some(path) = output {
        let display_path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            project_dir.join(path)
        };
        install_ui::detail_line(crate::install_ui::terminal_line!(
            "    {} {}",
            install_ui::dim(&format!("{:<8}", "output")),
            install_ui::dim(&display_path.display().to_string()),
        ));
    }
    install_ui::detail("");
}

fn metadata_inclusion_line(document: &SbomDocument) -> &'static str {
    let has_patch = document
        .components
        .iter()
        .any(|component| component.patch.is_some());
    let has_provenance = document
        .components
        .iter()
        .any(|component| component.provenance.is_some());

    match (has_patch, has_provenance) {
        (true, true) => "Included patch and provenance metadata",
        (true, false) => "Included patch metadata",
        (false, true) => "Included provenance metadata",
        (false, false) => "Included lockfile metadata",
    }
}

async fn build_workspace_document(
    client: &RegistryClient,
    importer_set: &ImporterSet,
    root_json: Value,
    format: SbomFormat,
    registry: bool,
    query_filter: Option<&crate::commands::query::QueryMatchSet>,
) -> Result<SbomDocument, LpmError> {
    let project_dir = importer_set.root_dir();
    let root_name = root_json
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .or_else(|| {
            project_dir
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "project".to_string());
    let root_version = root_json
        .get("version")
        .and_then(Value::as_str)
        .filter(|version| !version.is_empty())
        .unwrap_or("0.0.0")
        .to_string();
    let root_metadata = extract_manifest_metadata(&root_json);
    let generated_at = lpm_common::Timestamp::now().to_rfc3339_seconds();

    if query_filter.is_some_and(|set| set.matched.is_empty()) {
        return Ok(SbomDocument {
            root_name,
            root_version,
            root_metadata,
            root_dependency_indices: Vec::new(),
            components: Vec::new(),
            dependencies: Vec::new(),
            generated_at,
        });
    }

    let merged = importer_set.merge().map_err(|e| {
        LpmError::Lockfile(format!(
            "failed to merge workspace lockfile {}: {e}",
            importer_set.lockfile_path().display()
        ))
    })?;

    let pkg_count = merged.lockfile.packages.len();
    let mut per_package_meta: Vec<ManifestMetadata> = vec![ManifestMetadata::default(); pkg_count];
    let mut per_package_scope: Vec<Option<ComponentScope>> = vec![None; pkg_count];
    let mut per_package_seen_active: Vec<bool> = vec![false; pkg_count];
    let mut per_package_seen_skipped: Vec<bool> = vec![false; pkg_count];
    let mut combined_roots: Vec<(String, usize, ComponentScope)> = Vec::new();

    for member in &merged.members {
        if member.lockfile.packages.is_empty() {
            continue;
        }
        let member_dir = importer_set.importer_dir(&member.importer);
        let member_json = if member.importer == "." {
            root_json.clone()
        } else {
            read_json_file(&member_dir.join("package.json"))?
        };
        let member_indexes = PackageIndexes::new(&member.lockfile.packages);
        let member_roots = selected_roots(&member_json, &member.lockfile, &member_indexes);
        let member_adjacency = package_adjacency(&member.lockfile.packages, &member_indexes);
        let local_metadata = match query_filter {
            Some(match_set) => {
                let include = |package: &LockedPackage| {
                    match_set.matches_locked_package_for_importer(
                        package,
                        member.remapped_optional_instance_id(package.instance_id),
                        &member.importer,
                    )
                };
                crate::commands::manifest_metadata::read_installed_manifest_metadata_with_graph_filtered(
                    &member_dir,
                    &member.lockfile,
                    &member_indexes,
                    &member_roots,
                    &member_adjacency,
                    Some(&include),
                )
            }
            None => read_installed_manifest_metadata_with_graph(
                &member_dir,
                &member.lockfile,
                &member_indexes,
                &member_roots,
                &member_adjacency,
            ),
        }
        .map_err(|err| {
            if member.importer == "." {
                err
            } else {
                LpmError::NotFound(format!(
                    "workspace member `{}` is not installed: {err}",
                    member.importer
                ))
            }
        })?;
        let member_scopes =
            package_scopes_from_graph(&member.lockfile, &member_roots, &member_adjacency);
        for (local_name, member_idx, scope) in member_roots {
            let merged_idx = member.package_index_map[member_idx];
            combined_roots.push((local_name, merged_idx, scope));
        }
        for (member_idx, package) in member.lockfile.packages.iter().enumerate() {
            let merged_idx = member.package_index_map[member_idx];
            if local_metadata.is_platform_skipped(package) {
                per_package_seen_skipped[merged_idx] = true;
                continue;
            }
            per_package_seen_active[merged_idx] = true;
            if let Some(meta) = local_metadata.get(package) {
                per_package_meta[merged_idx].merge_missing_from(meta);
            }
            if let Some(scope) = member_scopes.get(member_idx).copied().flatten()
                && per_package_scope[merged_idx].is_none_or(|existing| scope > existing)
            {
                per_package_scope[merged_idx] = Some(scope);
            }
        }
    }

    // Release member projections before unwrapping so single-importer merges
    // move `lockfile` without deep-cloning.
    drop(merged.members);
    let mut lockfile = std::sync::Arc::unwrap_or_clone(merged.lockfile);
    let lockfile_patches = std::mem::take(&mut lockfile.patches);

    let mut old_to_retained: Vec<Option<usize>> = vec![None; pkg_count];
    let mut retained_packages = Vec::with_capacity(pkg_count);
    let mut retained_meta = Vec::with_capacity(pkg_count);
    let mut retained_scopes = Vec::with_capacity(pkg_count);

    for (idx, package) in lockfile.packages.into_iter().enumerate() {
        let is_platform_skipped = per_package_seen_skipped[idx] && !per_package_seen_active[idx];
        if is_platform_skipped {
            continue;
        }
        if query_filter.is_some_and(|set| !set.matches_locked_package(&package)) {
            continue;
        }
        let new_idx = retained_packages.len();
        old_to_retained[idx] = Some(new_idx);
        retained_packages.push(package);
        retained_meta.push(std::mem::take(&mut per_package_meta[idx]));
        retained_scopes.push(per_package_scope[idx]);
    }
    lockfile.packages = retained_packages;
    let roots: Vec<_> = combined_roots
        .into_iter()
        .filter_map(|(name, idx, scope)| old_to_retained[idx].map(|new_idx| (name, new_idx, scope)))
        .collect();
    let indexes = PackageIndexes::new(&lockfile.packages);
    let adjacency = package_adjacency(&lockfile.packages, &indexes);

    let (mut registry_metadata, mut provenance_metadata) = if registry {
        fetch_registry_and_provenance(client, project_dir, &lockfile.packages).await?
    } else {
        (
            BTreeMap::new(),
            collect_offline_provenance_metadata(&lockfile.packages, &lockfile.provenance)?,
        )
    };

    let include_spdx_id = format == SbomFormat::Spdx;
    let mut bom_refs = Vec::with_capacity(lockfile.packages.len());
    let mut spdx_ids = Vec::with_capacity(if include_spdx_id {
        lockfile.packages.len()
    } else {
        0
    });
    for package in &lockfile.packages {
        let (bom_ref, spdx_id) = package_refs_for_sbom(package, include_spdx_id);
        bom_refs.push(bom_ref);
        if include_spdx_id {
            spdx_ids.push(spdx_id);
        }
    }

    let mut indexed_components = Vec::with_capacity(lockfile.packages.len());
    let mut spdx_iter = spdx_ids.into_iter();
    let need_artifact_key = !registry_metadata.is_empty() || !provenance_metadata.is_empty();
    let parsed_patches: Vec<(
        String,
        crate::patch_engine::ParsedPatchKey,
        &lpm_lockfile::LockfilePatch,
    )> = lockfile_patches
        .iter()
        .map(|(k, v)| {
            let parsed = crate::patch_engine::parse_persisted_patch_key(k)?;
            Ok((k.clone(), parsed, v))
        })
        .collect::<Result<Vec<_>, LpmError>>()?;
    let patch_index = crate::patch_engine::PatchIndex::build(&parsed_patches);

    for (index, ((package, bom_ref), mut metadata)) in lockfile
        .packages
        .into_iter()
        .zip(bom_refs)
        .zip(retained_meta)
        .enumerate()
    {
        let key = need_artifact_key.then(|| package_artifact_key(&package));
        if let Some(key) = key.as_deref()
            && let Some(registry_meta) = registry_metadata.get(key)
        {
            metadata.merge_missing_from(registry_meta);
        }

        let patch = if !patch_index.is_empty() {
            patch_index
                .resolve(&package.name, &package.version)?
                .map(|(_, _, record)| PatchMetadata {
                    path: record.path.clone(),
                    original_integrity: record.original_integrity.clone().or_else(|| {
                        record
                            .applied
                            .get(&package.version)
                            .map(|applied| applied.original_integrity.clone())
                    }),
                    patch_sha256: record.sha256.clone(),
                })
        } else {
            None
        };
        let provenance = key
            .as_deref()
            .and_then(|k| provenance_metadata.get(k).cloned());

        indexed_components.push((
            index,
            SbomComponent {
                spdx_id: spdx_iter.next().unwrap_or_default(),
                purl: purl_for_locked_package(&package),
                provenance,
                package,
                bom_ref,
                scope: retained_scopes[index].unwrap_or(ComponentScope::Required),
                metadata,
                patch,
            },
        ));
    }
    registry_metadata.clear();
    provenance_metadata.clear();
    indexed_components.sort_by(|left, right| left.1.bom_ref.cmp(&right.1.bom_ref));

    let mut old_to_new = vec![0usize; indexed_components.len()];
    let mut orig_index_by_sorted = Vec::with_capacity(indexed_components.len());
    let mut components = Vec::with_capacity(indexed_components.len());
    for (new_idx, (orig_idx, component)) in indexed_components.into_iter().enumerate() {
        old_to_new[orig_idx] = new_idx;
        orig_index_by_sorted.push(orig_idx);
        components.push(component);
    }

    let mut root_dependency_indices: Vec<usize> = roots
        .iter()
        .map(|(_, index, _)| old_to_new[*index])
        .collect();
    root_dependency_indices.sort_unstable();
    root_dependency_indices.dedup_by(|a, b| components[*a].bom_ref == components[*b].bom_ref);

    let dependencies = dependency_graph_from_sorted_components(
        &components,
        &orig_index_by_sorted,
        &old_to_new,
        &adjacency,
    );

    Ok(SbomDocument {
        root_name,
        root_version,
        root_metadata,
        root_dependency_indices,
        components,
        dependencies,
        generated_at,
    })
}

async fn build_document(
    client: &RegistryClient,
    project_dir: &Path,
    root_json: Value,
    mut lockfile: Lockfile,
    format: SbomFormat,
    registry: bool,
    query_filter: Option<&crate::commands::query::QueryMatchSet>,
) -> Result<SbomDocument, LpmError> {
    let root_name = root_json
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .or_else(|| {
            project_dir
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "project".to_string());
    let root_version = root_json
        .get("version")
        .and_then(Value::as_str)
        .filter(|version| !version.is_empty())
        .unwrap_or("0.0.0")
        .to_string();
    let root_metadata = extract_manifest_metadata(&root_json);
    let generated_at = lpm_common::Timestamp::now().to_rfc3339_seconds();

    if query_filter.is_some_and(|set| set.matched.is_empty()) {
        return Ok(SbomDocument {
            root_name,
            root_version,
            root_metadata,
            root_dependency_indices: Vec::new(),
            components: Vec::new(),
            dependencies: Vec::new(),
            generated_at,
        });
    }

    let lockfile_patches = std::mem::take(&mut lockfile.patches);

    let (local_metadata, roots, adjacency, component_scopes) = {
        let initial_indexes = PackageIndexes::new(&lockfile.packages);
        let initial_roots = selected_roots(&root_json, &lockfile, &initial_indexes);
        let initial_adjacency = package_adjacency(&lockfile.packages, &initial_indexes);
        let local_metadata = match query_filter {
            Some(match_set) => {
                let include = |package: &LockedPackage| match_set.matches_locked_package(package);
                crate::commands::manifest_metadata::read_installed_manifest_metadata_with_graph_filtered(
                    project_dir,
                    &lockfile,
                    &initial_indexes,
                    &initial_roots,
                    &initial_adjacency,
                    Some(&include),
                )?
            }
            None => read_installed_manifest_metadata_with_graph(
                project_dir,
                &lockfile,
                &initial_indexes,
                &initial_roots,
                &initial_adjacency,
            )?,
        };
        drop(initial_indexes);
        // Remove platform-skipped packages before computing scopes so behavior
        // matches unfiltered SBOM generation, then compute scopes on the
        // remaining full graph before `--query` pruning.
        let (pre_query_roots, pre_query_adjacency) = if local_metadata.has_platform_skipped() {
            lockfile
                .packages
                .retain(|package| !local_metadata.is_platform_skipped(package));
            let indexes = PackageIndexes::new(&lockfile.packages);
            let roots = selected_roots(&root_json, &lockfile, &indexes);
            let adjacency = package_adjacency(&lockfile.packages, &indexes);
            (roots, adjacency)
        } else {
            (initial_roots, initial_adjacency)
        };
        let full_scopes =
            package_scopes_from_graph(&lockfile, &pre_query_roots, &pre_query_adjacency);
        if let Some(match_set) = query_filter {
            let mut old_to_retained: Vec<Option<usize>> = vec![None; lockfile.packages.len()];
            let mut retained_scopes =
                Vec::with_capacity(match_set.matched.len().min(lockfile.packages.len()));
            let mut old_idx = 0usize;
            lockfile.packages.retain(|package| {
                let keep = match_set.matches_locked_package(package);
                if keep {
                    old_to_retained[old_idx] = Some(retained_scopes.len());
                    retained_scopes.push(full_scopes[old_idx]);
                }
                old_idx += 1;
                keep
            });
            // Remap the pre-filter root indices rather than re-running
            // `selected_roots` on the pruned lockfile, so legacy fallback never
            // promotes a surviving transitive version to a direct root.
            let roots: Vec<_> = pre_query_roots
                .into_iter()
                .filter_map(|(name, idx, scope)| {
                    old_to_retained[idx].map(|new_idx| (name, new_idx, scope))
                })
                .collect();
            let indexes = PackageIndexes::new(&lockfile.packages);
            let adjacency = package_adjacency(&lockfile.packages, &indexes);
            (local_metadata, roots, adjacency, retained_scopes)
        } else {
            (
                local_metadata,
                pre_query_roots,
                pre_query_adjacency,
                full_scopes,
            )
        }
    };

    let (mut registry_metadata, mut provenance_metadata) = if registry {
        fetch_registry_and_provenance(client, project_dir, &lockfile.packages).await?
    } else {
        (
            BTreeMap::new(),
            collect_offline_provenance_metadata(&lockfile.packages, &lockfile.provenance)?,
        )
    };

    let include_spdx_id = format == SbomFormat::Spdx;
    let mut bom_refs = Vec::with_capacity(lockfile.packages.len());
    let mut spdx_ids = Vec::with_capacity(if include_spdx_id {
        lockfile.packages.len()
    } else {
        0
    });
    for package in &lockfile.packages {
        let (bom_ref, spdx_id) = package_refs_for_sbom(package, include_spdx_id);
        bom_refs.push(bom_ref);
        if include_spdx_id {
            spdx_ids.push(spdx_id);
        }
    }

    let mut indexed_components = Vec::with_capacity(lockfile.packages.len());
    let mut spdx_iter = spdx_ids.into_iter();
    let need_artifact_key = !registry_metadata.is_empty() || !provenance_metadata.is_empty();
    let parsed_patches: Vec<(
        String,
        crate::patch_engine::ParsedPatchKey,
        &lpm_lockfile::LockfilePatch,
    )> = lockfile_patches
        .iter()
        .map(|(k, v)| {
            let parsed = crate::patch_engine::parse_persisted_patch_key(k)?;
            Ok((k.clone(), parsed, v))
        })
        .collect::<Result<Vec<_>, LpmError>>()?;
    let patch_index = crate::patch_engine::PatchIndex::build(&parsed_patches);

    for (index, (package, bom_ref)) in lockfile.packages.into_iter().zip(bom_refs).enumerate() {
        let key = need_artifact_key.then(|| package_artifact_key(&package));
        let mut metadata = ManifestMetadata::default();
        if let Some(local) = local_metadata.get(&package) {
            metadata.merge_missing_from(local);
        }
        if let Some(key) = key.as_deref()
            && let Some(registry_meta) = registry_metadata.get(key)
        {
            metadata.merge_missing_from(registry_meta);
        }

        let patch = if !patch_index.is_empty() {
            patch_index
                .resolve(&package.name, &package.version)?
                .map(|(_, _, record)| PatchMetadata {
                    path: record.path.clone(),
                    original_integrity: record.original_integrity.clone().or_else(|| {
                        record
                            .applied
                            .get(&package.version)
                            .map(|applied| applied.original_integrity.clone())
                    }),
                    patch_sha256: record.sha256.clone(),
                })
        } else {
            None
        };
        let provenance = key
            .as_deref()
            .and_then(|k| provenance_metadata.get(k).cloned());

        indexed_components.push((
            index,
            SbomComponent {
                spdx_id: spdx_iter.next().unwrap_or_default(),
                purl: purl_for_locked_package(&package),
                provenance,
                package,
                bom_ref,
                scope: component_scopes[index].unwrap_or(ComponentScope::Required),
                metadata,
                patch,
            },
        ));
    }
    registry_metadata.clear();
    provenance_metadata.clear();
    indexed_components.sort_by(|left, right| left.1.bom_ref.cmp(&right.1.bom_ref));

    let mut old_to_new = vec![0usize; indexed_components.len()];
    let mut orig_index_by_sorted = Vec::with_capacity(indexed_components.len());
    let mut components = Vec::with_capacity(indexed_components.len());
    for (new_idx, (orig_idx, component)) in indexed_components.into_iter().enumerate() {
        old_to_new[orig_idx] = new_idx;
        orig_index_by_sorted.push(orig_idx);
        components.push(component);
    }

    let mut root_dependency_indices: Vec<usize> = roots
        .iter()
        .map(|(_, index, _)| old_to_new[*index])
        .collect();
    root_dependency_indices.sort_unstable();
    root_dependency_indices.dedup_by(|a, b| components[*a].bom_ref == components[*b].bom_ref);

    let dependencies = dependency_graph_from_sorted_components(
        &components,
        &orig_index_by_sorted,
        &old_to_new,
        &adjacency,
    );

    Ok(SbomDocument {
        root_name,
        root_version,
        root_metadata,
        root_dependency_indices,
        components,
        dependencies,
        generated_at,
    })
}

fn locked_registry_source(package: &LockedPackage) -> Option<String> {
    match package.source_kind()? {
        Ok(lpm_lockfile::Source::Registry { url }) => Some(url),
        Ok(
            lpm_lockfile::Source::Tarball { .. }
            | lpm_lockfile::Source::Directory { .. }
            | lpm_lockfile::Source::Link { .. }
            | lpm_lockfile::Source::Git { .. },
        )
        | Err(_) => None,
    }
}

struct NeededRegistryEntry {
    key: String,
    version: String,
    integrity: Option<String>,
}

/// Why enriching one locked package from its registry metadata failed. The
/// fetches report nothing themselves, so only the failure the SBOM returns
/// says what it was fetching.
enum PackumentFailure {
    Fetch { name: String, error: LpmError },
    Other(LpmError),
}

impl From<LpmError> for PackumentFailure {
    fn from(error: LpmError) -> Self {
        Self::Other(error)
    }
}

impl PackumentFailure {
    /// The registry's error for a locked package's metadata, under its own
    /// code and naming the package, with what the SBOM was fetching joined
    /// to it or warned when the error can't carry text.
    fn into_error(self) -> LpmError {
        let (name, error) = match self {
            Self::Fetch { name, error } => (name, error),
            Self::Other(error) => return error,
        };
        let (error, unreported) = error
            .with_registry_subject(name.as_str())
            .with_note(format_args!("failed to fetch registry metadata for {name}"));
        if let Some(note) = unreported {
            crate::output::warn(&note);
        }
        error
    }
}

async fn fetch_registry_and_provenance(
    client: &RegistryClient,
    project_dir: &Path,
    packages: &[LockedPackage],
) -> Result<
    (
        BTreeMap<String, ManifestMetadata>,
        BTreeMap<String, Arc<ProvenanceMetadata>>,
    ),
    LpmError,
> {
    let mut grouped: BTreeMap<(String, String), Vec<NeededRegistryEntry>> = BTreeMap::new();
    let mut seen_keys: std::collections::HashSet<(&str, &str, &str, &str)> =
        std::collections::HashSet::with_capacity(packages.len());
    for package in packages {
        let dedup_key = (
            package.name.as_str(),
            package.version.as_str(),
            package.source.as_deref().unwrap_or(""),
            package.integrity.as_deref().unwrap_or(""),
        );
        if !seen_keys.insert(dedup_key) {
            continue;
        }
        let Some(source_url) = locked_registry_source(package) else {
            continue;
        };
        let key = package_artifact_key(package);
        let url = if package.name.starts_with("@lpm.dev/") {
            client.base_url().to_string()
        } else {
            source_url
        };
        grouped
            .entry((url, package.name.clone()))
            .or_default()
            .push(NeededRegistryEntry {
                key,
                version: package.version.clone(),
                integrity: package.integrity.clone(),
            });
    }
    if grouped.is_empty() {
        return Ok((BTreeMap::new(), BTreeMap::new()));
    }

    let origins: Vec<_> = grouped
        .keys()
        .filter_map(|(url, _)| lpm_registry::npmrc::OriginKey::from_request_url(url))
        .collect();
    let context = prepare_locked_read_context(client, project_dir, &origins)?;

    let provenance_ctx = match LpmRoot::from_env() {
        Ok(root) => {
            let cache_root = root.cache_metadata_attestations();
            let http =
                crate::provenance_bundle::ProvenanceHttpClient::build().map_err(|error| {
                    LpmError::Network(format!("failed to build provenance HTTP client: {error}"))
                })?;
            Some((http, cache_root))
        }
        Err(_) => None,
    };

    struct ProvenanceJob {
        key: String,
        url: Arc<str>,
        name: Arc<str>,
        version: String,
        integrity: Option<String>,
        attestation_ref: Option<lpm_registry::AttestationRef>,
    }

    let (prov_tx, prov_rx) =
        tokio::sync::mpsc::channel::<ProvenanceJob>(PROVENANCE_ENRICHMENT_CONCURRENCY * 4);
    let has_provenance_ctx = provenance_ctx.is_some();

    // Stage 1: bounded packument fetches (`PACKUMENT_ENRICHMENT_CONCURRENCY`).
    // Each slot projects only the locked versions, drops the full packument,
    // and enqueues compact provenance jobs onto Stage 2 under bounded
    // backpressure (`PROVENANCE_ENRICHMENT_CONCURRENCY * 4`).
    let stage1 = async move {
        let task_count = grouped.len();
        let results = stream::iter(grouped.into_iter().enumerate().map(
            |(order, ((url, name), needed))| {
                let client = &context.client;
                let route_table = &context.route_table;
                let prov_tx = prov_tx.clone();
                async move {
                    let result: Result<Vec<(String, ManifestMetadata)>, PackumentFailure> = async {
                        let versions = if name.starts_with("@lpm.dev/") {
                            let required_versions: Vec<&str> =
                                needed.iter().map(|entry| entry.version.as_str()).collect();
                            let parsed = lpm_common::PackageName::parse(&name).map_err(
                                |error| match error {
                                    LpmError::InvalidPackageName(reason) => {
                                        LpmError::InvalidPackageName(format!(
                                            "locked package {name}: {reason}"
                                        ))
                                    }
                                    other => other,
                                },
                            )?;
                            client
                                .get_package_manifest_metadata(&parsed, &required_versions)
                                .await
                                .map_err(|error| PackumentFailure::Fetch {
                                    name: name.clone(),
                                    error,
                                })?
                        } else {
                            let destination = format!("{}/{name}", url.trim_end_matches('/'));
                            client
                                .get_manifest_metadata_from(
                                    &url,
                                    &name,
                                    route_table.auth_for_url(&destination),
                                )
                                .await
                                .map_err(|error| PackumentFailure::Fetch {
                                    name: name.clone(),
                                    error,
                                })?
                        };

                        let shared_url: Arc<str> = Arc::from(url.as_str());
                        let shared_name: Arc<str> = Arc::from(name.as_str());
                        let mut manifests = Vec::with_capacity(needed.len());
                        let mut jobs = Vec::with_capacity(if has_provenance_ctx {
                            needed.len()
                        } else {
                            0
                        });
                        for entry in needed {
                            let version_meta = versions.get(&entry.version).ok_or_else(|| {
                                LpmError::Registry(format!(
                                    "registry metadata for {name} does not include locked version {}",
                                    entry.version
                                ))
                            })?;
                            let manifest = extract_manifest_metadata_from_registry(version_meta);
                            if has_provenance_ctx {
                                let attestation_ref = version_meta
                                    .dist
                                    .as_ref()
                                    .and_then(|dist| dist.attestations.clone());
                                jobs.push(ProvenanceJob {
                                    key: entry.key.clone(),
                                    url: Arc::clone(&shared_url),
                                    name: Arc::clone(&shared_name),
                                    version: entry.version,
                                    integrity: entry.integrity,
                                    attestation_ref,
                                });
                            }
                            manifests.push((entry.key, manifest));
                        }
                        drop(versions);
                        for job in jobs {
                            let _ = prov_tx.send(job).await;
                        }
                        Ok(manifests)
                    }
                    .await;
                    (order, result)
                }
            },
        ))
        .buffer_unordered(PACKUMENT_ENRICHMENT_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
        drop(prov_tx);

        type PackumentBatchResult = Result<Vec<(String, ManifestMetadata)>, PackumentFailure>;
        let mut ordered: Vec<Option<PackumentBatchResult>> =
            (0..task_count).map(|_| None).collect();
        for (order, outcome) in results {
            ordered[order] = Some(outcome);
        }
        let mut manifest_by_key = BTreeMap::new();
        for slot in ordered.into_iter().flatten() {
            for (key, manifest) in slot.map_err(PackumentFailure::into_error)? {
                manifest_by_key.insert(key, manifest);
            }
        }
        Ok::<_, LpmError>(manifest_by_key)
    };

    // Stage 2: single globally bounded provenance fetcher (`PROVENANCE_ENRICHMENT_CONCURRENCY`)
    // overlapped with Stage 1 so total in-flight attestation requests never exceed the cap.
    let stage2 = async move {
        let mut provenance_by_key = BTreeMap::new();
        let Some((http, cache_root)) = provenance_ctx.as_ref() else {
            return provenance_by_key;
        };
        let job_stream = stream::unfold(prov_rx, |mut rx| async move {
            rx.recv().await.map(|job| (job, rx))
        });
        let fetched = job_stream
            .map(|job| async move {
                let status = provenance_fetch::map_fetch_result_to_status(
                    &job.name,
                    &job.version,
                    provenance_fetch::fetch_provenance_snapshot(
                        http,
                        cache_root,
                        provenance_fetch::ProvenanceFetchRequest::new(
                            &job.url,
                            &job.name,
                            &job.version,
                            job.integrity.as_deref(),
                            job.attestation_ref.as_ref(),
                        ),
                        None,
                    )
                    .await,
                );
                (job.key, Arc::new(provenance_from_status(status)))
            })
            .buffer_unordered(PROVENANCE_ENRICHMENT_CONCURRENCY)
            .collect::<Vec<_>>()
            .await;
        for (key, provenance) in fetched {
            provenance_by_key.insert(key, provenance);
        }
        provenance_by_key
    };

    let (manifest_result, provenance_by_key) = tokio::join!(stage1, stage2);
    Ok((manifest_result?, provenance_by_key))
}

fn collect_offline_provenance_metadata(
    packages: &[LockedPackage],
    locked_provenance: &BTreeMap<String, lpm_lockfile::LockedProvenance>,
) -> Result<BTreeMap<String, Arc<ProvenanceMetadata>>, LpmError> {
    let mut out = BTreeMap::new();
    let mut cache_candidates = Vec::with_capacity(packages.len());
    let mut seen = BTreeSet::new();
    for package in packages {
        let key = package_artifact_key(package);
        if !seen.insert(key.clone()) {
            continue;
        }
        let Some(registry_source) = locked_registry_source(package) else {
            continue;
        };
        if let Some(evidence) = locked_provenance.get(&package.package_key().lockfile_id()) {
            crate::provenance_bundle::validate_locked_provenance(
                &package.name,
                &package.version,
                package.integrity.as_deref(),
                evidence,
            )?;
            out.insert(
                key,
                Arc::new(ProvenanceMetadata {
                    status: "verified",
                    snapshot: Some(evidence.snapshot.clone()),
                    reason: None,
                }),
            );
            continue;
        }
        cache_candidates.push((key, package, registry_source));
    }
    if cache_candidates.is_empty() {
        return Ok(out);
    }
    let root = match LpmRoot::from_env() {
        Ok(root) => root,
        Err(_) => return Ok(out),
    };
    let cache_root = root.cache_metadata_attestations();

    type CachedProvenanceResult = Result<Option<(String, Arc<ProvenanceMetadata>)>, LpmError>;

    let read_one = |(key, package, registry_source): (String, &LockedPackage, String)| -> CachedProvenanceResult {
        let snapshot = provenance_fetch::read_cached_provenance_snapshot(
            &cache_root,
            &registry_source,
            &package.name,
            &package.version,
            package.integrity.as_deref(),
        )?;
        Ok(snapshot.map(|snapshot| {
            (
                key,
                Arc::new(ProvenanceMetadata {
                    status: "cached",
                    snapshot: Some(snapshot),
                    reason: None,
                }),
            )
        }))
    };

    if cache_candidates.len() >= PROVENANCE_CACHE_PARALLEL_THRESHOLD
        && let Some(pool) = provenance_cache_pool()
    {
        use rayon::prelude::*;
        let results: Vec<CachedProvenanceResult> =
            pool.install(|| cache_candidates.into_par_iter().map(read_one).collect());
        for result in results {
            if let Some((key, provenance)) = result? {
                out.insert(key, provenance);
            }
        }
    } else {
        for candidate in cache_candidates {
            if let Some((key, provenance)) = read_one(candidate)? {
                out.insert(key, provenance);
            }
        }
    }
    Ok(out)
}

fn provenance_from_status(status: ProvenanceStatus) -> ProvenanceMetadata {
    match status {
        ProvenanceStatus::Verified(snapshot) => ProvenanceMetadata {
            status: "verified",
            snapshot: Some(snapshot),
            reason: None,
        },
        ProvenanceStatus::Unverified(snapshot) => ProvenanceMetadata {
            status: "unverified",
            snapshot: Some(snapshot),
            reason: None,
        },
        ProvenanceStatus::Disabled(snapshot) => ProvenanceMetadata {
            status: "disabled",
            snapshot: Some(snapshot),
            reason: None,
        },
        ProvenanceStatus::Absent => ProvenanceMetadata {
            status: "absent",
            snapshot: None,
            reason: None,
        },
        ProvenanceStatus::TransportDegraded => ProvenanceMetadata {
            status: "unknown",
            snapshot: None,
            reason: Some("transport_degraded".to_string()),
        },
        ProvenanceStatus::VerificationRejected { reason } => ProvenanceMetadata {
            status: "rejected",
            snapshot: None,
            reason: Some(reason),
        },
    }
}

#[derive(Serialize)]
struct CyclonedxProperty<'a> {
    name: &'static str,
    value: Cow<'a, str>,
}

#[derive(Serialize)]
struct CyclonedxToolComponent<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    name: &'static str,
    version: &'a str,
}

#[derive(Serialize)]
struct CyclonedxTools<'a> {
    components: [CyclonedxToolComponent<'a>; 1],
}

#[derive(Serialize)]
struct CyclonedxLicenseInner<'a> {
    name: &'a str,
}

#[derive(Serialize)]
struct CyclonedxLicenseEntry<'a> {
    license: CyclonedxLicenseInner<'a>,
}

#[derive(Serialize)]
struct CyclonedxExternalRef<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    url: Cow<'a, str>,
}

#[derive(Serialize)]
struct CyclonedxPatchDiff<'a> {
    url: &'a str,
}

#[derive(Serialize)]
struct CyclonedxPatchEntry<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    diff: CyclonedxPatchDiff<'a>,
}

#[derive(Serialize)]
struct CyclonedxPedigree<'a> {
    patches: [CyclonedxPatchEntry<'a>; 1],
}

#[derive(Serialize)]
struct CyclonedxRootComponent<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(rename = "bom-ref")]
    bom_ref: &'static str,
    name: &'a str,
    version: &'a str,
    purl: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    licenses: Vec<CyclonedxLicenseEntry<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    author: Option<&'a str>,
    #[serde(rename = "externalReferences", skip_serializing_if = "Vec::is_empty")]
    external_references: Vec<CyclonedxExternalRef<'a>>,
}

#[derive(Serialize)]
struct CyclonedxMetadata<'a> {
    timestamp: &'a str,
    tools: CyclonedxTools<'a>,
    component: CyclonedxRootComponent<'a>,
    properties: [CyclonedxProperty<'a>; 2],
}

#[derive(Serialize)]
struct CyclonedxComponent<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(rename = "bom-ref")]
    bom_ref: &'a str,
    name: &'a str,
    version: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    purl: Option<&'a str>,
    scope: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    licenses: Vec<CyclonedxLicenseEntry<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    author: Option<&'a str>,
    #[serde(rename = "externalReferences", skip_serializing_if = "Vec::is_empty")]
    external_references: Vec<CyclonedxExternalRef<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pedigree: Option<CyclonedxPedigree<'a>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    properties: Vec<CyclonedxProperty<'a>>,
}

struct CyclonedxDependsOn<'a> {
    components: &'a [SbomComponent],
    indices: &'a [usize],
}

impl Serialize for CyclonedxDependsOn<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut sequence = serializer.serialize_seq(Some(self.indices.len()))?;
        for &idx in self.indices {
            sequence.serialize_element(&self.components[idx].bom_ref)?;
        }
        sequence.end()
    }
}

#[derive(Serialize)]
struct CyclonedxDependency<'a> {
    #[serde(rename = "ref")]
    reference: &'a str,
    #[serde(rename = "dependsOn")]
    depends_on: CyclonedxDependsOn<'a>,
}

struct CyclonedxDocument<'a>(&'a SbomDocument);

impl Serialize for CyclonedxDocument<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let document = self.0;
        let schema_version = SBOM_SCHEMA_VERSION.to_string();
        let metadata = CyclonedxMetadata {
            component: cyclonedx_root_component(document, "lpm:root"),
            properties: [
                CyclonedxProperty {
                    name: "lpm:sbom:schemaVersion",
                    value: Cow::Borrowed(&schema_version),
                },
                CyclonedxProperty {
                    name: "lpm:sbom:source",
                    value: Cow::Borrowed("lpm.lock"),
                },
            ],
            timestamp: &document.generated_at,
            tools: CyclonedxTools {
                components: [CyclonedxToolComponent {
                    name: "lpm-rs",
                    kind: "application",
                    version: crate::build_version::version(),
                }],
            },
        };

        let mut map = serializer.serialize_map(Some(8))?;
        map.serialize_entry("$schema", "http://cyclonedx.org/schema/bom-1.7.schema.json")?;
        map.serialize_entry("bomFormat", "CycloneDX")?;
        map.serialize_entry("specVersion", CYCLONEDX_SPEC_VERSION)?;
        map.serialize_entry("serialNumber", &document_serial("cyclonedx", document))?;
        map.serialize_entry("version", &1)?;
        map.serialize_entry("metadata", &metadata)?;
        map.serialize_entry("components", &CyclonedxComponents(&document.components))?;
        map.serialize_entry("dependencies", &CyclonedxDependencies(document))?;
        map.end()
    }
}

struct CyclonedxComponents<'a>(&'a [SbomComponent]);

impl Serialize for CyclonedxComponents<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut sequence = serializer.serialize_seq(Some(self.0.len()))?;
        for component in self.0 {
            sequence.serialize_element(&cyclonedx_component(component))?;
        }
        sequence.end()
    }
}

struct CyclonedxDependencies<'a>(&'a SbomDocument);

impl Serialize for CyclonedxDependencies<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let document = self.0;
        let mut sequence = serializer.serialize_seq(Some(document.dependencies.len() + 1))?;
        sequence.serialize_element(&CyclonedxDependency {
            depends_on: CyclonedxDependsOn {
                components: &document.components,
                indices: &document.root_dependency_indices,
            },
            reference: "lpm:root",
        })?;
        for (source_idx, target_indices) in &document.dependencies {
            sequence.serialize_element(&CyclonedxDependency {
                depends_on: CyclonedxDependsOn {
                    components: &document.components,
                    indices: target_indices,
                },
                reference: &document.components[*source_idx].bom_ref,
            })?;
        }
        sequence.end()
    }
}

fn collect_cyclonedx_external_refs(metadata: &ManifestMetadata) -> Vec<CyclonedxExternalRef<'_>> {
    let cap = usize::from(metadata.homepage.is_some()) + usize::from(metadata.repository.is_some());
    let mut refs = Vec::with_capacity(cap);
    if let Some(homepage) = &metadata.homepage {
        refs.push(CyclonedxExternalRef {
            kind: "website",
            url: sanitize_sbom_url(homepage),
        });
    }
    if let Some(repository) = &metadata.repository {
        refs.push(CyclonedxExternalRef {
            kind: "vcs",
            url: sanitize_sbom_url(repository),
        });
    }
    refs
}

fn cyclonedx_root_component<'a>(
    document: &'a SbomDocument,
    bom_ref: &'static str,
) -> CyclonedxRootComponent<'a> {
    CyclonedxRootComponent {
        author: document.root_metadata.author.as_deref(),
        bom_ref,
        description: document.root_metadata.description.as_deref(),
        external_references: collect_cyclonedx_external_refs(&document.root_metadata),
        licenses: document
            .root_metadata
            .licenses
            .iter()
            .map(|license| CyclonedxLicenseEntry {
                license: CyclonedxLicenseInner { name: license },
            })
            .collect(),
        name: &document.root_name,
        purl: purl_for_package(&document.root_name, &document.root_version),
        kind: "application",
        version: &document.root_version,
    }
}

fn cyclonedx_component(component: &SbomComponent) -> CyclonedxComponent<'_> {
    let mut external_references = collect_cyclonedx_external_refs(&component.metadata);
    if let Some(tarball) = recorded_tarball_url(&component.package) {
        external_references.push(CyclonedxExternalRef {
            kind: "distribution",
            url: Cow::Borrowed(tarball),
        });
    }

    let mut properties = Vec::with_capacity(8);
    if let Some(source) = &component.package.source {
        properties.push(CyclonedxProperty {
            name: "lpm:source",
            value: sanitize_sbom_source(source),
        });
    }
    if let Some(integrity) = &component.package.integrity {
        properties.push(CyclonedxProperty {
            name: "lpm:integrity",
            value: Cow::Borrowed(integrity),
        });
    }
    let pedigree = component.patch.as_ref().map(|patch| {
        properties.push(CyclonedxProperty {
            name: "lpm:patch:path",
            value: Cow::Borrowed(&patch.path),
        });
        if let Some(original_integrity) = patch.original_integrity.as_deref() {
            properties.push(CyclonedxProperty {
                name: "lpm:patch:originalIntegrity",
                value: Cow::Borrowed(original_integrity),
            });
        }
        properties.push(CyclonedxProperty {
            name: "lpm:patch:sha256",
            value: Cow::Borrowed(&patch.patch_sha256),
        });
        properties.push(CyclonedxProperty {
            name: "lpm:patched",
            value: Cow::Borrowed("true"),
        });
        CyclonedxPedigree {
            patches: [CyclonedxPatchEntry {
                diff: CyclonedxPatchDiff { url: &patch.path },
                kind: "unofficial",
            }],
        }
    });
    if let Some(provenance) = &component.provenance {
        properties.push(CyclonedxProperty {
            name: "lpm:provenance:status",
            value: Cow::Borrowed(provenance.status),
        });
        if let Some(reason) = &provenance.reason {
            properties.push(CyclonedxProperty {
                name: "lpm:provenance:reason",
                value: Cow::Borrowed(reason),
            });
        }
        if let Some(snapshot) = &provenance.snapshot {
            if let Some(publisher) = &snapshot.publisher {
                properties.push(CyclonedxProperty {
                    name: "lpm:provenance:publisher",
                    value: Cow::Borrowed(publisher),
                });
            }
            if let Some(workflow_path) = &snapshot.workflow_path {
                properties.push(CyclonedxProperty {
                    name: "lpm:provenance:workflowPath",
                    value: Cow::Borrowed(workflow_path),
                });
            }
            if let Some(workflow_ref) = &snapshot.workflow_ref {
                properties.push(CyclonedxProperty {
                    name: "lpm:provenance:workflowRef",
                    value: Cow::Borrowed(workflow_ref),
                });
            }
            if let Some(cert) = &snapshot.attestation_cert_sha256 {
                properties.push(CyclonedxProperty {
                    name: "lpm:provenance:attestationCertSha256",
                    value: Cow::Borrowed(cert),
                });
            }
        }
    }

    CyclonedxComponent {
        author: component.metadata.author.as_deref(),
        bom_ref: &component.bom_ref,
        description: component.metadata.description.as_deref(),
        external_references,
        licenses: component
            .metadata
            .licenses
            .iter()
            .map(|license| CyclonedxLicenseEntry {
                license: CyclonedxLicenseInner { name: license },
            })
            .collect(),
        name: &component.package.name,
        pedigree,
        properties,
        purl: component.purl.as_deref(),
        scope: component.scope.as_str(),
        kind: "library",
        version: &component.package.version,
    }
}

#[derive(Serialize)]
struct SpdxCreationInfo<'a> {
    created: &'a str,
    creators: [String; 1],
}

#[derive(Serialize)]
struct SpdxExternalRef<'a> {
    #[serde(rename = "referenceCategory")]
    reference_category: &'static str,
    #[serde(rename = "referenceType")]
    reference_type: &'static str,
    #[serde(rename = "referenceLocator")]
    reference_locator: Cow<'a, str>,
}

#[derive(Serialize)]
struct SpdxPackage<'a> {
    name: &'a str,
    #[serde(rename = "SPDXID")]
    spdx_id: &'a str,
    #[serde(rename = "versionInfo")]
    version_info: &'a str,
    #[serde(rename = "downloadLocation")]
    download_location: Cow<'a, str>,
    #[serde(rename = "filesAnalyzed")]
    files_analyzed: bool,
    #[serde(rename = "licenseConcluded")]
    license_concluded: &'a str,
    #[serde(rename = "licenseDeclared")]
    license_declared: &'a str,
    #[serde(rename = "copyrightText")]
    copyright_text: &'static str,
    #[serde(rename = "externalRefs", skip_serializing_if = "Vec::is_empty")]
    external_refs: Vec<SpdxExternalRef<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
    #[serde(rename = "licenseComments", skip_serializing_if = "Option::is_none")]
    license_comments: Option<String>,
    #[serde(rename = "attributionTexts", skip_serializing_if = "Vec::is_empty")]
    attribution_texts: Vec<String>,
}

#[derive(Serialize)]
struct SpdxRelationship<'a> {
    #[serde(rename = "spdxElementId")]
    spdx_element_id: &'a str,
    #[serde(rename = "relationshipType")]
    relationship_type: &'static str,
    #[serde(rename = "relatedSpdxElement")]
    related_spdx_element: &'a str,
}

struct SpdxDocument<'a>(&'a SbomDocument);

impl Serialize for SpdxDocument<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let document = self.0;
        let creation_info = SpdxCreationInfo {
            created: &document.generated_at,
            creators: [format!("Tool: lpm-rs-{}", crate::build_version::version())],
        };

        let mut map = serializer.serialize_map(Some(8))?;
        map.serialize_entry("spdxVersion", SPDX_SPEC_VERSION)?;
        map.serialize_entry("dataLicense", "CC0-1.0")?;
        map.serialize_entry("SPDXID", "SPDXRef-DOCUMENT")?;
        map.serialize_entry("name", &document.root_name)?;
        map.serialize_entry("documentNamespace", &document_namespace(document))?;
        map.serialize_entry("creationInfo", &creation_info)?;
        map.serialize_entry("packages", &SpdxPackages(document))?;
        map.serialize_entry("relationships", &SpdxRelationships { document })?;
        map.end()
    }
}

struct SpdxPackages<'a>(&'a SbomDocument);

impl Serialize for SpdxPackages<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let document = self.0;
        let mut spdx_expr_cache: HashMap<String, bool> = HashMap::with_capacity(32);
        let mut sequence = serializer.serialize_seq(Some(document.components.len() + 1))?;

        let root_declared = license_declared_cached(&document.root_metadata, &mut spdx_expr_cache);
        let root_comments = spdx_license_comments(&document.root_metadata, &root_declared);
        let root_purl = purl_for_package(&document.root_name, &document.root_version);
        sequence.serialize_element(&SpdxPackage {
            spdx_id: "SPDXRef-RootPackage",
            attribution_texts: Vec::new(),
            copyright_text: "NOASSERTION",
            description: None,
            download_location: Cow::Borrowed("NOASSERTION"),
            external_refs: vec![SpdxExternalRef {
                reference_category: "PACKAGE-MANAGER",
                reference_locator: Cow::Borrowed(&root_purl),
                reference_type: "purl",
            }],
            files_analyzed: false,
            license_comments: root_comments,
            license_concluded: &root_declared,
            license_declared: &root_declared,
            name: &document.root_name,
            version_info: &document.root_version,
        })?;

        for component in &document.components {
            let declared = license_declared_cached(&component.metadata, &mut spdx_expr_cache);
            let license_comments = spdx_license_comments(&component.metadata, &declared);
            let attribution_texts = spdx_attribution(component);
            let external_refs = component
                .purl
                .as_deref()
                .map(|purl| {
                    vec![SpdxExternalRef {
                        reference_category: "PACKAGE-MANAGER",
                        reference_locator: Cow::Borrowed(purl),
                        reference_type: "purl",
                    }]
                })
                .unwrap_or_default();
            sequence.serialize_element(&SpdxPackage {
                spdx_id: &component.spdx_id,
                attribution_texts,
                copyright_text: "NOASSERTION",
                description: component.metadata.description.as_deref(),
                download_location: spdx_download_location(&component.package),
                external_refs,
                files_analyzed: false,
                license_comments,
                license_concluded: &declared,
                license_declared: &declared,
                name: &component.package.name,
                version_info: &component.package.version,
            })?;
        }
        sequence.end()
    }
}

struct SpdxRelationships<'a> {
    document: &'a SbomDocument,
}

impl Serialize for SpdxRelationships<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let root_spdx_id = "SPDXRef-RootPackage";
        let components = &self.document.components;
        let mut sequence = serializer.serialize_seq(None)?;
        sequence.serialize_element(&SpdxRelationship {
            related_spdx_element: root_spdx_id,
            relationship_type: "DESCRIBES",
            spdx_element_id: "SPDXRef-DOCUMENT",
        })?;
        for &dep_idx in &self.document.root_dependency_indices {
            sequence.serialize_element(&SpdxRelationship {
                related_spdx_element: &components[dep_idx].spdx_id,
                relationship_type: "DEPENDS_ON",
                spdx_element_id: root_spdx_id,
            })?;
        }
        for (source_idx, target_indices) in &self.document.dependencies {
            let source_spdx_id = &components[*source_idx].spdx_id;
            for &target_idx in target_indices {
                sequence.serialize_element(&SpdxRelationship {
                    related_spdx_element: &components[target_idx].spdx_id,
                    relationship_type: "DEPENDS_ON",
                    spdx_element_id: source_spdx_id,
                })?;
            }
        }
        sequence.end()
    }
}

/// The package's locked tarball URL, unless it has a query or a fragment: a
/// lockfile an older LPM CLI wrote can hold a signed download URL there.
fn recorded_tarball_url(package: &lpm_lockfile::LockedPackage) -> Option<&str> {
    package
        .tarball
        .as_deref()
        .filter(|url| lpm_lockfile::is_recordable_tarball_hint(url))
}

fn sanitize_sbom_url(raw: &str) -> Cow<'_, str> {
    if let Some((_, rest)) = raw.split_once('+')
        && rest.contains("://")
    {
        return sanitize_sbom_source(raw);
    }
    if (raw.starts_with("https://") || raw.starts_with("http://"))
        && !raw.bytes().any(|b| matches!(b, b'@' | b'?'))
    {
        return Cow::Borrowed(raw);
    }
    let Ok(mut parsed) = reqwest::Url::parse(raw) else {
        return Cow::Borrowed(raw);
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return Cow::Borrowed(raw);
    }
    if parsed.username().is_empty() && parsed.password().is_none() && parsed.query().is_none() {
        return Cow::Borrowed(raw);
    }
    let _ = parsed.set_username("");
    let _ = parsed.set_password(None);
    parsed.set_query(None);
    Cow::Owned(parsed.into())
}

pub(super) fn sanitize_sbom_source(source: &str) -> Cow<'_, str> {
    let Some((prefix, raw_url)) = source.split_once('+') else {
        return Cow::Borrowed(source);
    };
    let keep_fragment = prefix.eq_ignore_ascii_case("git");
    if raw_url.starts_with("https://") || raw_url.starts_with("http://") {
        let has_sensitive = if keep_fragment {
            raw_url.bytes().any(|b| matches!(b, b'@' | b'?'))
        } else {
            raw_url.bytes().any(|b| matches!(b, b'@' | b'?' | b'#'))
        };
        if !has_sensitive {
            return Cow::Borrowed(source);
        }
    }
    let Ok(mut parsed) = reqwest::Url::parse(raw_url) else {
        return Cow::Borrowed(source);
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return Cow::Borrowed(source);
    }
    if parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.query().is_none()
        && (keep_fragment || parsed.fragment().is_none())
    {
        return Cow::Borrowed(source);
    }
    let _ = parsed.set_username("");
    let _ = parsed.set_password(None);
    parsed.set_query(None);
    if !keep_fragment {
        parsed.set_fragment(None);
    }
    Cow::Owned(format!("{prefix}+{parsed}"))
}

fn spdx_attribution(component: &SbomComponent) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(source) = &component.package.source {
        let sanitized = sanitize_sbom_source(source);
        out.push(format!("lpm:source={sanitized}"));
    }
    if let Some(integrity) = &component.package.integrity {
        out.push(format!("lpm:integrity={integrity}"));
    }
    if let Some(patch) = &component.patch {
        out.push(format!("lpm:patch:path={}", patch.path));
        if let Some(original_integrity) = patch.original_integrity.as_deref() {
            out.push(format!("lpm:patch:originalIntegrity={original_integrity}"));
        }
        out.push(format!("lpm:patch:sha256={}", patch.patch_sha256));
    }
    if let Some(provenance) = &component.provenance {
        out.push(format!("lpm:provenance:status={}", provenance.status));
        if let Some(snapshot) = &provenance.snapshot {
            if let Some(publisher) = &snapshot.publisher {
                out.push(format!("lpm:provenance:publisher={publisher}"));
            }
            if let Some(workflow_path) = &snapshot.workflow_path {
                out.push(format!("lpm:provenance:workflowPath={workflow_path}"));
            }
        }
    }
    out
}

fn dependency_graph_from_sorted_components(
    components: &[SbomComponent],
    orig_index_by_sorted: &[usize],
    old_to_new: &[usize],
    adjacency: &[Vec<usize>],
) -> Vec<(usize, Vec<usize>)> {
    let mut out: Vec<(usize, Vec<usize>)> = Vec::with_capacity(components.len());
    for (sorted_idx, &orig_idx) in orig_index_by_sorted.iter().enumerate() {
        let mut edges: Vec<usize> = adjacency[orig_idx]
            .iter()
            .map(|&target| old_to_new[target])
            .collect();
        edges.sort_unstable();
        edges.dedup_by(|a, b| components[*a].bom_ref == components[*b].bom_ref);
        if let Some(last) = out.last_mut()
            && components[last.0].bom_ref == components[sorted_idx].bom_ref
        {
            *last = (sorted_idx, edges);
        } else {
            out.push((sorted_idx, edges));
        }
    }
    out
}

fn purl_for_package(name: &str, version: &str) -> String {
    lpm_common::npm_package_purl(name, version)
}

fn generic_purl_with_qualifier(
    name: &str,
    version: &str,
    qualifier_key: &str,
    qualifier_value: &str,
) -> String {
    let encoded_version = urlencoding::encode(version);
    let encoded_qualifier = urlencoding::encode(qualifier_value);
    if let Some((scope, pkg)) = name.strip_prefix('@').and_then(|rest| rest.split_once('/')) {
        format!(
            "pkg:generic/%40{}/{}@{}?{qualifier_key}={encoded_qualifier}",
            urlencoding::encode(scope),
            urlencoding::encode(pkg),
            encoded_version,
        )
    } else {
        format!(
            "pkg:generic/{}@{}?{qualifier_key}={encoded_qualifier}",
            urlencoding::encode(name),
            encoded_version,
        )
    }
}

/// Sanitize a `git+...` lockfile source into `(base_url, optional_revision)`
/// for remote git schemes only, stripping credentials and query strings.
fn sanitized_remote_git_parts(source: &str) -> Option<(String, Option<String>)> {
    let raw_after_prefix = source.strip_prefix("git+")?;
    if raw_after_prefix.contains('?') {
        // Check if query appears before any `#` fragment.
        let before_frag = raw_after_prefix
            .split_once('#')
            .map_or(raw_after_prefix, |(before, _)| before);
        if before_frag.contains('?') {
            return None;
        }
    }
    let sanitized = sanitize_sbom_source(source);
    let rest = sanitized.strip_prefix("git+")?;
    let (base_raw, rev) = match rest.split_once('#') {
        Some((base, fragment)) => (
            base,
            (!fragment.is_empty() && !fragment.bytes().any(|b| b <= 0x20 || b == 0x7f))
                .then(|| fragment.to_string()),
        ),
        None => (rest, None),
    };
    if base_raw.bytes().any(|b| b < 0x20 || b == 0x7f) || base_raw.contains(['?', '#']) {
        return None;
    }
    let parsed = reqwest::Url::parse(base_raw).ok()?;
    if !matches!(parsed.scheme(), "http" | "https" | "ssh" | "git")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    Some((parsed.into(), rev))
}

fn github_owner_repo(base_url: &str) -> Option<(String, String)> {
    let parsed = reqwest::Url::parse(base_url).ok()?;
    let host = parsed.host_str()?;
    let host = host.strip_prefix("www.").unwrap_or(host);
    if !host.eq_ignore_ascii_case("github.com") {
        return None;
    }
    let trimmed = parsed.path().trim_matches('/');
    let mut segments = trimmed.split('/');
    let owner = segments.next()?;
    let repo_raw = segments.next()?;
    if segments.next().is_some() || owner.is_empty() {
        return None;
    }
    let repo = repo_raw.strip_suffix(".git").unwrap_or(repo_raw);
    if repo.is_empty() {
        return None;
    }
    Some((owner.to_ascii_lowercase(), repo.to_ascii_lowercase()))
}

fn sanitized_remote_tarball_url(source: &str) -> Option<String> {
    let raw_url = source.strip_prefix("tarball+")?;
    if raw_url.contains('?') {
        return None;
    }
    let sanitized = sanitize_sbom_source(source);
    let url = sanitized.strip_prefix("tarball+")?;
    lpm_lockfile::is_recordable_tarball_hint(url).then(|| url.to_string())
}

fn purl_for_locked_package(package: &LockedPackage) -> Option<String> {
    let Some(source) = package.source.as_deref() else {
        return Some(purl_for_package(&package.name, &package.version));
    };
    if source.starts_with("registry+") {
        return Some(purl_for_package(&package.name, &package.version));
    }
    if source.starts_with("directory+")
        || source.starts_with("link+")
        || source.starts_with("file:")
        || source.starts_with("link:")
        || source.starts_with("workspace+")
    {
        return None;
    }
    if source.starts_with("git+") {
        let (base_url, rev) = sanitized_remote_git_parts(source)?;
        if let Some((owner, repo)) = github_owner_repo(&base_url) {
            return Some(match rev {
                Some(rev) => format!(
                    "pkg:github/{}/{}@{}",
                    urlencoding::encode(&owner),
                    urlencoding::encode(&repo),
                    urlencoding::encode(&rev),
                ),
                None => format!(
                    "pkg:github/{}/{}",
                    urlencoding::encode(&owner),
                    urlencoding::encode(&repo),
                ),
            });
        }
        let vcs_url = match rev {
            Some(rev) => format!("git+{base_url}@{rev}"),
            None => format!("git+{base_url}"),
        };
        return Some(generic_purl_with_qualifier(
            &package.name,
            &package.version,
            "vcs_url",
            &vcs_url,
        ));
    }
    if source.starts_with("tarball+") {
        let url = sanitized_remote_tarball_url(source)?;
        return match crate::npm_public_source::public_npm_tarball(&url) {
            crate::npm_public_source::PublicNpmTarball::Release { name, version } => {
                Some(purl_for_package(&name, &version))
            }
            crate::npm_public_source::PublicNpmTarball::Elsewhere
            | crate::npm_public_source::PublicNpmTarball::Unrecognized => Some(
                generic_purl_with_qualifier(&package.name, &package.version, "download_url", &url),
            ),
        };
    }
    Some(purl_for_package(&package.name, &package.version))
}

fn spdx_download_location(package: &LockedPackage) -> Cow<'_, str> {
    let Some(source) = package.source.as_deref() else {
        return Cow::Borrowed(recorded_tarball_url(package).unwrap_or("NOASSERTION"));
    };
    if source.starts_with("registry+") {
        return Cow::Borrowed(recorded_tarball_url(package).unwrap_or("NOASSERTION"));
    }
    if source.starts_with("git+") {
        if let Some((base_url, rev)) = sanitized_remote_git_parts(source) {
            return Cow::Owned(match rev {
                Some(rev) => format!("git+{base_url}@{rev}"),
                None => format!("git+{base_url}"),
            });
        }
        return Cow::Borrowed("NOASSERTION");
    }
    if source.starts_with("tarball+") {
        if let Some(url) = sanitized_remote_tarball_url(source) {
            return Cow::Owned(url);
        }
        return Cow::Borrowed("NOASSERTION");
    }
    if source.starts_with("directory+")
        || source.starts_with("link+")
        || source.starts_with("file:")
        || source.starts_with("link:")
        || source.starts_with("workspace+")
    {
        return Cow::Borrowed("NOASSERTION");
    }
    Cow::Borrowed(recorded_tarball_url(package).unwrap_or("NOASSERTION"))
}

fn package_refs_for_sbom(package: &LockedPackage, include_spdx_id: bool) -> (String, String) {
    let mut hasher = Sha256::new();
    hasher.update(package.name.as_bytes());
    hasher.update([0]);
    hasher.update(package.version.as_bytes());
    hasher.update([0]);
    let sanitized_source = package.source.as_deref().map(sanitize_sbom_source);
    hasher.update(sanitized_source.as_deref().unwrap_or("").as_bytes());
    if let Some(instance_id) = package.instance_id {
        hasher.update([0]);
        hasher.update(instance_id.as_bytes());
    }
    let digest = hex::encode(hasher.finalize());
    let name_frag = sanitize_ref_fragment(&package.name);
    let version_frag = sanitize_ref_fragment(&package.version);
    let bom_ref = format!("lpm:component:{name_frag}@{version_frag}:{}", &digest[..16]);
    let spdx_id = if include_spdx_id {
        format!(
            "SPDXRef-Package-{name_frag}-{version_frag}-{}",
            &digest[..12]
        )
    } else {
        String::new()
    };
    (bom_ref, spdx_id)
}

#[cfg(test)]
fn bom_ref_for_package(package: &LockedPackage) -> String {
    package_refs_for_sbom(package, false).0
}

#[cfg(test)]
fn spdx_id_for_package(package: &LockedPackage) -> String {
    package_refs_for_sbom(package, true).1
}

fn sanitize_ref_fragment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_was_dash = false;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() || ch == '.' {
            out.push(ch);
            prev_was_dash = false;
        } else if !out.is_empty() && !prev_was_dash {
            out.push('-');
            prev_was_dash = true;
        }
    }
    if out.ends_with('-') {
        out.pop();
    }
    out
}

const SPDX_23_PARSE_MODE: spdx::ParseMode = spdx::ParseMode {
    allow_postfix_plus_on_gpl: true,
    allow_deprecated: true,
    ..spdx::ParseMode::STRICT
};

fn license_declared_cached(
    metadata: &ManifestMetadata,
    spdx_valid_cache: &mut HashMap<String, bool>,
) -> String {
    let expression = license_expression_from_list(&metadata.licenses);
    if expression == "NONE" || expression == "NOASSERTION" {
        return expression;
    }
    let is_valid = if let Some(&valid) = spdx_valid_cache.get(&expression) {
        valid
    } else {
        let valid =
            spdx::Expression::parse_mode(&expression, SPDX_23_PARSE_MODE).is_ok_and(|parsed| {
                parsed
                    .requirements()
                    .all(|requirement| requirement.req.license.id().is_some())
            });
        spdx_valid_cache.insert(expression.clone(), valid);
        valid
    };
    if is_valid {
        expression
    } else {
        "NOASSERTION".to_string()
    }
}

fn spdx_license_comments(metadata: &ManifestMetadata, declared: &str) -> Option<String> {
    if !metadata.licenses.is_empty() && declared == "NOASSERTION" {
        Some(format!(
            "Package manifest declarations: {}",
            metadata.licenses.join("; ")
        ))
    } else {
        None
    }
}

fn document_serial(kind: &str, document: &SbomDocument) -> String {
    format!("urn:uuid:{}", pseudo_uuid(kind, document))
}

fn document_namespace(document: &SbomDocument) -> String {
    format!(
        "https://lpm.dev/sbom/{}/{}",
        sanitize_ref_fragment(&document.root_name),
        pseudo_uuid("spdx", document)
    )
}

fn pseudo_uuid(kind: &str, document: &SbomDocument) -> String {
    let mut hasher = Sha256::new();
    hasher.update(kind.as_bytes());
    hasher.update([0]);
    hasher.update(document.root_name.as_bytes());
    hasher.update([0]);
    hasher.update(document.root_version.as_bytes());
    for component in &document.components {
        hasher.update([0]);
        hasher.update(component.bom_ref.as_bytes());
    }
    let digest = hasher.finalize();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = hex::encode(bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

fn emit_sbom(
    project_dir: &Path,
    document: &SbomDocument,
    format: SbomFormat,
    output: Option<&Path>,
) -> Result<(), LpmError> {
    if let Some(path) = output {
        let output_path = normalized_output_path(project_dir, path)?;
        let (directory, file_name) = open_output_parent(&output_path)?;
        let file = open_output_file_nofollow(&directory, &file_name)?;
        write_sbom_json(BufWriter::with_capacity(64 * 1024, file), document, format)?;
    } else {
        let stdout = std::io::stdout();
        match write_sbom_json(
            BufWriter::with_capacity(64 * 1024, stdout.lock()),
            document,
            format,
        ) {
            Ok(()) => {}
            Err(LpmError::Io(error)) if error.kind() == std::io::ErrorKind::BrokenPipe => {
                return Err(LpmError::StdoutBrokenPipe);
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn write_sbom_json(
    mut writer: impl std::io::Write,
    document: &SbomDocument,
    format: SbomFormat,
) -> Result<(), LpmError> {
    let result = match format {
        SbomFormat::Cyclonedx => {
            serde_json::to_writer_pretty(&mut writer, &CyclonedxDocument(document))
        }
        SbomFormat::Spdx => serde_json::to_writer_pretty(&mut writer, &SpdxDocument(document)),
    };
    result.map_err(|error| crate::output::json_output_error(error, "failed to serialize SBOM"))?;
    std::io::Write::write_all(&mut writer, b"\n").map_err(LpmError::Io)?;
    std::io::Write::flush(&mut writer).map_err(LpmError::Io)
}

fn normalized_output_path(project_dir: &Path, output: &Path) -> Result<PathBuf, LpmError> {
    let path = if output.is_absolute() {
        output.to_path_buf()
    } else {
        project_dir.join(output)
    };
    if !path.is_absolute() {
        return Err(LpmError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("SBOM output path is not absolute: {}", path.display()),
        )));
    }

    let mut normalized = PathBuf::with_capacity(path.as_os_str().len());
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {
                normalized.push(component.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err(LpmError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "SBOM output escapes the filesystem root: {}",
                            path.display()
                        ),
                    )));
                }
            }
        }
    }
    Ok(normalized)
}

fn open_output_parent(path: &Path) -> Result<(cap_std::fs::Dir, OsString), LpmError> {
    use cap_fs_ext::DirExt as _;

    let file_name = path
        .file_name()
        .filter(|name| !name.is_empty())
        .ok_or_else(|| {
            LpmError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("SBOM output has no file name: {}", path.display()),
            ))
        })?
        .to_os_string();
    let parent_path = path.parent().ok_or_else(|| {
        LpmError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("SBOM output has no parent: {}", path.display()),
        ))
    })?;
    let root = parent_path
        .ancestors()
        .last()
        .filter(|ancestor| !ancestor.as_os_str().is_empty())
        .ok_or_else(|| {
            LpmError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("SBOM output has no filesystem root: {}", path.display()),
            ))
        })?;
    let mut directory = cap_std::fs::Dir::open_ambient_dir(root, cap_std::ambient_authority())
        .map_err(LpmError::Io)?;
    let relative_parent = parent_path.strip_prefix(root).map_err(|error| {
        LpmError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "invalid SBOM output parent {}: {error}",
                parent_path.display()
            ),
        ))
    })?;
    for component in relative_parent.components() {
        let Component::Normal(name) = component else {
            return Err(LpmError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("unsafe SBOM output parent: {}", parent_path.display()),
            )));
        };
        directory = match directory.open_dir_nofollow(name) {
            Ok(child) => child,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match directory.create_dir(name) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(LpmError::Io(error)),
                }
                directory.open_dir_nofollow(name).map_err(LpmError::Io)?
            }
            Err(error) => return Err(LpmError::Io(error)),
        };
        let metadata = directory.dir_metadata().map_err(LpmError::Io)?;
        if !metadata.is_dir() || capability_metadata_is_link_or_reparse(&metadata) {
            return Err(LpmError::Io(std::io::Error::other(format!(
                "refusing linked SBOM output parent at {}",
                parent_path.display()
            ))));
        }
    }
    Ok((directory, file_name))
}

fn open_output_file_nofollow(
    directory: &cap_std::fs::Dir,
    file_name: &std::ffi::OsStr,
) -> Result<cap_std::fs::File, LpmError> {
    use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _};

    let mut options = cap_std::fs::OpenOptions::new();
    options.write(true).create(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = directory
        .open_with(file_name, &options)
        .map_err(LpmError::Io)?;
    let metadata = file.metadata().map_err(LpmError::Io)?;
    if !metadata.is_file() || capability_metadata_is_link_or_reparse(&metadata) {
        return Err(LpmError::Io(std::io::Error::other(
            "refusing SBOM output that is not a regular file",
        )));
    }
    file.set_len(0).map_err(LpmError::Io)?;
    Ok(file)
}

#[cfg(not(windows))]
fn capability_metadata_is_link_or_reparse(metadata: &cap_std::fs::Metadata) -> bool {
    metadata.is_symlink()
}

#[cfg(windows)]
fn capability_metadata_is_link_or_reparse(metadata: &cap_std::fs::Metadata) -> bool {
    use cap_std::fs::MetadataExt as _;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn purl_encodes_scoped_npm_names() {
        assert_eq!(
            purl_for_package("@scope/pkg", "1.2.3"),
            "pkg:npm/%40scope/pkg@1.2.3"
        );
    }

    #[test]
    fn manifest_metadata_extracts_common_package_json_shapes() {
        let value = json!({
            "description": "demo",
            "license": { "type": "MIT" },
            "licenses": ["Apache-2.0"],
            "homepage": "https://example.test",
            "repository": { "url": "git+https://example.test/repo.git" },
            "author": { "name": "Alice" }
        });

        let metadata = extract_manifest_metadata(&value);
        assert_eq!(metadata.description.as_deref(), Some("demo"));
        assert_eq!(
            metadata.licenses,
            vec!["Apache-2.0".to_string(), "MIT".to_string()]
        );
        assert_eq!(metadata.homepage.as_deref(), Some("https://example.test"));
        assert_eq!(
            metadata.repository.as_deref(),
            Some("git+https://example.test/repo.git")
        );
        assert_eq!(metadata.author.as_deref(), Some("Alice"));
    }

    #[test]
    fn sanitize_sbom_source_strips_secrets_and_keeps_git_commit_fragment() {
        assert_eq!(
            sanitize_sbom_source("tarball+https://user:secret@cdn.example/pkg.tgz?sig=tok#frag"),
            "tarball+https://cdn.example/pkg.tgz"
        );
        assert_eq!(
            sanitize_sbom_source(
                "git+https://user:secret@github.com/org/repo.git?token=abc#0123456789abcdef0123456789abcdef01234567"
            ),
            "git+https://github.com/org/repo.git#0123456789abcdef0123456789abcdef01234567"
        );
        assert_eq!(
            sanitize_sbom_source("registry+https://registry.npmjs.org"),
            "registry+https://registry.npmjs.org"
        );
        assert_eq!(
            sanitize_sbom_source("file:./vendor/local.tgz"),
            "file:./vendor/local.tgz"
        );
        assert_eq!(
            sanitize_sbom_url("https://token@github.com/org/repo?secret=1"),
            "https://github.com/org/repo"
        );

        let secret_pkg = LockedPackage {
            name: "demo".into(),
            version: "1.0.0".into(),
            source: Some("tarball+https://user:secret@cdn.example/pkg.tgz?sig=tok".into()),
            ..Default::default()
        };
        let clean_pkg = LockedPackage {
            name: "demo".into(),
            version: "1.0.0".into(),
            source: Some("tarball+https://cdn.example/pkg.tgz".into()),
            ..Default::default()
        };
        assert_eq!(
            bom_ref_for_package(&secret_pkg),
            bom_ref_for_package(&clean_pkg),
            "bom-ref must hash sanitized source, never raw URL credentials"
        );
        assert_eq!(
            spdx_id_for_package(&secret_pkg),
            spdx_id_for_package(&clean_pkg),
            "SPDXID must hash sanitized source, never raw URL credentials"
        );
    }

    #[test]
    fn sanitize_ref_fragment_collapses_runs_and_trims_dashes_in_single_pass() {
        assert_eq!(sanitize_ref_fragment("a---b"), "a-b");
        assert_eq!(sanitize_ref_fragment("--lead--trail--"), "lead-trail");
        assert_eq!(
            sanitize_ref_fragment("@scope/pkg_1.2.3+build"),
            "scope-pkg-1.2.3-build"
        );
        assert_eq!(sanitize_ref_fragment("///---***"), "");
        assert_eq!(sanitize_ref_fragment("left-pad"), "left-pad");
    }

    #[test]
    fn streaming_cyclonedx_and_spdx_emit_expected_fields_and_license_comments() {
        let pkg = LockedPackage {
            name: "@scope/demo".into(),
            version: "1.2.3".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            integrity: Some("sha512-abc".into()),
            tarball: Some("https://registry.npmjs.org/@scope/demo/-/demo-1.2.3.tgz".into()),
            ..Default::default()
        };
        let (bom_ref, spdx_id) = package_refs_for_sbom(&pkg, true);
        let doc = SbomDocument {
            root_name: "app".into(),
            root_version: "1.0.0".into(),
            root_metadata: ManifestMetadata {
                description: Some("root desc".into()),
                licenses: vec!["MIT".into()],
                homepage: Some("https://example.test/app".into()),
                repository: Some("git+https://github.com/org/app.git".into()),
                author: Some("Owner".into()),
            },
            root_dependency_indices: vec![0],
            components: vec![SbomComponent {
                package: pkg,
                bom_ref: bom_ref.clone(),
                spdx_id: spdx_id.clone(),
                purl: Some(purl_for_package("@scope/demo", "1.2.3")),
                scope: ComponentScope::Required,
                metadata: ManifestMetadata {
                    description: Some("dep desc".into()),
                    licenses: vec!["SEE LICENSE IN LICENSE".into()],
                    homepage: Some("https://example.test/demo".into()),
                    repository: None,
                    author: Some("Dep Author".into()),
                },
                patch: Some(PatchMetadata {
                    path: "patches/demo.patch".into(),
                    original_integrity: Some("sha512-orig".into()),
                    patch_sha256: "sha256-patch".into(),
                }),
                provenance: None,
            }],
            dependencies: vec![(0, Vec::new())],
            generated_at: "2026-01-01T00:00:00Z".into(),
        };

        let mut cdx_buf = Vec::new();
        write_sbom_json(&mut cdx_buf, &doc, SbomFormat::Cyclonedx).unwrap();
        let cdx: Value = serde_json::from_slice(&cdx_buf).unwrap();
        assert_eq!(cdx["bomFormat"], "CycloneDX");
        assert_eq!(cdx["components"][0]["bom-ref"], bom_ref);
        assert_eq!(
            cdx["components"][0]["pedigree"]["patches"][0]["diff"]["url"],
            "patches/demo.patch"
        );
        assert_eq!(
            cdx["components"][0]["externalReferences"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        let mut spdx_buf = Vec::new();
        write_sbom_json(&mut spdx_buf, &doc, SbomFormat::Spdx).unwrap();
        let spdx: Value = serde_json::from_slice(&spdx_buf).unwrap();
        assert_eq!(spdx["spdxVersion"], SPDX_SPEC_VERSION);
        assert_eq!(spdx["packages"][0]["licenseDeclared"], "MIT");
        assert_eq!(spdx["packages"][1]["SPDXID"], spdx_id);
        assert_eq!(spdx["packages"][1]["licenseDeclared"], "NOASSERTION");
        assert_eq!(
            spdx["packages"][1]["licenseComments"],
            "Package manifest declarations: SEE LICENSE IN LICENSE"
        );
        assert_eq!(spdx["relationships"][1]["relatedSpdxElement"], spdx_id);
    }

    #[tokio::test]
    async fn fetch_registry_and_provenance_deduplicates_multi_version_packument_fetches() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/multi"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "multi",
                "versions": {
                    "1.0.0": {
                        "name": "multi",
                        "version": "1.0.0",
                        "description": "v1 desc",
                        "license": "MIT"
                    },
                    "2.0.0": {
                        "name": "multi",
                        "version": "2.0.0",
                        "description": "v2 desc",
                        "license": "Apache-2.0"
                    },
                    "3.0.0": {
                        "name": "multi",
                        "version": "3.0.0",
                        "description": "unused version"
                    }
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let dir = tempfile::tempdir().unwrap();
        let source = format!("registry+{}", server.uri());
        let packages = vec![
            LockedPackage {
                name: "multi".into(),
                version: "1.0.0".into(),
                source: Some(source.clone()),
                ..Default::default()
            },
            LockedPackage {
                name: "multi".into(),
                version: "2.0.0".into(),
                source: Some(source),
                ..Default::default()
            },
        ];

        let client = RegistryClient::new();
        let (manifests, _prov) = fetch_registry_and_provenance(&client, dir.path(), &packages)
            .await
            .unwrap();
        assert_eq!(manifests.len(), 2);
        let k1 = package_artifact_key(&packages[0]);
        let k2 = package_artifact_key(&packages[1]);
        assert_eq!(manifests[&k1].description.as_deref(), Some("v1 desc"));
        assert_eq!(manifests[&k1].licenses, vec!["MIT".to_string()]);
        assert_eq!(manifests[&k2].description.as_deref(), Some("v2 desc"));
        assert_eq!(manifests[&k2].licenses, vec!["Apache-2.0".to_string()]);
    }

    #[tokio::test]
    async fn fetch_registry_and_provenance_caps_global_attestation_concurrency() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        let packument_in_flight = Arc::new(AtomicUsize::new(0));
        let packument_peak = Arc::new(AtomicUsize::new(0));
        let packument_gate = Arc::new(tokio::sync::Notify::new());
        let attestation_in_flight = Arc::new(AtomicUsize::new(0));
        let attestation_peak = Arc::new(AtomicUsize::new(0));
        let attestation_gate = Arc::new(tokio::sync::Notify::new());

        let mut packages = Vec::new();
        let mut packument_bodies = HashMap::new();
        let source = format!("registry+{base_url}");
        for pkg_idx in 0..30 {
            let name = format!("pkg-{pkg_idx:02}");
            let mut versions = serde_json::Map::new();
            for ver_idx in 1..=2 {
                let version = format!("{ver_idx}.0.0");
                versions.insert(
                    version.clone(),
                    json!({
                        "name": name,
                        "version": version,
                        "license": "MIT",
                        "dist": {
                            "attestations": {
                                "url": format!("{base_url}/attestations/{name}@{version}")
                            }
                        }
                    }),
                );
                packages.push(LockedPackage {
                    name: name.clone(),
                    version,
                    integrity: Some(
                        "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                            .to_string(),
                    ),
                    source: Some(source.clone()),
                    ..Default::default()
                });
            }
            packument_bodies.insert(
                format!("/{name}"),
                serde_json::to_vec(&json!({ "name": name, "versions": versions })).unwrap(),
            );
        }
        let packument_bodies = Arc::new(packument_bodies);

        let srv_pack_in_flight = Arc::clone(&packument_in_flight);
        let srv_pack_peak = Arc::clone(&packument_peak);
        let srv_pack_gate = Arc::clone(&packument_gate);
        let srv_att_in_flight = Arc::clone(&attestation_in_flight);
        let srv_att_peak = Arc::clone(&attestation_peak);
        let srv_att_gate = Arc::clone(&attestation_gate);
        let srv_bodies = Arc::clone(&packument_bodies);
        let server_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let pack_in_flight = Arc::clone(&srv_pack_in_flight);
                let pack_peak = Arc::clone(&srv_pack_peak);
                let pack_gate = Arc::clone(&srv_pack_gate);
                let att_in_flight = Arc::clone(&srv_att_in_flight);
                let att_peak = Arc::clone(&srv_att_peak);
                let att_gate = Arc::clone(&srv_att_gate);
                let bodies = Arc::clone(&srv_bodies);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if let Some(body) = bodies.get(path) {
                        let current = pack_in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        let prev_peak = pack_peak.fetch_max(current, Ordering::SeqCst);
                        if current >= PACKUMENT_ENRICHMENT_CONCURRENCY {
                            pack_gate.notify_waiters();
                        } else if prev_peak < PACKUMENT_ENRICHMENT_CONCURRENCY {
                            let _ = tokio::time::timeout(
                                std::time::Duration::from_millis(250),
                                pack_gate.notified(),
                            )
                            .await;
                        }
                        pack_in_flight.fetch_sub(1, Ordering::SeqCst);
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(header.as_bytes()).await;
                        let _ = stream.write_all(body).await;
                    } else {
                        let current = att_in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        let prev_peak = att_peak.fetch_max(current, Ordering::SeqCst);
                        if current >= PROVENANCE_ENRICHMENT_CONCURRENCY {
                            att_gate.notify_waiters();
                        } else if prev_peak < PROVENANCE_ENRICHMENT_CONCURRENCY {
                            let _ = tokio::time::timeout(
                                std::time::Duration::from_millis(250),
                                att_gate.notified(),
                            )
                            .await;
                        }
                        att_in_flight.fetch_sub(1, Ordering::SeqCst);
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new();
        let (manifests, _prov) = fetch_registry_and_provenance(&client, dir.path(), &packages)
            .await
            .unwrap();
        server_task.abort();
        assert_eq!(manifests.len(), 60);
        assert!(
            packument_peak.load(Ordering::SeqCst) <= PACKUMENT_ENRICHMENT_CONCURRENCY,
            "peak concurrent packument fetches ({}) exceeded cap ({})",
            packument_peak.load(Ordering::SeqCst),
            PACKUMENT_ENRICHMENT_CONCURRENCY
        );
        assert!(
            packument_peak.load(Ordering::SeqCst) > PROVENANCE_ENRICHMENT_CONCURRENCY,
            "packument enrichment concurrency ({}) should exceed provenance cap ({})",
            packument_peak.load(Ordering::SeqCst),
            PROVENANCE_ENRICHMENT_CONCURRENCY
        );
        assert!(
            attestation_peak.load(Ordering::SeqCst) <= PROVENANCE_ENRICHMENT_CONCURRENCY,
            "peak concurrent attestation fetches ({}) exceeded cap ({})",
            attestation_peak.load(Ordering::SeqCst),
            PROVENANCE_ENRICHMENT_CONCURRENCY
        );
        assert!(
            attestation_peak.load(Ordering::SeqCst) > 1,
            "attestation fetches should run concurrently"
        );
    }

    #[test]
    fn spdx_keeps_deprecated_and_or_later_license_ids() {
        let mut cache = HashMap::new();
        for expr in [
            "LGPL-2.1+",
            "GPL-2.0",
            "GPL-3.0",
            "(BSD-3-Clause OR GPL-2.0)",
        ] {
            let meta = ManifestMetadata {
                licenses: vec![expr.to_string()],
                ..Default::default()
            };
            assert_eq!(license_declared_cached(&meta, &mut cache), expr);
        }
    }

    #[test]
    fn spdx_rejects_slash_separated_licenses() {
        let mut cache = HashMap::new();
        for expr in ["MIT/Apache-2.0", "MIT / GPL-3.0", "Custom-Loose-Name"] {
            let meta = ManifestMetadata {
                licenses: vec![expr.to_string()],
                ..Default::default()
            };
            assert_eq!(
                license_declared_cached(&meta, &mut cache),
                "NOASSERTION",
                "{expr} must not be accepted as valid SPDX"
            );
        }
    }

    #[test]
    fn sbom_gives_local_folders_no_npm_purl() {
        for source in ["directory+../libs/local-a", "link+../libs/linked-b"] {
            let pkg = LockedPackage {
                name: "local-a".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
                ..Default::default()
            };
            assert_eq!(purl_for_locked_package(&pkg), None);
            assert_eq!(spdx_download_location(&pkg), "NOASSERTION");
        }
    }

    #[test]
    fn spdx_git_download_location_puts_the_commit_after_an_at_sign() {
        let github_pkg = LockedPackage {
            name: "ms".into(),
            version: "2.1.2".into(),
            source: Some("git+https://user:pass@github.com/vercel/ms.git#7920885eb232".into()),
            ..Default::default()
        };
        assert_eq!(
            purl_for_locked_package(&github_pkg).as_deref(),
            Some("pkg:github/vercel/ms@7920885eb232")
        );
        assert_eq!(
            spdx_download_location(&github_pkg),
            "git+https://github.com/vercel/ms.git@7920885eb232"
        );

        let gitlab_pkg = LockedPackage {
            name: "custom".into(),
            version: "1.0.0".into(),
            source: Some("git+https://gitlab.example.com/team/custom.git#abcdef12".into()),
            ..Default::default()
        };
        assert_eq!(
            spdx_download_location(&gitlab_pkg),
            "git+https://gitlab.example.com/team/custom.git@abcdef12"
        );
        let gitlab_purl = purl_for_locked_package(&gitlab_pkg).unwrap();
        assert!(
            gitlab_purl.starts_with("pkg:generic/custom@1.0.0?vcs_url="),
            "{gitlab_purl}"
        );

        let npm_tgz = LockedPackage {
            name: "is-odd-tgz".into(),
            version: "3.0.1".into(),
            source: Some("tarball+https://registry.npmjs.org/is-odd/-/is-odd-3.0.1.tgz".into()),
            ..Default::default()
        };
        assert_eq!(
            purl_for_locked_package(&npm_tgz).as_deref(),
            Some("pkg:npm/is-odd@3.0.1")
        );
        assert_eq!(
            spdx_download_location(&npm_tgz),
            "https://registry.npmjs.org/is-odd/-/is-odd-3.0.1.tgz"
        );

        let other_tgz = LockedPackage {
            name: "ext".into(),
            version: "2.0.0".into(),
            source: Some("tarball+https://downloads.example.com/ext-2.0.0.tgz".into()),
            ..Default::default()
        };
        assert_eq!(
            spdx_download_location(&other_tgz),
            "https://downloads.example.com/ext-2.0.0.tgz"
        );
        let other_purl = purl_for_locked_package(&other_tgz).unwrap();
        assert!(
            other_purl.starts_with("pkg:generic/ext@2.0.0?download_url="),
            "{other_purl}"
        );

        let signed_tgz = LockedPackage {
            name: "signed".into(),
            version: "1.0.0".into(),
            source: Some("tarball+https://cdn.example.com/signed.tgz?sig=secret".into()),
            ..Default::default()
        };
        assert_eq!(purl_for_locked_package(&signed_tgz), None);
        assert_eq!(spdx_download_location(&signed_tgz), "NOASSERTION");
    }
}
