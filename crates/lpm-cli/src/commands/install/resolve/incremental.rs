use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lpm_common::{LpmError, PackageInstanceId};
use lpm_registry::{RegistryClient, RouteTable};
use lpm_resolver::{CanonicalKey, OverrideSet};
use serde::Deserialize;

use super::super::lockfile::{
    LockedRows, RegistrySourceContext, build_latest_versions,
    locked_package_to_install_package, locked_registry_source_matches_active_route,
    lockfile_needs_dependency_engine_repair, lockfile_needs_peer_state_repair,
    resolved_to_install_packages, select_locked_ambient_root_package_from_rows,
    select_locked_root_package_from_rows,
};
use super::super::{
    GateStats, InstallPackage, V2WorkspaceRootPreResolveResult, WorkspaceMemberLink,
    check_unmet_peers, workspace_lockfile, workspace_resolution,
};

const PEER_DEPENDENCIES_NEEDLE: &[u8] = b"peerDependencies";
const UNICODE_ESCAPE_NEEDLE: &[u8] = b"\\u";

#[derive(Deserialize)]
struct PeerDependenciesOnly {
    #[serde(default, rename = "peerDependencies")]
    peer_dependencies: HashMap<String, serde_json::Value>,
}

pub(super) struct IncrementalResolutionInput<'a> {
    pub(super) lockfile_path: &'a Path,
    pub(super) current_importer_snapshot: &'a lpm_lockfile::ImporterSnapshot,
    pub(super) catalog_resolutions: &'a [lpm_workspace::CatalogProtocolResolution],
    pub(super) dependency_catalog_resolution_count: usize,
    pub(super) constrained_deps: &'a HashMap<String, String>,
    pub(super) optional_registry_roots: &'a HashSet<String>,
    pub(super) pkg: &'a lpm_workspace::PackageJson,
    pub(super) arc_client: &'a Arc<RegistryClient>,
    pub(super) route_table: &'a RouteTable,
    pub(super) gate_stats: &'a GateStats,
    pub(super) store_v2_handle: Option<&'a Arc<lpm_store::v2::Store>>,
    pub(super) override_set: &'a OverrideSet,
    pub(super) overrides_changed: bool,
    pub(super) workspace_root_provider_state_changed: bool,
    pub(super) force: bool,
    pub(super) auto_install_peers: bool,
    pub(super) strict_peer_dependencies: bool,
    pub(super) resolver_min_age_secs: u64,
    pub(super) resolver_policy: &'a lpm_resolver::ResolverPolicy,
    pub(super) npm_fanout: usize,
    pub(super) locked_integrities: Option<&'a super::super::LockedIntegrities>,
    pub(super) tarball_url_install_pkgs: &'a [InstallPackage],
    pub(super) v2_workspace_root_pre_resolve: &'a V2WorkspaceRootPreResolveResult,
    pub(super) non_registry_source_deps: &'a HashMap<String, Vec<super::super::SourceDep>>,
    pub(super) promoted_workspace_registry_roots: &'a HashSet<String>,
    pub(super) workspace_member_deps: &'a [WorkspaceMemberLink],
}

pub(super) struct IncrementalResolutionOutcome {
    pub(super) packages: Vec<InstallPackage>,
    pub(super) ambient_peer_installs: Vec<String>,
    pub(super) platform_skipped: usize,
    pub(super) latest_versions: HashMap<String, String>,
    pub(super) resolver_stage_timing: lpm_resolver::StageTiming,
}

pub(super) enum IncrementalResolutionAttempt {
    Hit(Box<IncrementalResolutionOutcome>),
    Fallback {
        reused_cache: Option<lpm_resolver::SharedCache>,
    },
}

struct KeptSubgraphPlan {
    kept_packages: Vec<InstallPackage>,
    kept_ambient_peer_installs: Vec<String>,
    delta_deps: HashMap<String, String>,
    delta_optional_roots: HashSet<String>,
}

pub(super) async fn try_incremental_resolution(
    input: IncrementalResolutionInput<'_>,
) -> Result<IncrementalResolutionAttempt, LpmError> {
    if !is_eligible(&input) {
        return Ok(IncrementalResolutionAttempt::Fallback { reused_cache: None });
    }

    let Some(plan) = extract_kept_subgraph_plan(&input) else {
        return Ok(IncrementalResolutionAttempt::Fallback { reused_cache: None });
    };

    let delta_shared_cache: lpm_resolver::SharedCache = Arc::new(dashmap::DashMap::new());
    let delta_key = input.route_table.workspace_resolution_key().map(|route| {
        let mut deps: Vec<(String, String)> = plan
            .delta_deps
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        deps.sort();
        let mut optional_roots: Vec<String> = plan.delta_optional_roots.iter().cloned().collect();
        optional_roots.sort();
        workspace_resolution::IncrementalDeltaKey {
            route,
            auto_install_peers: input.auto_install_peers,
            deps,
            optional_roots,
        }
    });
    let delta_root_dependencies = lpm_resolver::RootDependencies::with_optional_names(
        plan.delta_deps.clone(),
        plan.delta_optional_roots,
    );

    let delta_resolve = match workspace_resolution::coalesce_incremental_delta_resolve(
        delta_key,
        || {
            let client = Arc::clone(input.arc_client);
            let route_table = input.route_table.clone();
            let npm_fanout = input.npm_fanout;
            let shared_cache = Arc::clone(&delta_shared_cache);
            let auto_install_peers = input.auto_install_peers;
            let policy = input.resolver_policy.clone();
            let fact_cache =
                workspace_resolution::resolver_fact_cache_for_importer(input.route_table);
            let metadata_concurrency =
                workspace_resolution::resolver_metadata_concurrency_for_importer(
                    input.route_table,
                    npm_fanout,
                );
            async move {
                lpm_resolver::resolve_greedy_fused_with_cache_options_policy_and_selected_events_roots(
                    client,
                    delta_root_dependencies,
                    OverrideSet::empty(),
                    route_table,
                    npm_fanout,
                    None,
                    shared_cache,
                    auto_install_peers,
                    true,
                    policy,
                    None,
                    fact_cache,
                    metadata_concurrency,
                )
                .await
                .map_err(|_| ())
            }
        },
    )
    .await
    {
        Ok(result) => result,
        Err(()) => {
            return Ok(IncrementalResolutionAttempt::Fallback {
                reused_cache: Some(delta_shared_cache),
            });
        }
    };

    if !delta_is_peer_isolated(&delta_resolve) {
        return Ok(IncrementalResolutionAttempt::Fallback {
            reused_cache: Some(delta_shared_cache),
        });
    }

    let Ok(delta_packages) = resolved_to_install_packages(
        &delta_resolve.packages,
        &plan.delta_deps,
        &delta_resolve.root_aliases,
        &delta_resolve.root_resolutions,
        &delta_resolve.ambient_peer_installs,
        &delta_resolve.cache,
        RegistrySourceContext::new(input.route_table, input.arc_client.as_ref()),
    ) else {
        return Ok(IncrementalResolutionAttempt::Fallback {
            reused_cache: Some(delta_shared_cache),
        });
    };

    let Some(merged) = unify_and_merge_delta_packages(plan.kept_packages, delta_packages) else {
        return Ok(IncrementalResolutionAttempt::Fallback {
            reused_cache: Some(delta_shared_cache),
        });
    };

    if !merged.peer_check_target_names.is_empty()
        && !kept_packages_are_free_of_peers_on(
            &merged.packages[..merged.kept_count],
            &merged.peer_check_target_names,
            input.store_v2_handle,
            input.arc_client,
            input.route_table,
        )
        .await
    {
        return Ok(IncrementalResolutionAttempt::Fallback {
            reused_cache: Some(delta_shared_cache),
        });
    }

    if !merged_graph_invariants_hold(&merged.packages) {
        return Ok(IncrementalResolutionAttempt::Fallback {
            reused_cache: Some(delta_shared_cache),
        });
    }

    let latest_versions = build_latest_versions(&delta_resolve.cache);
    tracing::debug!(
        kept = merged.kept_count,
        delta = merged.packages.len().saturating_sub(merged.kept_count),
        "reused unchanged locked subgraphs via incremental resolution"
    );

    Ok(IncrementalResolutionAttempt::Hit(Box::new(
        IncrementalResolutionOutcome {
            packages: merged.packages,
            ambient_peer_installs: plan.kept_ambient_peer_installs,
            platform_skipped: delta_resolve.platform_skipped,
            latest_versions,
            resolver_stage_timing: delta_resolve.stage_timing,
        },
    )))
}

fn is_eligible(input: &IncrementalResolutionInput<'_>) -> bool {
    if input.force
        || workspace_resolution::union_active()
        || workspace_resolution::root_provider_coordination_active()
        || !input.override_set.is_empty()
        || input.overrides_changed
        || input.workspace_root_provider_state_changed
        || input.resolver_min_age_secs > 0
        || input.resolver_policy.requires_trust_history()
        || !input.tarball_url_install_pkgs.is_empty()
        || !input.v2_workspace_root_pre_resolve.install_pkgs.is_empty()
        || !input.non_registry_source_deps.is_empty()
        || !input.promoted_workspace_registry_roots.is_empty()
        || !input.workspace_member_deps.is_empty()
        || input.strict_peer_dependencies
        || input.locked_integrities.is_some()
        || input.constrained_deps.is_empty()
    {
        return false;
    }

    if input.pkg.lpm.as_ref().is_some_and(|lpm| {
        !lpm.peer_dependency_rules.ignore_missing.is_empty()
            || !lpm.peer_dependency_rules.allowed_versions.is_empty()
            || !lpm.peer_dependency_rules.allow_any.is_empty()
    }) {
        return false;
    }

    workspace_lockfile::exists(input.lockfile_path)
}

fn importer_raw_specs(
    snapshot: &lpm_lockfile::ImporterSnapshot,
) -> HashMap<&str, (&str, bool)> {
    let total = snapshot.dependencies.len()
        + snapshot.dev_dependencies.len()
        + snapshot.optional_dependencies.len();
    let mut specs = HashMap::with_capacity(total);
    // Match `manifest_install_deps` precedence: dependencies > devDependencies > optionalDependencies.
    for (name, spec) in &snapshot.optional_dependencies {
        specs.insert(name.as_str(), (spec.as_str(), true));
    }
    for (name, spec) in &snapshot.dev_dependencies {
        specs.insert(name.as_str(), (spec.as_str(), false));
    }
    for (name, spec) in &snapshot.dependencies {
        specs.insert(name.as_str(), (spec.as_str(), false));
    }
    specs
}

fn extract_kept_subgraph_plan(input: &IncrementalResolutionInput<'_>) -> Option<KeptSubgraphPlan> {
    workspace_lockfile::with_package_rows(input.lockfile_path, |lockfile, rows| {
        extract_kept_subgraph_plan_from_rows(&lockfile, rows, input)
    })
    .ok()
    .flatten()
}

fn extract_kept_subgraph_plan_from_rows(
    lockfile: &lpm_lockfile::Lockfile,
    package_rows: &[&lpm_lockfile::LockedPackage],
    input: &IncrementalResolutionInput<'_>,
) -> Option<KeptSubgraphPlan> {
    if lockfile.metadata.lockfile_version < lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES
        || lockfile_needs_peer_state_repair(lockfile, input.auto_install_peers)
        || lockfile_needs_dependency_engine_repair(lockfile)
        || lockfile.metadata.resolved_with.as_deref()
            == Some(lpm_migrate::MIGRATED_LOCKFILE_RESOLVER)
        || lockfile.metadata.auto_isolated_peer_conflicts
    {
        return None;
    }

    let old_importer = lockfile.importers.get(".")?;
    if old_importer.auto_install_peers != Some(input.auto_install_peers)
        || !old_importer.overrides.is_empty()
        || old_importer.patches_fingerprint != input.current_importer_snapshot.patches_fingerprint
    {
        return None;
    }

    let old_specs = importer_raw_specs(old_importer);
    let current_specs = importer_raw_specs(input.current_importer_snapshot);

    // Bail on removals so full resolution (or uninstall's dedicated path) owns pruning.
    if old_specs
        .keys()
        .any(|old_local| !input.constrained_deps.contains_key(*old_local))
    {
        return None;
    }

    let dep_catalogs: HashMap<&str, &lpm_workspace::CatalogProtocolResolution> = input
        .catalog_resolutions[..input.dependency_catalog_resolution_count]
        .iter()
        .map(|resolution| (resolution.package_name.as_str(), resolution))
        .collect();

    let rows = LockedRows::indexed(package_rows);
    let mut unchanged_roots: Vec<(String, PackageInstanceId)> =
        Vec::with_capacity(input.constrained_deps.len());
    let mut delta_deps: HashMap<String, String> = HashMap::new();
    let mut delta_optional_roots: HashSet<String> = HashSet::new();
    let mut any_existing_root_changed = false;

    for (local, constrained_spec) in input.constrained_deps {
        let is_optional = input.optional_registry_roots.contains(local);
        let raw_spec_matches = old_specs.get(local.as_str()).is_some_and(|&(old_raw, old_opt)| {
            current_specs.get(local.as_str()) == Some(&(old_raw, old_opt)) && old_opt == is_optional
        });
        let catalog_matches = dep_catalogs.get(local.as_str()).is_none_or(|resolution| {
            lockfile
                .catalogs
                .get(&resolution.catalog_name)
                .and_then(|entries| entries.get(local.as_str()))
                .is_some_and(|entry| {
                    entry.specifier == resolution.specifier && entry.reference == resolution.reference
                })
        });

        let target = lockfile
            .root_aliases
            .get(local)
            .map_or(local.as_str(), String::as_str);

        if raw_spec_matches
            && catalog_matches
            && let Some(lp) = select_locked_root_package_from_rows(
                lockfile,
                &rows,
                local,
                target,
                constrained_spec,
            )
            && let Some(instance_id) = lp.instance_id
        {
            unchanged_roots.push((local.clone(), instance_id));
        } else {
            if old_specs.contains_key(local.as_str()) {
                any_existing_root_changed = true;
            }
            delta_deps.insert(local.clone(), constrained_spec.clone());
            if is_optional {
                delta_optional_roots.insert(local.clone());
            }
        }
    }

    if unchanged_roots.is_empty() || delta_deps.is_empty() {
        return None;
    }

    let kept_ambient_peer_installs = lockfile.ambient_peer_installs.clone();
    let mut root_link_map: HashMap<PackageInstanceId, Vec<String>> =
        HashMap::with_capacity(unchanged_roots.len() + kept_ambient_peer_installs.len());
    let mut kept_ids: HashSet<PackageInstanceId> = HashSet::with_capacity(package_rows.len());
    let mut queue: VecDeque<PackageInstanceId> = VecDeque::with_capacity(package_rows.len());

    for (local, instance_id) in &unchanged_roots {
        root_link_map
            .entry(*instance_id)
            .or_default()
            .push(local.clone());
        if kept_ids.insert(*instance_id) {
            queue.push_back(*instance_id);
        }
    }

    if !kept_ambient_peer_installs.is_empty() {
        if any_existing_root_changed {
            return None;
        }
        let delta_targets: HashSet<String> = delta_deps
            .iter()
            .map(|(name, spec)| {
                lpm_resolver::ranges::parse_npm_alias(spec)
                    .map_or_else(|| name.clone(), |alias| alias.target)
            })
            .collect();
        for ambient in &kept_ambient_peer_installs {
            if delta_deps.contains_key(ambient) || delta_targets.contains(ambient) {
                return None;
            }
            let lp = select_locked_ambient_root_package_from_rows(lockfile, package_rows, ambient)?;
            let instance_id = lp.instance_id?;
            let entry = root_link_map.entry(instance_id).or_default();
            if !entry.iter().any(|local| local == ambient) {
                entry.push(ambient.clone());
            }
            if kept_ids.insert(instance_id) {
                queue.push_back(instance_id);
            }
        }
    }

    let registry_source = RegistrySourceContext::new(input.route_table, input.arc_client.as_ref());
    let mut kept_rows: Vec<&lpm_lockfile::LockedPackage> = Vec::with_capacity(package_rows.len());

    // Follow `dependency_targets` only so we can verify every `peer_targets` edge stays
    // strictly inside the unchanged dependency closure (preventing stale peer providers
    // when an upgraded root was a peer provider for an unchanged root).
    while let Some(instance_id) = queue.pop_front() {
        let lp = rows.instance(instance_id)?;
        if lp.instance_id != Some(instance_id) {
            return None;
        }
        if !matches!(
            lp.source_kind(),
            Some(Ok(lpm_lockfile::Source::Registry { .. })) | None
        ) {
            return None;
        }
        if lp
            .source
            .as_deref()
            .is_some_and(|source| !lpm_lockfile::is_safe_source(source))
        {
            return None;
        }
        if !locked_registry_source_matches_active_route(lp, registry_source) {
            return None;
        }
        lp.integrity.as_ref()?;
        if lp.dependencies.len() != lp.dependency_targets.len() {
            return None;
        }
        kept_rows.push(lp);

        for &target_id in lp.dependency_targets.values() {
            if kept_ids.insert(target_id) {
                queue.push_back(target_id);
            }
        }
    }

    for &lp in &kept_rows {
        if !lp.peers.is_empty() && lp.peer_edges.is_empty() {
            return None;
        }
        if lp.peer_edges.len() != lp.peer_targets.len() {
            return None;
        }
        for peer in &lp.peer_edges {
            let target_id = lp.peer_targets.get(&peer.local_name)?;
            if !kept_ids.contains(target_id) {
                return None;
            }
        }
    }

    for locals in root_link_map.values_mut() {
        locals.sort();
    }

    let kept_packages: Vec<InstallPackage> = kept_rows
        .iter()
        .copied()
        .map(|lp| {
            locked_package_to_install_package(
                lp,
                &root_link_map,
                input.constrained_deps,
                &kept_ambient_peer_installs,
                input.arc_client.as_ref(),
                input.route_table,
                input.gate_stats,
            )
        })
        .collect();

    Some(KeptSubgraphPlan {
        kept_packages,
        kept_ambient_peer_installs,
        delta_deps,
        delta_optional_roots,
    })
}

fn delta_is_peer_isolated(delta_resolve: &lpm_resolver::ResolveResult) -> bool {
    if !delta_resolve.peer_conflicts.is_empty() || !delta_resolve.ambient_peer_installs.is_empty() {
        return false;
    }

    if !check_unmet_peers(
        &delta_resolve.packages,
        &delta_resolve.cache,
        &super::super::CompiledPeerRules::default(),
    )
    .is_empty()
    {
        return false;
    }

    for resolved in &delta_resolve.packages {
        if !resolved.peers.is_empty() || !resolved.peer_targets.is_empty() {
            return false;
        }
        let canonical = CanonicalKey::from(&resolved.package);
        let Some(info) = delta_resolve.cache.get(&canonical) else {
            return false;
        };
        let version_str = resolved.version.to_string();
        let Some(mut peer_iter) = info.peer_dependencies(&version_str) else {
            return false;
        };
        if peer_iter.next().is_some() {
            return false;
        }
    }

    true
}

struct MergedPackages {
    packages: Vec<InstallPackage>,
    kept_count: usize,
    peer_check_target_names: HashSet<String>,
}

fn unify_and_merge_delta_packages(
    mut kept_packages: Vec<InstallPackage>,
    delta_packages: Vec<InstallPackage>,
) -> Option<MergedPackages> {
    let mut kept_by_name: HashMap<String, Option<usize>> =
        HashMap::with_capacity(kept_packages.len());
    for (idx, pkg) in kept_packages.iter().enumerate() {
        kept_by_name
            .entry(pkg.name.clone())
            .and_modify(|slot| *slot = None)
            .or_insert(Some(idx));
    }

    let mut overlapping: Vec<(InstallPackage, usize)> = Vec::new();
    let mut brand_new: Vec<InstallPackage> = Vec::with_capacity(delta_packages.len());
    let mut id_remap: HashMap<PackageInstanceId, PackageInstanceId> = HashMap::new();

    for delta_pkg in delta_packages {
        let delta_id = delta_pkg.instance_id?;
        if let Some(&maybe_kept_idx) = kept_by_name.get(&delta_pkg.name) {
            let kept_idx = maybe_kept_idx?;
            let kept_pkg = &kept_packages[kept_idx];
            if delta_pkg.version != kept_pkg.version
                || delta_pkg.source != kept_pkg.source
                || delta_pkg.optional != kept_pkg.optional
                || delta_pkg.aliases != kept_pkg.aliases
                || !delta_pkg.peers.is_empty()
                || !kept_pkg.peers.is_empty()
                || delta_pkg.dependency_targets.len() != kept_pkg.dependency_targets.len()
                || delta_pkg.dependencies.len() != kept_pkg.dependencies.len()
            {
                return None;
            }
            let kept_id = kept_pkg.instance_id?;
            id_remap.insert(delta_id, kept_id);
            overlapping.push((delta_pkg, kept_idx));
        } else {
            brand_new.push(delta_pkg);
        }
    }

    for (delta_pkg, kept_idx) in &overlapping {
        let kept_pkg = &kept_packages[*kept_idx];
        for (local, delta_target_id) in &delta_pkg.dependency_targets {
            let mapped_target_id = id_remap.get(delta_target_id).copied().unwrap_or(*delta_target_id);
            if kept_pkg.dependency_targets.get(local) != Some(&mapped_target_id) {
                return None;
            }
        }
        let mut delta_deps_sorted = delta_pkg.dependencies.clone();
        let mut kept_deps_sorted = kept_pkg.dependencies.clone();
        delta_deps_sorted.sort();
        kept_deps_sorted.sort();
        if delta_deps_sorted != kept_deps_sorted {
            return None;
        }
    }

    let mut peer_check_target_names: HashSet<String> =
        HashSet::with_capacity(brand_new.len() + overlapping.len());

    for (delta_pkg, kept_idx) in overlapping {
        let kept_pkg = &mut kept_packages[kept_idx];
        if let Some(delta_roots) = delta_pkg.root_link_names {
            let target_roots = kept_pkg.root_link_names.get_or_insert_with(Vec::new);
            let mut added_root = false;
            for local in delta_roots {
                if !target_roots.iter().any(|existing| existing == &local) {
                    target_roots.push(local);
                    added_root = true;
                }
            }
            if added_root {
                target_roots.sort();
                peer_check_target_names.insert(kept_pkg.name.clone());
            }
        }
        kept_pkg.is_direct |= delta_pkg.is_direct;
    }

    for pkg in &mut brand_new {
        peer_check_target_names.insert(pkg.name.clone());
        for target_id in pkg.dependency_targets.values_mut() {
            if let Some(&kept_id) = id_remap.get(target_id) {
                *target_id = kept_id;
            }
        }
    }

    let kept_count = kept_packages.len();
    kept_packages.extend(brand_new);

    Some(MergedPackages {
        packages: kept_packages,
        kept_count,
        peer_check_target_names,
    })
}

fn manifest_bytes_have_peer_dependency_on(
    bytes: &[u8],
    target_names: &HashSet<String>,
) -> Option<bool> {
    let bytes = lpm_common::strip_utf8_bom_bytes(bytes);
    if !bytes
        .windows(PEER_DEPENDENCIES_NEEDLE.len())
        .any(|window| window == PEER_DEPENDENCIES_NEEDLE)
        && !bytes
            .windows(UNICODE_ESCAPE_NEEDLE.len())
            .any(|window| window == UNICODE_ESCAPE_NEEDLE)
    {
        return Some(false);
    }
    let parsed: PeerDependenciesOnly = serde_json::from_slice(bytes).ok()?;
    Some(
        parsed
            .peer_dependencies
            .keys()
            .any(|peer| target_names.contains(peer)),
    )
}

enum LocalPeerScanOutcome {
    Clean,
    Conflict,
    MissingLocalObjects(Vec<usize>),
}

async fn kept_packages_are_free_of_peers_on(
    kept_packages: &[InstallPackage],
    target_names: &HashSet<String>,
    store_v2_handle: Option<&Arc<lpm_store::v2::Store>>,
    client: &Arc<RegistryClient>,
    route_table: &RouteTable,
) -> bool {
    let missing_indices = if let Some(store_v2) = store_v2_handle {
        let mut object_paths: Vec<(usize, PathBuf)> = Vec::with_capacity(kept_packages.len());
        let mut unmapped_indices: Vec<usize> = Vec::new();
        for (idx, pkg) in kept_packages.iter().enumerate() {
            let Some(integrity) = pkg.integrity.as_deref() else {
                return false;
            };
            match store_v2.paths().object_dir(integrity) {
                Ok(dir) => object_paths.push((idx, dir.join("package.json"))),
                Err(_) => unmapped_indices.push(idx),
            }
        }
        let targets = target_names.clone();
        let scan = tokio::task::spawn_blocking(move || {
            let mut missing = unmapped_indices;
            for (idx, manifest_path) in object_paths {
                let Ok(bytes) = lpm_common::read_file_capped(
                    &manifest_path,
                    lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                ) else {
                    missing.push(idx);
                    continue;
                };
                match manifest_bytes_have_peer_dependency_on(&bytes, &targets) {
                    Some(false) => {}
                    Some(true) | None => return LocalPeerScanOutcome::Conflict,
                }
            }
            if missing.is_empty() {
                LocalPeerScanOutcome::Clean
            } else {
                LocalPeerScanOutcome::MissingLocalObjects(missing)
            }
        })
        .await;

        match scan {
            Ok(LocalPeerScanOutcome::Clean) => return true,
            Ok(LocalPeerScanOutcome::Conflict) | Err(_) => return false,
            Ok(LocalPeerScanOutcome::MissingLocalObjects(missing)) => missing,
        }
    } else {
        (0..kept_packages.len()).collect()
    };

    for idx in missing_indices {
        let pkg = &kept_packages[idx];
        let route = route_table.route_for_package(&pkg.name);
        let Some(metadata) = client.cached_package_metadata(&pkg.name, &route).await else {
            return false;
        };
        let Some(version_meta) = metadata.version(&pkg.version) else {
            return false;
        };
        if version_meta
            .peer_dependencies
            .keys()
            .any(|peer| target_names.contains(peer))
        {
            return false;
        }
    }

    true
}

fn merged_graph_invariants_hold(packages: &[InstallPackage]) -> bool {
    let mut ids = HashSet::with_capacity(packages.len());
    for pkg in packages {
        let Some(instance_id) = pkg.instance_id else {
            return false;
        };
        if !ids.insert(instance_id) {
            return false;
        }
    }

    for pkg in packages {
        if !pkg
            .dependency_targets
            .values()
            .all(|target_id| ids.contains(target_id))
        {
            return false;
        }
        if !pkg
            .peer_targets
            .values()
            .all(|target_id| ids.contains(target_id))
        {
            return false;
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_pkg(
        name: &str,
        version: &str,
        root_key: &str,
        deps: &[(&str, PackageInstanceId)],
        is_direct: bool,
    ) -> InstallPackage {
        let instance_id = PackageInstanceId::derive(
            name,
            version,
            "registry+https://registry.npmjs.org",
            root_key,
        );
        InstallPackage {
            instance_id: Some(instance_id),
            name: name.to_string(),
            version: version.to_string(),
            source: "registry+https://registry.npmjs.org".to_string(),
            dependencies: deps
                .iter()
                .map(|(dep_name, _)| (dep_name.to_string(), "1.0.0".to_string()))
                .collect(),
            dependency_targets: deps
                .iter()
                .map(|(dep_name, id)| (dep_name.to_string(), *id))
                .collect(),
            aliases: HashMap::new(),
            root_link_names: is_direct.then(|| vec![root_key.to_string()]),
            is_direct,
            is_lpm: false,
            peers: Vec::new(),
            peer_targets: HashMap::new(),
            integrity: Some("sha512-test".to_string()),
            unpacked_size: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            platform: None,
            node_engine: None,
            optional: false,
            tarball_url: None,
            metadata_checked_for_tarball: false,
            manifest_fingerprint: None,
        }
    }

    #[test]
    fn merge_unifies_shared_leaf_onto_existing_kept_instance() {
        let kept_shared = make_pkg("ms", "1.0.0", "existing->ms", &[], false);
        let kept_shared_id = kept_shared.instance_id.unwrap();
        let kept_root = make_pkg("existing", "1.0.0", "existing", &[("ms", kept_shared_id)], true);

        let delta_shared = make_pkg("ms", "1.0.0", "added->ms", &[], false);
        let delta_shared_id = delta_shared.instance_id.unwrap();
        let delta_root = make_pkg("added", "1.0.0", "added", &[("ms", delta_shared_id)], true);

        let merged = unify_and_merge_delta_packages(
            vec![kept_root, kept_shared],
            vec![delta_root, delta_shared],
        )
        .expect("identical shared leaf should unify");

        assert_eq!(merged.packages.len(), 3);
        assert!(merged_graph_invariants_hold(&merged.packages));
        let added = merged
            .packages
            .iter()
            .find(|pkg| pkg.name == "added")
            .expect("added root present");
        assert_eq!(added.dependency_targets.get("ms"), Some(&kept_shared_id));
        assert!(merged.peer_check_target_names.contains("added"));
        assert!(!merged.peer_check_target_names.contains("ms"));
    }

    #[test]
    fn merge_rejects_overlapping_version_conflict() {
        let kept_shared = make_pkg("ms", "1.0.0", "existing->ms", &[], false);
        let delta_shared = make_pkg("ms", "2.0.0", "added->ms", &[], false);

        assert!(unify_and_merge_delta_packages(vec![kept_shared], vec![delta_shared]).is_none());
    }

    #[test]
    fn merge_promotes_shared_transitive_to_direct_root_and_flags_for_peer_check() {
        let kept_shared = make_pkg("ms", "1.0.0", "existing->ms", &[], false);
        let kept_shared_id = kept_shared.instance_id.unwrap();
        let kept_root = make_pkg("existing", "1.0.0", "existing", &[("ms", kept_shared_id)], true);

        let delta_direct = make_pkg("ms", "1.0.0", "ms", &[], true);

        let merged =
            unify_and_merge_delta_packages(vec![kept_root, kept_shared], vec![delta_direct])
                .expect("promoting existing transitive should unify");

        assert_eq!(merged.packages.len(), 2);
        let ms = merged
            .packages
            .iter()
            .find(|pkg| pkg.name == "ms")
            .expect("ms present");
        assert!(ms.is_direct);
        assert_eq!(ms.root_link_names, Some(vec!["ms".to_string()]));
        assert!(merged.peer_check_target_names.contains("ms"));
    }

    #[test]
    fn byte_prescan_detects_plain_and_escaped_peer_dependencies() {
        let targets = HashSet::from(["react".to_string()]);
        assert_eq!(
            manifest_bytes_have_peer_dependency_on(br#"{"name":"a","version":"1.0.0"}"#, &targets),
            Some(false)
        );
        assert_eq!(
            manifest_bytes_have_peer_dependency_on(
                br#"{"name":"a","peerDependencies":{"vue":"^3"}}"#,
                &targets
            ),
            Some(false)
        );
        assert_eq!(
            manifest_bytes_have_peer_dependency_on(
                br#"{"name":"a","peerDependencies":{"react":">=18"}}"#,
                &targets
            ),
            Some(true)
        );
        assert_eq!(
            manifest_bytes_have_peer_dependency_on(
                br#"{"name":"a","peer\u0044ependencies":{"react":">=18"}}"#,
                &targets
            ),
            Some(true)
        );
    }
}
