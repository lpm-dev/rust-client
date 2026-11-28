use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use futures::stream::{self, StreamExt as _};
use lpm_common::{LpmError, PackageInstanceId};
use lpm_registry::{RegistryClient, RouteTable};
use lpm_resolver::{CanonicalKey, NpmRange, NpmVersion, OverrideSet, PlatformMeta};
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
const OPTIONAL_DEPENDENCIES_NEEDLE: &[u8] = b"optionalDependencies";
const UNICODE_ESCAPE_NEEDLE: &[u8] = b"\\u";
const MAX_CACHED_MANIFEST_SUMMARIES: usize = 16_384;

#[derive(Deserialize, Default)]
struct PeerMetaEntry {
    #[serde(default)]
    optional: bool,
}

#[derive(Deserialize)]
struct KeptManifestFields {
    #[serde(default, rename = "peerDependencies")]
    peer_dependencies: HashMap<String, serde_json::Value>,
    #[serde(default, rename = "peerDependenciesMeta")]
    peer_dependencies_meta: HashMap<String, PeerMetaEntry>,
    #[serde(default, rename = "optionalDependencies")]
    optional_dependencies: HashMap<String, serde_json::Value>,
    #[serde(default, rename = "bundleDependencies")]
    bundle_dependencies: Option<serde_json::Value>,
    #[serde(default, rename = "bundledDependencies")]
    bundled_dependencies: Option<serde_json::Value>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct CachedKeptManifestSummary {
    /// `(peer_local_name, range_spec, is_optional)`
    peers: Vec<(String, String, bool)>,
    /// `(optional_dep_local_name, range_spec)` excluding bundled dependencies
    optional_deps: Vec<(String, String)>,
}

fn empty_manifest_summary() -> Arc<CachedKeptManifestSummary> {
    static EMPTY: OnceLock<Arc<CachedKeptManifestSummary>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::new(CachedKeptManifestSummary::default())))
}

fn kept_manifest_summary_cache() -> &'static RwLock<HashMap<String, Arc<CachedKeptManifestSummary>>>
{
    static CACHE: OnceLock<RwLock<HashMap<String, Arc<CachedKeptManifestSummary>>>> =
        OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn extract_bundled_dependency_names(
    primary: Option<&serde_json::Value>,
    fallback: Option<&serde_json::Value>,
) -> HashSet<String> {
    let mut bundled = HashSet::new();
    let Some(serde_json::Value::Array(items)) = primary.or(fallback) else {
        return bundled;
    };
    for item in items {
        if let Some(name) = item.as_str() {
            bundled.insert(name.to_string());
        }
    }
    bundled
}

fn parse_kept_manifest_summary_bytes(bytes: &[u8]) -> Option<Arc<CachedKeptManifestSummary>> {
    let bytes = lpm_common::strip_utf8_bom_bytes(bytes);
    let has_peers = bytes
        .windows(PEER_DEPENDENCIES_NEEDLE.len())
        .any(|window| window == PEER_DEPENDENCIES_NEEDLE);
    let has_optional = bytes
        .windows(OPTIONAL_DEPENDENCIES_NEEDLE.len())
        .any(|window| window == OPTIONAL_DEPENDENCIES_NEEDLE);
    let has_unicode_escape = bytes
        .windows(UNICODE_ESCAPE_NEEDLE.len())
        .any(|window| window == UNICODE_ESCAPE_NEEDLE);
    if !has_peers && !has_optional && !has_unicode_escape {
        return Some(empty_manifest_summary());
    }

    let parsed: KeptManifestFields = serde_json::from_slice(bytes).ok()?;
    if parsed.peer_dependencies.is_empty() && parsed.optional_dependencies.is_empty() {
        return Some(empty_manifest_summary());
    }

    let bundled = extract_bundled_dependency_names(
        parsed.bundle_dependencies.as_ref(),
        parsed.bundled_dependencies.as_ref(),
    );
    let mut peers = Vec::with_capacity(parsed.peer_dependencies.len());
    for (name, value) in parsed.peer_dependencies {
        let range = value.as_str()?.to_string();
        let is_optional = parsed
            .peer_dependencies_meta
            .get(&name)
            .is_some_and(|meta| meta.optional);
        peers.push((name, range, is_optional));
    }

    let mut optional_deps = Vec::with_capacity(parsed.optional_dependencies.len());
    for (name, value) in parsed.optional_dependencies {
        if bundled.contains(&name) {
            continue;
        }
        let range = value.as_str()?.to_string();
        optional_deps.push((name, range));
    }

    if peers.is_empty() && optional_deps.is_empty() {
        return Some(empty_manifest_summary());
    }

    Some(Arc::new(CachedKeptManifestSummary {
        peers,
        optional_deps,
    }))
}

fn summary_from_version_metadata(
    version_meta: &lpm_registry::VersionMetadata,
) -> Arc<CachedKeptManifestSummary> {
    if version_meta.peer_dependencies.is_empty() && version_meta.optional_dependencies.is_empty() {
        return empty_manifest_summary();
    }
    let bundled: HashSet<&str> = version_meta
        .bundle_dependencies
        .iter()
        .map(String::as_str)
        .collect();
    let peers = version_meta
        .peer_dependencies
        .iter()
        .map(|(name, range)| {
            let is_optional = version_meta
                .peer_dependencies_meta
                .get(name)
                .is_some_and(|meta| meta.optional);
            (name.clone(), range.clone(), is_optional)
        })
        .collect::<Vec<_>>();
    let optional_deps = version_meta
        .optional_dependencies
        .iter()
        .filter(|(name, _)| !bundled.contains(name.as_str()))
        .map(|(name, range)| (name.clone(), range.clone()))
        .collect::<Vec<_>>();
    if peers.is_empty() && optional_deps.is_empty() {
        return empty_manifest_summary();
    }
    Arc::new(CachedKeptManifestSummary {
        peers,
        optional_deps,
    })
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

struct KeptSubgraphSpec {
    cached_lockfile: Option<Arc<lpm_lockfile::Lockfile>>,
    kept_instance_ids: Vec<PackageInstanceId>,
    root_link_map: HashMap<PackageInstanceId, Vec<String>>,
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

    let Some(spec) = extract_kept_subgraph_spec(&input) else {
        return Ok(IncrementalResolutionAttempt::Fallback { reused_cache: None });
    };

    let delta_shared_cache: lpm_resolver::SharedCache = Arc::new(dashmap::DashMap::new());
    let delta_key = input.route_table.workspace_resolution_key().map(|route| {
        let mut deps: Vec<(String, String)> = spec
            .delta_deps
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        deps.sort();
        let mut optional_roots: Vec<String> = spec.delta_optional_roots.iter().cloned().collect();
        optional_roots.sort();
        workspace_resolution::IncrementalDeltaKey {
            route,
            auto_install_peers: input.auto_install_peers,
            deps,
            optional_roots,
        }
    });
    let delta_root_dependencies = lpm_resolver::RootDependencies::with_optional_names(
        spec.delta_deps.clone(),
        spec.delta_optional_roots.clone(),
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
        &spec.delta_deps,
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

    let Some(kept_packages) = materialize_kept_packages(&spec, &input) else {
        return Ok(IncrementalResolutionAttempt::Fallback {
            reused_cache: Some(delta_shared_cache),
        });
    };

    let Some(merged) = unify_and_merge_delta_packages(kept_packages, delta_packages) else {
        return Ok(IncrementalResolutionAttempt::Fallback {
            reused_cache: Some(delta_shared_cache),
        });
    };

    if !kept_packages_are_consistent_for_incremental(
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
            ambient_peer_installs: spec.kept_ambient_peer_installs,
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

fn locked_package_platform_compatible(lp: &lpm_lockfile::LockedPackage) -> bool {
    if lp.os.is_empty() && lp.cpu.is_empty() && lp.libc.is_empty() {
        return true;
    }
    lpm_resolver::is_platform_compatible(&PlatformMeta {
        os: lp.os.clone(),
        cpu: lp.cpu.clone(),
        libc: lp.libc.clone(),
    })
}

fn extract_kept_subgraph_spec(input: &IncrementalResolutionInput<'_>) -> Option<KeptSubgraphSpec> {
    let cache_standalone_lockfile = !workspace_lockfile::active();
    workspace_lockfile::with_package_rows(input.lockfile_path, |lockfile, rows| {
        let mut spec = extract_kept_subgraph_spec_from_rows(&lockfile, rows, input)?;
        if cache_standalone_lockfile {
            spec.cached_lockfile = Some(lockfile);
        }
        Some(spec)
    })
    .ok()
    .flatten()
}

fn materialize_kept_packages(
    spec: &KeptSubgraphSpec,
    input: &IncrementalResolutionInput<'_>,
) -> Option<Vec<InstallPackage>> {
    let build = |rows: &[&lpm_lockfile::LockedPackage]| -> Option<Vec<InstallPackage>> {
        let indexed = LockedRows::indexed(rows);
        let mut kept_packages = Vec::with_capacity(spec.kept_instance_ids.len());
        for &instance_id in &spec.kept_instance_ids {
            let lp = indexed.instance(instance_id)?;
            kept_packages.push(locked_package_to_install_package(
                lp,
                &spec.root_link_map,
                input.constrained_deps,
                &spec.kept_ambient_peer_installs,
                input.arc_client.as_ref(),
                input.route_table,
                input.gate_stats,
            ));
        }
        Some(kept_packages)
    };

    if let Some(lockfile) = spec.cached_lockfile.as_ref() {
        let rows: Vec<&lpm_lockfile::LockedPackage> = lockfile.packages.iter().collect();
        build(&rows)
    } else {
        workspace_lockfile::with_package_rows(input.lockfile_path, |_, rows| build(rows))
            .ok()
            .flatten()
    }
}

fn extract_kept_subgraph_spec_from_rows(
    lockfile: &lpm_lockfile::Lockfile,
    package_rows: &[&lpm_lockfile::LockedPackage],
    input: &IncrementalResolutionInput<'_>,
) -> Option<KeptSubgraphSpec> {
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
        if !locked_package_platform_compatible(lp) {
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

    let kept_instance_ids = kept_rows
        .iter()
        .filter_map(|lp| lp.instance_id)
        .collect::<Vec<_>>();

    Some(KeptSubgraphSpec {
        cached_lockfile: None,
        kept_instance_ids,
        root_link_map,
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
                || delta_pkg.integrity != kept_pkg.integrity
                || delta_pkg.platform != kept_pkg.platform
                || delta_pkg.node_engine != kept_pkg.node_engine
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

struct KeptPeerLookup<'a> {
    by_id: HashMap<PackageInstanceId, (&'a str, Option<NpmVersion>)>,
    versions_by_name: HashMap<&'a str, Vec<Option<NpmVersion>>>,
}

impl<'a> KeptPeerLookup<'a> {
    fn from_packages(packages: &'a [InstallPackage]) -> Self {
        let mut by_id = HashMap::with_capacity(packages.len());
        let mut versions_by_name: HashMap<&'a str, Vec<Option<NpmVersion>>> =
            HashMap::with_capacity(packages.len());
        for pkg in packages {
            let parsed_version = NpmVersion::parse(&pkg.version).ok();
            if let Some(instance_id) = pkg.instance_id {
                by_id.insert(instance_id, (pkg.name.as_str(), parsed_version.clone()));
            }
            versions_by_name
                .entry(pkg.name.as_str())
                .or_default()
                .push(parsed_version);
        }
        Self {
            by_id,
            versions_by_name,
        }
    }
}

fn kept_package_peers_are_clean(
    pkg: &InstallPackage,
    summary: &CachedKeptManifestSummary,
    peer_check_target_names: &HashSet<String>,
    lookup: &KeptPeerLookup<'_>,
) -> bool {
    for (peer_local, peer_range, is_optional) in &summary.peers {
        let parsed_alias = lpm_resolver::ranges::parse_npm_alias(peer_range);
        let (target_name, effective_range, has_alias) = match parsed_alias {
            Some(alias) => (Cow::Owned(alias.target), Cow::Owned(alias.range), true),
            None => (
                Cow::Borrowed(peer_local.as_str()),
                Cow::Borrowed(peer_range.as_str()),
                false,
            ),
        };

        if peer_check_target_names.contains(peer_local.as_str())
            || peer_check_target_names.contains(target_name.as_ref())
        {
            return false;
        }

        let Ok(parsed_range) = NpmRange::parse_registry_spec(effective_range.as_ref()) else {
            return false;
        };
        if parsed_range.dist_tag().is_some() {
            return false;
        }

        if let Some(target_id) = pkg.peer_targets.get(peer_local) {
            let Some((provider_name, provider_version)) = lookup.by_id.get(target_id) else {
                return false;
            };
            if *provider_name != target_name.as_ref() {
                return false;
            }
            let Some(provider_version) = provider_version.as_ref() else {
                return false;
            };
            if !parsed_range.satisfies(provider_version) {
                return false;
            }
        } else if *is_optional && has_alias {
            // Optional aliased peers with no explicit peer_target resolve to Missing
            // in `check_unmet_peers` and emit no warning.
            continue;
        } else {
            match lookup.versions_by_name.get(target_name.as_ref()) {
                None => {
                    if !*is_optional {
                        return false;
                    }
                }
                Some(versions) => {
                    if versions.is_empty() {
                        if !*is_optional {
                            return false;
                        }
                    } else if !versions
                        .iter()
                        .all(|ver| ver.as_ref().is_some_and(|v| parsed_range.satisfies(v)))
                    {
                        return false;
                    }
                }
            }
        }
    }
    true
}

fn collect_omitted_optional_deps(
    pkg: &InstallPackage,
    summary: &CachedKeptManifestSummary,
    omitted: &mut HashSet<(String, String)>,
) {
    for (opt_local, opt_range) in &summary.optional_deps {
        if pkg.dependency_targets.contains_key(opt_local) {
            continue;
        }
        let (target_name, target_range) = match lpm_resolver::ranges::parse_npm_alias(opt_range) {
            Some(alias) => (alias.target, alias.range),
            None => (opt_local.clone(), opt_range.clone()),
        };
        omitted.insert((target_name, target_range));
    }
}

fn metadata_proves_optional_dep_unresolvable_on_current_platform(
    metadata: &lpm_registry::PackageMetadata,
    range_spec: &str,
) -> bool {
    let Ok(parsed_range) = NpmRange::parse_registry_spec(range_spec) else {
        return false;
    };
    let tagged_version = parsed_range.dist_tag().and_then(|tag| {
        metadata
            .dist_tags
            .get(tag)
            .and_then(|version| NpmVersion::parse(version).ok())
    });

    for (ver_str, ver_meta) in &metadata.versions {
        let Ok(ver) = NpmVersion::parse(ver_str) else {
            continue;
        };
        if !parsed_range.satisfies_with_dist_tag(&ver, tagged_version.as_ref()) {
            continue;
        }
        let compatible = (ver_meta.os.is_empty()
            && ver_meta.cpu.is_empty()
            && ver_meta.libc.is_empty())
            || lpm_resolver::is_platform_compatible(&PlatformMeta {
                os: ver_meta.os.clone(),
                cpu: ver_meta.cpu.clone(),
                libc: ver_meta.libc.clone(),
            });
        if compatible {
            return false;
        }
    }

    true
}

enum LocalScanEntry {
    Parsed {
        idx: usize,
        integrity: String,
        summary: Arc<CachedKeptManifestSummary>,
    },
    Missing(usize),
    Invalid,
}

async fn kept_packages_are_consistent_for_incremental(
    kept_packages: &[InstallPackage],
    target_names: &HashSet<String>,
    store_v2_handle: Option<&Arc<lpm_store::v2::Store>>,
    client: &Arc<RegistryClient>,
    route_table: &RouteTable,
) -> bool {
    let lookup = KeptPeerLookup::from_packages(kept_packages);
    let mut summaries: Vec<Option<Arc<CachedKeptManifestSummary>>> = vec![None; kept_packages.len()];
    let mut uncached_indices: Vec<(usize, String)> = Vec::new();

    {
        let cache = kept_manifest_summary_cache()
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (idx, pkg) in kept_packages.iter().enumerate() {
            let Some(integrity) = pkg.integrity.as_deref() else {
                return false;
            };
            if let Some(summary) = cache.get(integrity) {
                if !kept_package_peers_are_clean(pkg, summary, target_names, &lookup) {
                    return false;
                }
                summaries[idx] = Some(Arc::clone(summary));
            } else {
                uncached_indices.push((idx, integrity.to_string()));
            }
        }
    }

    let missing_indices = if uncached_indices.is_empty() {
        Vec::new()
    } else if let Some(store_v2) = store_v2_handle {
        let mut object_jobs: Vec<(usize, String, PathBuf)> =
            Vec::with_capacity(uncached_indices.len());
        let mut unmapped_indices: Vec<usize> = Vec::new();
        for (idx, integrity) in uncached_indices {
            match store_v2.paths().object_dir(&integrity) {
                Ok(dir) => object_jobs.push((idx, integrity, dir.join("package.json"))),
                Err(_) => unmapped_indices.push(idx),
            }
        }

        if object_jobs.is_empty() {
            unmapped_indices
        } else {
            let scan_targets = target_names.clone();
            let scan_result = tokio::task::spawn_blocking(move || {
                let job_count = object_jobs.len();
                let worker_count = std::thread::available_parallelism()
                    .map_or(1, std::num::NonZeroUsize::get)
                    .clamp(1, 8)
                    .min(job_count);
                let next_job = AtomicUsize::new(0);
                let cancelled = AtomicBool::new(false);
                let jobs_ref = &object_jobs;
                let targets_ref = &scan_targets;

                let worker_results: Vec<Vec<LocalScanEntry>> = std::thread::scope(|scope| {
                    let mut handles = Vec::with_capacity(worker_count);
                    for _ in 0..worker_count {
                        handles.push(scope.spawn(|| {
                            let mut out = Vec::new();
                            while !cancelled.load(Ordering::Relaxed) {
                                let pos = next_job.fetch_add(1, Ordering::Relaxed);
                                if pos >= job_count {
                                    break;
                                }
                                let (idx, ref integrity, ref manifest_path) = jobs_ref[pos];
                                let Ok(bytes) = lpm_common::read_file_capped(
                                    manifest_path,
                                    lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                                ) else {
                                    out.push(LocalScanEntry::Missing(idx));
                                    continue;
                                };
                                let Some(summary) = parse_kept_manifest_summary_bytes(&bytes)
                                else {
                                    cancelled.store(true, Ordering::Relaxed);
                                    out.push(LocalScanEntry::Invalid);
                                    break;
                                };
                                if summary.peers.iter().any(|(peer_local, peer_range, _)| {
                                    if targets_ref.contains(peer_local.as_str()) {
                                        return true;
                                    }
                                    lpm_resolver::ranges::parse_npm_alias(peer_range)
                                        .is_some_and(|alias| targets_ref.contains(&alias.target))
                                }) {
                                    cancelled.store(true, Ordering::Relaxed);
                                    out.push(LocalScanEntry::Invalid);
                                    break;
                                }
                                out.push(LocalScanEntry::Parsed {
                                    idx,
                                    integrity: integrity.clone(),
                                    summary,
                                });
                            }
                            out
                        }));
                    }
                    handles
                        .into_iter()
                        .map(|handle| handle.join().unwrap_or_else(|_| vec![LocalScanEntry::Invalid]))
                        .collect()
                });

                (cancelled.load(Ordering::Relaxed), worker_results)
            })
            .await;

            let Ok((cancelled, batches)) = scan_result else {
                return false;
            };
            let mut newly_parsed: Vec<(String, Arc<CachedKeptManifestSummary>)> = Vec::new();
            let mut missing = unmapped_indices;
            let mut saw_invalid = cancelled;

            for batch in batches {
                for entry in batch {
                    match entry {
                        LocalScanEntry::Parsed {
                            idx,
                            integrity,
                            summary,
                        } => {
                            newly_parsed.push((integrity, Arc::clone(&summary)));
                            summaries[idx] = Some(summary);
                        }
                        LocalScanEntry::Missing(idx) => missing.push(idx),
                        LocalScanEntry::Invalid => saw_invalid = true,
                    }
                }
            }

            if !newly_parsed.is_empty() {
                let mut cache = kept_manifest_summary_cache()
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for (integrity, summary) in newly_parsed {
                    if cache.len() >= MAX_CACHED_MANIFEST_SUMMARIES && !cache.contains_key(&integrity)
                    {
                        break;
                    }
                    cache.entry(integrity).or_insert(summary);
                }
            }

            if saw_invalid {
                return false;
            }

            for (idx, pkg) in kept_packages.iter().enumerate() {
                if let Some(summary) = summaries[idx].as_deref()
                    && !kept_package_peers_are_clean(pkg, summary, target_names, &lookup)
                {
                    return false;
                }
            }

            missing
        }
    } else {
        uncached_indices.into_iter().map(|(idx, _)| idx).collect()
    };

    if !missing_indices.is_empty() {
        let fetched: Vec<(usize, Option<Arc<CachedKeptManifestSummary>>)> =
            stream::iter(missing_indices.into_iter().map(|idx| {
                let pkg_name = kept_packages[idx].name.clone();
                let pkg_version = kept_packages[idx].version.clone();
                let route = route_table.route_for_package(&pkg_name);
                let client = Arc::clone(client);
                async move {
                    let summary = client
                        .cached_package_metadata(&pkg_name, &route)
                        .await
                        .and_then(|metadata| {
                            metadata
                                .version(&pkg_version)
                                .map(summary_from_version_metadata)
                        });
                    (idx, summary)
                }
            }))
            .buffer_unordered(16)
            .collect()
            .await;

        let mut cache_updates: Vec<(String, Arc<CachedKeptManifestSummary>)> = Vec::new();
        for (idx, summary) in fetched {
            let Some(summary) = summary else {
                return false;
            };
            if !kept_package_peers_are_clean(&kept_packages[idx], &summary, target_names, &lookup) {
                return false;
            }
            if let Some(integrity) = kept_packages[idx].integrity.as_ref() {
                cache_updates.push((integrity.clone(), Arc::clone(&summary)));
            }
            summaries[idx] = Some(summary);
        }
        if !cache_updates.is_empty() {
            let mut cache = kept_manifest_summary_cache()
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (integrity, summary) in cache_updates {
                if cache.len() >= MAX_CACHED_MANIFEST_SUMMARIES && !cache.contains_key(&integrity) {
                    break;
                }
                cache.entry(integrity).or_insert(summary);
            }
        }
    }

    let mut omitted_optional_deps: HashSet<(String, String)> = HashSet::new();
    for (idx, pkg) in kept_packages.iter().enumerate() {
        let Some(summary) = summaries[idx].as_deref() else {
            return false;
        };
        collect_omitted_optional_deps(pkg, summary, &mut omitted_optional_deps);
    }

    if !omitted_optional_deps.is_empty() {
        let checks: Vec<bool> = stream::iter(omitted_optional_deps.into_iter().map(
            |(target_name, target_range)| {
                let route = route_table.route_for_package(&target_name);
                let client = Arc::clone(client);
                async move {
                    let Some(metadata) = client.cached_package_metadata(&target_name, &route).await
                    else {
                        return false;
                    };
                    metadata_proves_optional_dep_unresolvable_on_current_platform(
                        &metadata,
                        &target_range,
                    )
                }
            },
        ))
        .buffer_unordered(16)
        .collect()
        .await;

        if checks.into_iter().any(|proven_unresolvable| !proven_unresolvable) {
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
    fn merge_rejects_overlapping_integrity_mismatch() {
        let kept_shared = make_pkg("ms", "1.0.0", "existing->ms", &[], false);
        let mut delta_shared = make_pkg("ms", "1.0.0", "added->ms", &[], false);
        delta_shared.integrity = Some("sha512-different-artifact".to_string());

        assert!(unify_and_merge_delta_packages(vec![kept_shared], vec![delta_shared]).is_none());
    }

    #[test]
    fn kept_peer_check_rejects_unmet_required_peer_and_mismatched_optional_peer() {
        let kept_with_unmet = make_pkg("plugin", "1.0.0", "plugin", &[], true);
        let lookup = KeptPeerLookup::from_packages(std::slice::from_ref(&kept_with_unmet));
        let empty_targets = HashSet::new();

        let required_missing = parse_kept_manifest_summary_bytes(
            br#"{"name":"plugin","peerDependencies":{"react":"^18.0.0"}}"#,
        )
        .expect("summary parses");
        assert!(
            !kept_package_peers_are_clean(&kept_with_unmet, &required_missing, &empty_targets, &lookup),
            "existing unmet required peer must decline incremental reuse so warnings are preserved"
        );

        let optional_missing = parse_kept_manifest_summary_bytes(
            br#"{"name":"plugin","peerDependencies":{"react":"^18.0.0"},"peerDependenciesMeta":{"react":{"optional":true}}}"#,
        )
        .expect("summary parses");
        assert!(
            kept_package_peers_are_clean(&kept_with_unmet, &optional_missing, &empty_targets, &lookup),
            "missing optional peer emits no warning and stays eligible"
        );

        let react_17 = make_pkg("react", "17.0.2", "react", &[], true);
        let pkgs_with_mismatch = [kept_with_unmet.clone(), react_17];
        let lookup_with_mismatch = KeptPeerLookup::from_packages(&pkgs_with_mismatch);
        assert!(
            !kept_package_peers_are_clean(
                &kept_with_unmet,
                &optional_missing,
                &empty_targets,
                &lookup_with_mismatch
            ),
            "mismatched optional peer emits a warning and must decline incremental reuse"
        );
    }

    #[test]
    fn omitted_optional_dep_check_declines_when_compatible_on_current_platform() {
        let current_os = match std::env::consts::OS {
            "macos" => "darwin",
            "windows" => "win32",
            other => other,
        };
        let metadata: lpm_registry::PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "platform-bin",
            "versions": {
                "1.0.0": {
                    "name": "platform-bin",
                    "version": "1.0.0",
                    "os": [current_os]
                }
            }
        }))
        .expect("parse metadata");
        assert!(
            !metadata_proves_optional_dep_unresolvable_on_current_platform(&metadata, "^1.0.0"),
            "optional dep compatible with current platform must decline incremental reuse"
        );

        let incompatible: lpm_registry::PackageMetadata =
            serde_json::from_value(serde_json::json!({
                "name": "other-os-bin",
                "versions": {
                    "1.0.0": {
                        "name": "other-os-bin",
                        "version": "1.0.0",
                        "os": ["nonexistent-os"]
                    }
                }
            }))
            .expect("parse incompatible metadata");
        assert!(
            metadata_proves_optional_dep_unresolvable_on_current_platform(&incompatible, "^1.0.0"),
            "optional dep incompatible with current platform remains eligible"
        );
    }

    #[test]
    fn byte_prescan_detects_plain_and_escaped_peer_and_optional_dependencies() {
        let plain =
            parse_kept_manifest_summary_bytes(br#"{"name":"a","version":"1.0.0"}"#).unwrap();
        assert!(plain.peers.is_empty() && plain.optional_deps.is_empty());

        let with_peer = parse_kept_manifest_summary_bytes(
            br#"{"name":"a","peerDependencies":{"react":">=18"}}"#,
        )
        .unwrap();
        assert_eq!(
            with_peer.peers,
            vec![("react".to_string(), ">=18".to_string(), false)]
        );

        let escaped = parse_kept_manifest_summary_bytes(
            br#"{"name":"a","peer\u0044ependencies":{"react":">=18"}}"#,
        )
        .unwrap();
        assert_eq!(
            escaped.peers,
            vec![("react".to_string(), ">=18".to_string(), false)]
        );

        let with_optional_and_bundled = parse_kept_manifest_summary_bytes(
            br#"{"name":"a","optionalDependencies":{"native-bin":"^1.0.0","vendored":"1.0.0"},"bundleDependencies":["vendored"]}"#,
        )
        .unwrap();
        assert_eq!(
            with_optional_and_bundled.optional_deps,
            vec![("native-bin".to_string(), "^1.0.0".to_string())]
        );
    }
}
