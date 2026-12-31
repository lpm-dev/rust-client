use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use futures::stream::{self, StreamExt as _};
use lpm_common::{LpmError, PackageInstanceId};
use lpm_registry::{RegistryClient, RouteTable, UpstreamRoute};
use lpm_resolver::{CanonicalKey, NpmRange, NpmVersion, OverrideSet};
use serde::{Deserialize, Serialize};

use super::super::lockfile::{
    LockedRows, RegistrySourceContext, build_latest_versions, locked_package_to_install_package,
    locked_registry_source_matches_active_route, lockfile_needs_dependency_engine_repair,
    lockfile_needs_peer_state_repair, lockfile_needs_scoped_peer_refresh,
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
const MAX_UNCACHED_OPTIONAL_PROBES: usize = 64;
const INCREMENTAL_SUMMARY_INDEX_FILE: &str = "incremental-kept-summaries-v1.json";
const INCREMENTAL_SUMMARY_INDEX_VERSION: u32 = 1;
const INCREMENTAL_SUMMARY_INDEX_CAP_BYTES: u64 = 16 * 1024 * 1024;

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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct CachedKeptManifestSummary {
    /// `(peer_local_name, range_spec, is_optional)`
    peers: Vec<(String, String, bool)>,
    /// `(optional_dep_local_name, range_spec)` excluding bundled dependencies
    optional_deps: Vec<(String, String)>,
}

#[derive(Debug, Serialize, Deserialize)]
struct DiskKeptManifestSummaryIndex {
    version: u32,
    entries: HashMap<String, CachedKeptManifestSummary>,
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

fn route_summary_scope<'a>(client: &'a RegistryClient, route: &'a UpstreamRoute) -> &'a str {
    match route {
        UpstreamRoute::LpmWorker => client.base_url(),
        UpstreamRoute::NpmDirect => client.npm_registry_url(),
        UpstreamRoute::Custom { target, .. } => target.base_url.as_ref(),
    }
}

fn registry_summary_cache_key(
    client: &RegistryClient,
    route: &UpstreamRoute,
    pkg_name: &str,
    pkg_version: &str,
    integrity: &str,
) -> String {
    let scope = route_summary_scope(client, route);
    let mut key = String::with_capacity(
        4 + scope.len() + pkg_name.len() + pkg_version.len() + integrity.len() + 3,
    );
    key.push_str("reg:");
    key.push_str(scope);
    key.push('\0');
    key.push_str(pkg_name);
    key.push('\0');
    key.push_str(pkg_version);
    key.push('\0');
    key.push_str(integrity);
    key
}

fn load_disk_kept_summary_index(
    cache_dir: &Path,
) -> HashMap<String, Arc<CachedKeptManifestSummary>> {
    use std::io::Read as _;

    let path = cache_dir.join(INCREMENTAL_SUMMARY_INDEX_FILE);
    let Ok((file, metadata)) = lpm_common::open_regular_file_nonblocking(&path) else {
        return HashMap::new();
    };
    if metadata.len() > INCREMENTAL_SUMMARY_INDEX_CAP_BYTES {
        return HashMap::new();
    }
    let reader = std::io::BufReader::new(file.take(INCREMENTAL_SUMMARY_INDEX_CAP_BYTES));
    let Ok(index): Result<DiskKeptManifestSummaryIndex, _> = serde_json::from_reader(reader) else {
        return HashMap::new();
    };
    if index.version != INCREMENTAL_SUMMARY_INDEX_VERSION {
        return HashMap::new();
    }
    let mut out = HashMap::with_capacity(index.entries.len().min(MAX_CACHED_MANIFEST_SUMMARIES));
    for (key, summary) in index
        .entries
        .into_iter()
        .take(MAX_CACHED_MANIFEST_SUMMARIES)
    {
        let arc = if summary.peers.is_empty() && summary.optional_deps.is_empty() {
            empty_manifest_summary()
        } else {
            Arc::new(summary)
        };
        out.insert(key, arc);
    }
    out
}

fn disk_kept_summary_index_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

fn persist_disk_kept_summary_index(
    cache_dir: &Path,
    new_entries: &[(String, Arc<CachedKeptManifestSummary>)],
) {
    use std::io::Read as _;

    if new_entries.is_empty() {
        return;
    }
    let _guard = disk_kept_summary_index_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let path = cache_dir.join(INCREMENTAL_SUMMARY_INDEX_FILE);
    let mut entries: HashMap<String, CachedKeptManifestSummary> =
        match lpm_common::open_regular_file_nonblocking(&path) {
            Ok((file, metadata)) if metadata.len() <= INCREMENTAL_SUMMARY_INDEX_CAP_BYTES => {
                let reader =
                    std::io::BufReader::new(file.take(INCREMENTAL_SUMMARY_INDEX_CAP_BYTES));
                serde_json::from_reader::<_, DiskKeptManifestSummaryIndex>(reader)
                    .ok()
                    .filter(|idx| idx.version == INCREMENTAL_SUMMARY_INDEX_VERSION)
                    .map(|idx| idx.entries)
                    .unwrap_or_default()
            }
            _ => HashMap::new(),
        };

    let mut changed = false;
    for (key, summary) in new_entries {
        if entries.len() >= MAX_CACHED_MANIFEST_SUMMARIES && !entries.contains_key(key) {
            break;
        }
        if entries.get(key) != Some(summary.as_ref()) {
            entries.insert(key.clone(), (**summary).clone());
            changed = true;
        }
    }
    if !changed {
        return;
    }

    let payload = DiskKeptManifestSummaryIndex {
        version: INCREMENTAL_SUMMARY_INDEX_VERSION,
        entries,
    };
    let Ok(bytes) = serde_json::to_vec(&payload) else {
        return;
    };
    if bytes.len() as u64 > INCREMENTAL_SUMMARY_INDEX_CAP_BYTES {
        return;
    }
    if lpm_registry::ensure_private_metadata_cache_dir(cache_dir).is_err() {
        return;
    }
    let _ = lpm_common::write_file_atomic_with_options(
        &path,
        bytes,
        lpm_common::AtomicWriteOptions::new().unix_mode(0o600),
    );
}

pub(super) fn record_resolved_manifest_summaries(
    client: &RegistryClient,
    route_table: &RouteTable,
    packages: &[InstallPackage],
    cache: &HashMap<CanonicalKey, Arc<lpm_resolver::CachedPackageInfo>>,
) {
    let mut updates: Vec<(String, Arc<CachedKeptManifestSummary>)> = Vec::new();
    for pkg in packages {
        let Some(integrity) = pkg.integrity.as_deref() else {
            continue;
        };
        let canonical = CanonicalKey::from_dep_name(&pkg.name);
        let Some(info) = cache.get(&canonical) else {
            continue;
        };
        let Some(peer_iter) = info.peer_dependencies(&pkg.version) else {
            continue;
        };
        let Some(dep_iter) = info.dependencies(&pkg.version) else {
            continue;
        };

        let peers: Vec<(String, String, bool)> = peer_iter
            .map(|peer| {
                let range = match peer.alias {
                    Some(target) => format!("npm:{target}@{}", peer.range),
                    None => peer.range.to_owned(),
                };
                (peer.name.to_owned(), range, peer.optional)
            })
            .collect();
        let optional_deps: Vec<(String, String)> = dep_iter
            .filter(|dep| dep.optional && !dep.bundled)
            .map(|dep| {
                let range = match dep.alias {
                    Some(target) => format!("npm:{target}@{}", dep.range),
                    None => dep.range.to_owned(),
                };
                (dep.name.to_owned(), range)
            })
            .collect();

        let summary = if peers.is_empty() && optional_deps.is_empty() {
            empty_manifest_summary()
        } else {
            Arc::new(CachedKeptManifestSummary {
                peers,
                optional_deps,
            })
        };
        let route = route_table.route_for_package(&pkg.name);
        let key = registry_summary_cache_key(client, &route, &pkg.name, &pkg.version, integrity);
        updates.push((key, summary));
    }

    if updates.is_empty() {
        return;
    }

    let mut newly_changed: Vec<(String, Arc<CachedKeptManifestSummary>)> = Vec::new();
    {
        let mut mem = kept_manifest_summary_cache()
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (key, summary) in updates {
            if mem.len() >= MAX_CACHED_MANIFEST_SUMMARIES && !mem.contains_key(&key) {
                break;
            }
            if mem.get(&key).map(Arc::as_ref) != Some(summary.as_ref()) {
                mem.insert(key.clone(), Arc::clone(&summary));
                newly_changed.push((key, summary));
            }
        }
    }

    if newly_changed.is_empty() {
        return;
    }

    if let Some(cache_dir) = client.cache_dir() {
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                let cache_dir = cache_dir.to_path_buf();
                drop(runtime.spawn_blocking(move || {
                    persist_disk_kept_summary_index(&cache_dir, &newly_changed);
                }));
            }
            Err(_) => persist_disk_kept_summary_index(cache_dir, &newly_changed),
        }
    }
}

fn summary_from_cached_version_manifest(
    version_meta: lpm_registry::CachedVersionManifestSummary,
) -> Arc<CachedKeptManifestSummary> {
    if version_meta.peer_dependencies.is_empty() && version_meta.optional_dependencies.is_empty() {
        return empty_manifest_summary();
    }
    let bundled: HashSet<String> = version_meta.bundle_dependencies.into_iter().collect();
    let peers = version_meta
        .peer_dependencies
        .into_iter()
        .map(|(name, range)| {
            let is_optional = version_meta
                .peer_dependencies_meta
                .get(&name)
                .is_some_and(|meta| meta.optional);
            (name, range, is_optional)
        })
        .collect::<Vec<_>>();
    let optional_deps = version_meta
        .optional_dependencies
        .into_iter()
        .filter(|(name, _)| !bundled.contains(name))
        .collect::<Vec<_>>();
    if peers.is_empty() && optional_deps.is_empty() {
        return empty_manifest_summary();
    }
    Arc::new(CachedKeptManifestSummary {
        peers,
        optional_deps,
    })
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

pub(super) struct IncrementalResolutionInput<'a> {
    pub(super) lockfile_path: &'a Path,
    pub(super) current_importer_snapshot: &'a lpm_lockfile::ImporterSnapshot,
    pub(super) catalog_resolutions: &'a [lpm_workspace::CatalogProtocolResolution],
    pub(super) dependency_catalog_resolution_count: usize,
    pub(super) constrained_deps: &'a HashMap<String, String>,
    pub(super) optional_registry_roots: &'a HashSet<String>,
    pub(super) own_required_registry_peers: &'a HashMap<String, String>,
    pub(super) pkg: &'a lpm_workspace::PackageJson,
    pub(super) arc_client: &'a Arc<RegistryClient>,
    pub(super) route_table: &'a RouteTable,
    pub(super) gate_stats: &'a GateStats,
    pub(super) store_v2_handle: Option<&'a Arc<lpm_store::v2::Store>>,
    pub(super) override_set: &'a OverrideSet,
    pub(super) overrides_changed: bool,
    pub(super) workspace_root_provider_state_changed: bool,
    pub(super) force: bool,
    pub(super) verify_registry_signatures: bool,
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
    pub(super) peer_warnings: Vec<lpm_resolver::PeerWarning>,
    pub(super) resolver_providers: HashSet<String>,
}

pub(super) enum IncrementalResolutionAttempt {
    Hit(Box<IncrementalResolutionOutcome>),
    Fallback {
        reused_cache: Option<lpm_resolver::SharedCache>,
    },
}

struct KeptSubgraphSpec {
    cached_lockfile: Option<Arc<lpm_lockfile::Lockfile>>,
    /// From version 15 the lockfile records which peer and dependency edges
    /// are optional; an older one's kept rows take that from their manifests.
    lockfile_version: u32,
    kept_row_indices: Vec<usize>,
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
            resolution_mode: input.resolver_policy.resolution_mode(),
            deps,
            optional_roots,
        }
    });
    let delta_root_dependencies = lpm_resolver::RootDependencies::with_optional_names(
        spec.delta_deps.clone(),
        spec.delta_optional_roots.clone(),
    );

    let delta_resolve =
        match workspace_resolution::coalesce_incremental_delta_resolve(delta_key, || {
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
                lpm_resolver::resolve_greedy_fused_attempt_roots(
                    client,
                    delta_root_dependencies,
                    OverrideSet::empty(),
                    route_table,
                    npm_fanout,
                    shared_cache,
                    auto_install_peers,
                    true,
                    policy,
                    fact_cache,
                    metadata_concurrency,
                )
                .await
                .map_err(|_| ())
            }
        })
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

    let Some(mut merged) = unify_and_merge_delta_packages(kept_packages, delta_packages) else {
        return Ok(IncrementalResolutionAttempt::Fallback {
            reused_cache: Some(delta_shared_cache),
        });
    };

    if !delta_transitive_edges_respect_kept_root_preference(
        &merged.packages[..merged.kept_count],
        &delta_resolve,
    ) {
        return Ok(IncrementalResolutionAttempt::Fallback {
            reused_cache: Some(delta_shared_cache),
        });
    }

    let Some((kept_summaries, carried_peer_warnings)) = kept_package_summaries_for_incremental(
        &merged.packages[..merged.kept_count],
        spec.lockfile_version,
        &merged.peer_check_target_names,
        input.auto_install_peers,
        input.pkg.name.as_deref(),
        input.store_v2_handle,
        input.arc_client,
        input.route_table,
    )
    .await
    else {
        return Ok(IncrementalResolutionAttempt::Fallback {
            reused_cache: Some(delta_shared_cache),
        });
    };
    if spec.lockfile_version
        < lpm_lockfile::LOCKFILE_VERSION_WITH_OPTIONAL_PEER_EDGES
            .max(lpm_lockfile::LOCKFILE_VERSION_WITH_OPTIONAL_DEPENDENCY_EDGES)
        && !record_kept_optionality(&mut merged.packages[..merged.kept_count], &kept_summaries)
    {
        return Ok(IncrementalResolutionAttempt::Fallback {
            reused_cache: Some(delta_shared_cache),
        });
    }

    if !merged.coexisting_names.is_empty()
        && !coexisting_versions_are_range_disjoint(
            &merged.packages[..merged.kept_count],
            &merged.packages[merged.kept_count..],
            &merged.coexisting_names,
            input.constrained_deps,
            &spec.delta_deps,
            &delta_resolve,
            &kept_summaries,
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

    record_resolved_manifest_summaries(
        input.arc_client.as_ref(),
        input.route_table,
        &merged.packages[merged.kept_count..],
        &delta_resolve.cache,
    );

    let resolver_providers = if !carried_peer_warnings.is_empty() {
        merged
            .packages
            .iter()
            .map(super::super::install_pkg_key)
            .collect()
    } else {
        HashSet::new()
    };

    let latest_versions = build_latest_versions(&delta_resolve.cache);
    tracing::debug!(
        kept = merged.kept_count,
        delta = merged.packages.len().saturating_sub(merged.kept_count),
        carried_peer_warnings = carried_peer_warnings.len(),
        "reused unchanged locked subgraphs via incremental resolution"
    );

    Ok(IncrementalResolutionAttempt::Hit(Box::new(
        IncrementalResolutionOutcome {
            packages: merged.packages,
            ambient_peer_installs: spec.kept_ambient_peer_installs,
            platform_skipped: delta_resolve.platform_skipped,
            latest_versions,
            resolver_stage_timing: delta_resolve.stage_timing,
            peer_warnings: carried_peer_warnings,
            resolver_providers,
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
        || input.resolver_policy.before_cutoff_nanos().is_some()
        || input.resolver_policy.requires_trust_history()
        || input.resolver_policy.has_package_extensions()
        || !input.tarball_url_install_pkgs.is_empty()
        || !input.v2_workspace_root_pre_resolve.install_pkgs.is_empty()
        || !input.non_registry_source_deps.is_empty()
        || !input.promoted_workspace_registry_roots.is_empty()
        || input.strict_peer_dependencies
        || input
            .locked_integrities
            .is_some_and(super::super::LockedIntegrities::is_migrated)
        || input.constrained_deps.is_empty()
    {
        return false;
    }

    if !input.own_required_registry_peers.is_empty() {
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

fn importer_raw_specs(snapshot: &lpm_lockfile::ImporterSnapshot) -> HashMap<&str, (&str, bool)> {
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
    lpm_resolver::is_platform_compatible_values(
        lp.os.iter().map(String::as_str),
        lp.cpu.iter().map(String::as_str),
        lp.libc.iter().map(String::as_str),
    )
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
    if let Some(lockfile) = spec.cached_lockfile.as_ref() {
        let mut kept_packages = Vec::with_capacity(spec.kept_row_indices.len());
        for &row_idx in &spec.kept_row_indices {
            let lp = lockfile.packages.get(row_idx)?;
            kept_packages.push(locked_package_to_install_package(
                lp,
                spec.lockfile_version,
                &spec.root_link_map,
                input.constrained_deps,
                &spec.kept_ambient_peer_installs,
                RegistrySourceContext::new(input.route_table, input.arc_client.as_ref()),
                input.gate_stats,
            ));
        }
        Some(kept_packages)
    } else {
        workspace_lockfile::with_package_rows(input.lockfile_path, |_, rows| {
            let mut kept_packages = Vec::with_capacity(spec.kept_row_indices.len());
            for &row_idx in &spec.kept_row_indices {
                let lp = *rows.get(row_idx)?;
                kept_packages.push(locked_package_to_install_package(
                    lp,
                    spec.lockfile_version,
                    &spec.root_link_map,
                    input.constrained_deps,
                    &spec.kept_ambient_peer_installs,
                    RegistrySourceContext::new(input.route_table, input.arc_client.as_ref()),
                    input.gate_stats,
                ));
            }
            Some(kept_packages)
        })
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
        || lockfile_needs_scoped_peer_refresh(lockfile)
        || lockfile.metadata.resolved_with.as_deref()
            == Some(lpm_migrate::MIGRATED_LOCKFILE_RESOLVER)
        || lockfile.metadata.auto_isolated_peer_conflicts
    {
        return None;
    }

    let old_importer = lockfile.importers.get(".")?;
    if old_importer.auto_install_peers != Some(input.auto_install_peers)
        || !old_importer.lpm_overrides.is_empty()
        || !old_importer.overrides.is_empty()
        || !old_importer.resolutions.is_empty()
        || !old_importer.pnpm_overrides.is_empty()
        || old_importer.patches_fingerprint != input.current_importer_snapshot.patches_fingerprint
        || old_importer.package_extensions_fingerprint
            != input
                .current_importer_snapshot
                .package_extensions_fingerprint
        || old_importer.resolution_mode != input.current_importer_snapshot.resolution_mode
    {
        return None;
    }

    let old_specs = importer_raw_specs(old_importer);
    let current_specs = importer_raw_specs(input.current_importer_snapshot);

    // Allow workspace root / member adds when declared `workspace_member_deps`
    // are unchanged (same raw spec & optionality in old and current manifests).
    let mut unchanged_workspace_member_locals: HashSet<&str> =
        HashSet::with_capacity(input.workspace_member_deps.len());
    for member in input.workspace_member_deps {
        let local = member.link_name.as_str();
        let old_entry = old_specs.get(local)?;
        let current_entry = current_specs.get(local)?;
        if old_entry != current_entry {
            return None;
        }
        unchanged_workspace_member_locals.insert(local);
    }

    // Bail on removals so full resolution (or uninstall's dedicated path) owns pruning.
    if old_specs.keys().any(|old_local| {
        !input.constrained_deps.contains_key(*old_local)
            && !unchanged_workspace_member_locals.contains(*old_local)
    }) {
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
        let raw_spec_matches = old_specs
            .get(local.as_str())
            .is_some_and(|&(old_raw, old_opt)| {
                current_specs.get(local.as_str()) == Some(&(old_raw, old_opt))
                    && old_opt == is_optional
            });
        let catalog_matches = dep_catalogs.get(local.as_str()).is_none_or(|resolution| {
            lockfile
                .catalogs
                .get(&resolution.catalog_name)
                .and_then(|entries| entries.get(local.as_str()))
                .is_some_and(|entry| {
                    entry.specifier == resolution.specifier
                        && entry.reference == resolution.reference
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

    if delta_deps
        .keys()
        .any(|local| unchanged_workspace_member_locals.contains(local.as_str()))
    {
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
        if !locked_package_platform_compatible(lp) && !lp.optional {
            return None;
        }
        let integrity = lp.integrity.as_ref()?;
        if input.verify_registry_signatures
            && lp.registry_signatures.is_empty()
            && !crate::registry_signatures::is_lpm_registry_package(
                input.arc_client,
                &lp.name,
                lp.source.as_deref(),
                lp.tarball.as_deref(),
            )
            && !super::super::linking::names_stored_object(integrity)
        {
            return None;
        }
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

    let mut row_index_by_id: HashMap<PackageInstanceId, usize> =
        HashMap::with_capacity(package_rows.len());
    for (idx, lp) in package_rows.iter().enumerate() {
        if let Some(instance_id) = lp.instance_id {
            row_index_by_id.insert(instance_id, idx);
        }
    }

    let kept_row_indices = kept_rows
        .iter()
        .map(|lp| {
            lp.instance_id
                .and_then(|id| row_index_by_id.get(&id).copied())
        })
        .collect::<Option<Vec<_>>>()?;

    Some(KeptSubgraphSpec {
        cached_lockfile: None,
        lockfile_version: lockfile.metadata.lockfile_version,
        kept_row_indices,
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
    coexisting_names: HashSet<String>,
}

fn unify_and_merge_delta_packages(
    mut kept_packages: Vec<InstallPackage>,
    delta_packages: Vec<InstallPackage>,
) -> Option<MergedPackages> {
    let mut kept_by_name_version: HashMap<(String, String), Option<usize>> =
        HashMap::with_capacity(kept_packages.len());
    let mut kept_name_counts: HashMap<String, usize> = HashMap::with_capacity(kept_packages.len());
    let mut kept_root_links: HashSet<String> = HashSet::new();
    for (idx, pkg) in kept_packages.iter().enumerate() {
        *kept_name_counts.entry(pkg.name.clone()).or_insert(0) += 1;
        kept_by_name_version
            .entry((pkg.name.clone(), pkg.version.clone()))
            .and_modify(|slot| *slot = None)
            .or_insert(Some(idx));
        if let Some(roots) = pkg.root_link_names.as_deref() {
            for local in roots {
                kept_root_links.insert(local.clone());
            }
        }
    }

    let mut overlapping: Vec<(InstallPackage, usize)> = Vec::new();
    let mut brand_new: Vec<InstallPackage> = Vec::with_capacity(delta_packages.len());
    let mut coexisting_names: HashSet<String> = HashSet::new();
    let mut id_remap: HashMap<PackageInstanceId, PackageInstanceId> = HashMap::new();

    for delta_pkg in delta_packages {
        let delta_id = delta_pkg.instance_id?;
        if let Some(&maybe_kept_idx) =
            kept_by_name_version.get(&(delta_pkg.name.clone(), delta_pkg.version.clone()))
        {
            let kept_idx = maybe_kept_idx?;
            let kept_pkg = &kept_packages[kept_idx];
            // Promoting an already-kept non-root package to a direct root when
            // other kept versions of the same canonical name exist can cause
            // full resolution to rebind kept parents from those other versions
            // to this new root. Fall back so full resolution re-evaluates them.
            if delta_pkg.is_direct
                && !kept_pkg.is_direct
                && kept_name_counts.get(&kept_pkg.name).copied().unwrap_or(0) > 1
            {
                return None;
            }
            if delta_pkg.source != kept_pkg.source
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
            if delta_pkg
                .root_link_names
                .as_deref()
                .is_some_and(|roots| roots.iter().any(|local| kept_root_links.contains(local)))
            {
                return None;
            }
            if kept_name_counts.contains_key(&delta_pkg.name) {
                coexisting_names.insert(delta_pkg.name.clone());
            }
            brand_new.push(delta_pkg);
        }
    }

    for (delta_pkg, kept_idx) in &overlapping {
        let kept_pkg = &kept_packages[*kept_idx];
        for (local, delta_target_id) in &delta_pkg.dependency_targets {
            let mapped_target_id = id_remap
                .get(delta_target_id)
                .copied()
                .unwrap_or(*delta_target_id);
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
        coexisting_names,
    })
}

fn split_dep_target_and_range<'a>(
    local_name: &'a str,
    raw_spec: &'a str,
) -> (Cow<'a, str>, Cow<'a, str>) {
    match lpm_resolver::ranges::parse_npm_alias(raw_spec) {
        Some(alias) => (Cow::Owned(alias.target), Cow::Owned(alias.range)),
        None => (Cow::Borrowed(local_name), Cow::Borrowed(raw_spec)),
    }
}

fn range_satisfies_any_version(raw_range: &str, versions: &[NpmVersion]) -> Option<bool> {
    let parsed = NpmRange::parse_registry_spec(raw_range).ok()?;
    if parsed.dist_tag().is_some() {
        return None;
    }
    for version in versions {
        if parsed.is_wildcard() && version.is_prerelease() {
            return None;
        }
        if parsed.satisfies(version) {
            return Some(true);
        }
    }
    Some(false)
}

#[derive(Deserialize)]
struct KeptDepRangesManifest {
    #[serde(default)]
    dependencies: HashMap<String, serde_json::Value>,
    #[serde(default, rename = "optionalDependencies")]
    optional_dependencies: HashMap<String, serde_json::Value>,
    #[serde(default, rename = "bundleDependencies")]
    bundle_dependencies: Option<serde_json::Value>,
    #[serde(default, rename = "bundledDependencies")]
    bundled_dependencies: Option<serde_json::Value>,
}

fn parse_kept_dep_ranges_from_manifest(bytes: &[u8]) -> Option<HashMap<String, String>> {
    let parsed: KeptDepRangesManifest =
        serde_json::from_slice(lpm_common::strip_utf8_bom_bytes(bytes)).ok()?;
    let bundled = extract_bundled_dependency_names(
        parsed.bundle_dependencies.as_ref(),
        parsed.bundled_dependencies.as_ref(),
    );
    let mut out =
        HashMap::with_capacity(parsed.dependencies.len() + parsed.optional_dependencies.len());
    for (name, value) in parsed.optional_dependencies {
        if !bundled.contains(&name) {
            out.insert(name, value.as_str()?.to_string());
        }
    }
    for (name, value) in parsed.dependencies {
        if !bundled.contains(&name) {
            out.insert(name, value.as_str()?.to_string());
        }
    }
    Some(out)
}

/// Verify that no delta transitive edge reused a kept `(name, version)` when a
/// different kept version declared by the root manifest also satisfies that
/// edge's range, matching full resolution's root-version preference.
fn delta_transitive_edges_respect_kept_root_preference(
    kept_packages: &[InstallPackage],
    delta_resolve: &lpm_resolver::ResolveResult,
) -> bool {
    let mut kept_root_versions_by_name: HashMap<&str, Vec<(&str, NpmVersion)>> = HashMap::new();
    for pkg in kept_packages {
        if !pkg.is_direct {
            continue;
        }
        let Ok(parsed) = NpmVersion::parse(&pkg.version) else {
            return false;
        };
        kept_root_versions_by_name
            .entry(pkg.name.as_str())
            .or_default()
            .push((pkg.version.as_str(), parsed));
    }
    if kept_root_versions_by_name.is_empty() {
        return true;
    }

    let all_kept_name_versions: HashSet<(&str, &str)> = kept_packages
        .iter()
        .map(|pkg| (pkg.name.as_str(), pkg.version.as_str()))
        .collect();
    let mut kept_name_versions: HashSet<(&str, &str)> = HashSet::new();
    for pkg in kept_packages {
        if kept_root_versions_by_name.contains_key(pkg.name.as_str()) {
            kept_name_versions.insert((pkg.name.as_str(), pkg.version.as_str()));
        }
    }

    let delta_by_id: HashMap<lpm_common::ResolutionNodeId, (String, String)> = delta_resolve
        .packages
        .iter()
        .map(|resolved| {
            (
                resolved.resolution_id,
                (
                    resolved.package.canonical_name(),
                    resolved.version.to_string(),
                ),
            )
        })
        .collect();

    for resolved in &delta_resolve.packages {
        let resolved_canonical_name = resolved.package.canonical_name();
        let version_str = resolved.version.to_string();
        if all_kept_name_versions
            .contains(&(resolved_canonical_name.as_str(), version_str.as_str()))
        {
            continue;
        }
        let canonical = CanonicalKey::from(&resolved.package);
        let Some(info) = delta_resolve.cache.get(&canonical) else {
            return false;
        };
        let Some(dep_iter) = info.dependencies(&version_str) else {
            return false;
        };
        for dep in dep_iter {
            if dep.bundled {
                continue;
            }
            let target = dep.alias.unwrap_or(dep.name);
            let Some(kept_roots) = kept_root_versions_by_name.get(target) else {
                continue;
            };
            if let Some((res_name, res_ver)) = resolved
                .dependency_targets
                .get(dep.name)
                .and_then(|target_id| delta_by_id.get(target_id))
            {
                if !kept_name_versions.contains(&(res_name.as_str(), res_ver.as_str())) {
                    continue;
                }
                let other_kept_roots: Vec<NpmVersion> = kept_roots
                    .iter()
                    .filter(|(ver_str, _)| *ver_str != res_ver.as_str())
                    .map(|(_, parsed)| parsed.clone())
                    .collect();
                if !other_kept_roots.is_empty()
                    && range_satisfies_any_version(dep.range, &other_kept_roots) != Some(false)
                {
                    return false;
                }
            } else {
                let all_kept_roots: Vec<NpmVersion> = kept_roots
                    .iter()
                    .map(|(_, parsed)| parsed.clone())
                    .collect();
                if range_satisfies_any_version(dep.range, &all_kept_roots) != Some(false) {
                    return false;
                }
            }
        }
    }

    true
}

/// Verify that every coexisting `(name, version)` introduced by the delta is
/// strictly range-disjoint from kept edges and kept versions so incremental
/// resolution matches full resolution's version deduplication.
#[allow(clippy::too_many_arguments)]
async fn coexisting_versions_are_range_disjoint(
    kept_packages: &[InstallPackage],
    brand_new_delta_packages: &[InstallPackage],
    coexisting_names: &HashSet<String>,
    constrained_deps: &HashMap<String, String>,
    delta_root_deps: &HashMap<String, String>,
    delta_resolve: &lpm_resolver::ResolveResult,
    kept_summaries: &[Arc<CachedKeptManifestSummary>],
    store_v2_handle: Option<&Arc<lpm_store::v2::Store>>,
    client: &Arc<RegistryClient>,
    route_table: &RouteTable,
) -> bool {
    let mut kept_versions_by_name: HashMap<&str, Vec<NpmVersion>> =
        HashMap::with_capacity(coexisting_names.len());
    let mut kept_name_versions: HashSet<(&str, &str)> = HashSet::new();
    let mut coexisting_kept_ids: HashSet<PackageInstanceId> = HashSet::new();
    for pkg in kept_packages {
        if !coexisting_names.contains(&pkg.name) {
            continue;
        }
        let Ok(parsed) = NpmVersion::parse(&pkg.version) else {
            return false;
        };
        kept_versions_by_name
            .entry(pkg.name.as_str())
            .or_default()
            .push(parsed);
        kept_name_versions.insert((pkg.name.as_str(), pkg.version.as_str()));
        let Some(id) = pkg.instance_id else {
            return false;
        };
        coexisting_kept_ids.insert(id);
    }

    let mut delta_versions_by_name: HashMap<&str, Vec<NpmVersion>> =
        HashMap::with_capacity(coexisting_names.len());
    for pkg in brand_new_delta_packages {
        if !coexisting_names.contains(&pkg.name) {
            continue;
        }
        let Ok(parsed) = NpmVersion::parse(&pkg.version) else {
            return false;
        };
        delta_versions_by_name
            .entry(pkg.name.as_str())
            .or_default()
            .push(parsed);
    }

    let delta_by_id: HashMap<lpm_common::ResolutionNodeId, (String, String)> = delta_resolve
        .packages
        .iter()
        .map(|resolved| {
            (
                resolved.resolution_id,
                (
                    resolved.package.canonical_name(),
                    resolved.version.to_string(),
                ),
            )
        })
        .collect();

    // 1. No kept version may satisfy any delta root or transitive dependency
    //    range unless the edge already resolved to an overlapping kept
    //    `(name, version)` package (reusing a kept package creates no duplicate).
    for (local, raw_spec) in delta_root_deps {
        let (target, range) = split_dep_target_and_range(local, raw_spec);
        if let Some(kept_versions) = kept_versions_by_name.get(target.as_ref()) {
            if delta_resolve
                .root_resolutions
                .get(local)
                .is_some_and(|res| {
                    kept_name_versions.contains(&(res.package.as_str(), res.version.as_str()))
                })
            {
                continue;
            }
            if range_satisfies_any_version(range.as_ref(), kept_versions) != Some(false) {
                return false;
            }
        }
    }
    for resolved in &delta_resolve.packages {
        let canonical = CanonicalKey::from(&resolved.package);
        let Some(info) = delta_resolve.cache.get(&canonical) else {
            return false;
        };
        let version_str = resolved.version.to_string();
        let Some(dep_iter) = info.dependencies(&version_str) else {
            return false;
        };
        for dep in dep_iter {
            if dep.bundled {
                continue;
            }
            let target = dep.alias.unwrap_or(dep.name);
            if let Some(kept_versions) = kept_versions_by_name.get(target) {
                if resolved
                    .dependency_targets
                    .get(dep.name)
                    .and_then(|target_id| delta_by_id.get(target_id))
                    .is_some_and(|(res_name, res_ver)| {
                        kept_name_versions.contains(&(res_name.as_str(), res_ver.as_str()))
                    })
                {
                    continue;
                }
                if range_satisfies_any_version(dep.range, kept_versions) != Some(false) {
                    return false;
                }
            }
        }
    }

    // 2. No kept root or transitive dependency range may be satisfied by a coexisting delta version.
    for (local, raw_spec) in constrained_deps {
        if delta_root_deps.contains_key(local) {
            continue;
        }
        let (target, range) = split_dep_target_and_range(local, raw_spec);
        if let Some(delta_versions) = delta_versions_by_name.get(target.as_ref())
            && range_satisfies_any_version(range.as_ref(), delta_versions) != Some(false)
        {
            return false;
        }
    }

    let mut kept_parents_to_check: Vec<(usize, Vec<&str>)> = Vec::new();
    for (idx, pkg) in kept_packages.iter().enumerate() {
        for (opt_local, opt_spec) in &kept_summaries[idx].optional_deps {
            let (target, range) = split_dep_target_and_range(opt_local, opt_spec);
            if let Some(delta_versions) = delta_versions_by_name.get(target.as_ref())
                && range_satisfies_any_version(range.as_ref(), delta_versions) != Some(false)
            {
                return false;
            }
        }
        let relevant_locals: Vec<&str> = pkg
            .dependency_targets
            .iter()
            .filter_map(|(local, target_id)| {
                coexisting_kept_ids
                    .contains(target_id)
                    .then_some(local.as_str())
            })
            .collect();
        if !relevant_locals.is_empty() {
            kept_parents_to_check.push((idx, relevant_locals));
        }
    }

    if !kept_parents_to_check.is_empty() {
        let parent_ranges_disjoint = |dep_ranges: &HashMap<String, String>,
                                      relevant_locals: &[&str]|
         -> bool {
            for local in relevant_locals {
                let Some(raw_spec) = dep_ranges.get(*local) else {
                    return false;
                };
                let (target, range) = split_dep_target_and_range(local, raw_spec);
                if let Some(delta_versions) = delta_versions_by_name.get(target.as_ref())
                    && range_satisfies_any_version(range.as_ref(), delta_versions) != Some(false)
                {
                    return false;
                }
            }
            true
        };

        // Prefer cached registry metadata ahead of unpacked store `package.json`
        // because full resolution resolves against registry packuments, which can
        // diverge from the tarball manifest.
        let mut local_jobs = Vec::with_capacity(kept_parents_to_check.len());
        for (pos, (idx, _)) in kept_parents_to_check.iter().enumerate() {
            let parent = &kept_packages[*idx];
            let store_manifest_path = store_v2_handle
                .zip(parent.integrity.as_deref())
                .and_then(|(store_v2, integrity)| store_v2.resolved_object_dir(integrity).ok())
                .map(|dir| dir.join("package.json"));
            let route = route_table.route_for_package(&parent.name);
            local_jobs.push((
                pos,
                parent.name.clone(),
                parent.version.clone(),
                store_manifest_path,
                route,
            ));
        }
        let local_results: Vec<(usize, Option<HashMap<String, String>>)> =
            stream::iter(local_jobs.into_iter().map(
                |(pos, pkg_name, pkg_version, store_manifest_path, route)| {
                    let client = Arc::clone(client);
                    async move {
                        let mut dep_ranges = client
                            .cached_version_dependencies(&pkg_name, &pkg_version, &route)
                            .await;
                        if dep_ranges.is_none()
                            && let Some(path) = store_manifest_path
                        {
                            dep_ranges = tokio::task::spawn_blocking(move || {
                                lpm_common::read_file_capped(
                                    &path,
                                    lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                                )
                                .ok()
                                .and_then(|bytes| parse_kept_dep_ranges_from_manifest(&bytes))
                            })
                            .await
                            .ok()
                            .flatten();
                        }
                        (pos, dep_ranges)
                    }
                },
            ))
            .buffer_unordered(16)
            .collect()
            .await;

        let mut need_network: Vec<usize> = Vec::new();
        for (pos, dep_ranges) in local_results {
            if let Some(dep_ranges) = dep_ranges {
                if !parent_ranges_disjoint(&dep_ranges, &kept_parents_to_check[pos].1) {
                    return false;
                }
            } else {
                need_network.push(pos);
            }
        }

        if !need_network.is_empty() {
            if need_network.len() > MAX_UNCACHED_OPTIONAL_PROBES {
                return false;
            }
            let mut network_jobs = Vec::with_capacity(need_network.len());
            for pos in need_network {
                let parent = &kept_packages[kept_parents_to_check[pos].0];
                let route = route_table.route_for_package(&parent.name);
                network_jobs.push((pos, parent.name.clone(), parent.version.clone(), route));
            }
            let network_results: Vec<(usize, Option<HashMap<String, String>>)> =
                stream::iter(network_jobs.into_iter().map(
                    |(pos, pkg_name, pkg_version, route)| {
                        let client = Arc::clone(client);
                        async move {
                            let dep_ranges = client
                                .get_npm_metadata_routed(&pkg_name, route)
                                .await
                                .ok()
                                .and_then(|meta| {
                                    let version_meta = meta.versions.get(&pkg_version)?;
                                    let bundled: HashSet<&str> = version_meta
                                        .bundle_dependencies
                                        .iter()
                                        .map(String::as_str)
                                        .collect();
                                    let mut ranges = HashMap::with_capacity(
                                        version_meta.dependencies.len()
                                            + version_meta.optional_dependencies.len(),
                                    );
                                    for (dep, range) in &version_meta.optional_dependencies {
                                        if !bundled.contains(dep.as_str()) {
                                            ranges.insert(dep.clone(), range.clone());
                                        }
                                    }
                                    for (dep, range) in &version_meta.dependencies {
                                        if !bundled.contains(dep.as_str()) {
                                            ranges.insert(dep.clone(), range.clone());
                                        }
                                    }
                                    Some(ranges)
                                });
                            (pos, dep_ranges)
                        }
                    },
                ))
                .buffer_unordered(16)
                .collect()
                .await;

            for (pos, dep_ranges) in network_results {
                let Some(dep_ranges) = dep_ranges else {
                    return false;
                };
                if !parent_ranges_disjoint(&dep_ranges, &kept_parents_to_check[pos].1) {
                    return false;
                }
            }
        }
    }

    true
}

fn install_package_platform_compatible(pkg: &InstallPackage) -> bool {
    let Some(platform) = pkg.platform.as_ref() else {
        return true;
    };
    if platform.os.is_empty() && platform.cpu.is_empty() && platform.libc.is_empty() {
        return true;
    }
    lpm_resolver::is_platform_compatible_values(
        platform.os.iter().map(String::as_str),
        platform.cpu.iter().map(String::as_str),
        platform.libc.iter().map(String::as_str),
    )
}

/// Mark kept packages that remain active on the host platform (not pruned by
/// incompatible `os`/`cpu`/`libc` constraints on themselves or all their
/// ancestors).
fn host_active_kept_mask(packages: &[InstallPackage]) -> Vec<bool> {
    let mut index_by_id: HashMap<PackageInstanceId, usize> = HashMap::with_capacity(packages.len());
    for (idx, pkg) in packages.iter().enumerate() {
        if let Some(id) = pkg.instance_id {
            index_by_id.insert(id, idx);
        }
    }

    let mut active = vec![false; packages.len()];
    let mut queue = VecDeque::with_capacity(packages.len());
    for (idx, pkg) in packages.iter().enumerate() {
        if (pkg.is_direct || pkg.root_link_names.as_ref().is_some_and(|r| !r.is_empty()))
            && install_package_platform_compatible(pkg)
        {
            active[idx] = true;
            queue.push_back(idx);
        }
    }

    while let Some(idx) = queue.pop_front() {
        for &target_id in packages[idx].dependency_targets.values() {
            if let Some(&target_idx) = index_by_id.get(&target_id)
                && !active[target_idx]
                && install_package_platform_compatible(&packages[target_idx])
            {
                active[target_idx] = true;
                queue.push_back(target_idx);
            }
        }
    }

    active
}

struct KeptPeerLookup<'a> {
    by_id: HashMap<PackageInstanceId, (&'a str, Option<NpmVersion>)>,
    versions_by_name: HashMap<&'a str, Vec<Option<NpmVersion>>>,
}

impl<'a> KeptPeerLookup<'a> {
    fn from_packages_with_active(packages: &'a [InstallPackage], host_active: &[bool]) -> Self {
        let mut by_id = HashMap::with_capacity(packages.len());
        let mut versions_by_name: HashMap<&'a str, Vec<Option<NpmVersion>>> =
            HashMap::with_capacity(packages.len());
        for (pkg, &is_active) in packages.iter().zip(host_active) {
            // Foreign-platform optional packages are pruned before install and
            // must never satisfy host peer dependencies.
            if !is_active {
                continue;
            }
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

    #[cfg(test)]
    fn from_packages(packages: &'a [InstallPackage]) -> Self {
        let active = host_active_kept_mask(packages);
        Self::from_packages_with_active(packages, &active)
    }
}

fn summary_peers_disjoint_from_delta(
    summary: &CachedKeptManifestSummary,
    peer_check_target_names: &HashSet<String>,
) -> bool {
    !summary.peers.iter().any(|(peer_local, peer_range, _)| {
        if peer_check_target_names.contains(peer_local.as_str()) {
            return true;
        }
        lpm_resolver::ranges::parse_npm_alias(peer_range)
            .is_some_and(|alias| peer_check_target_names.contains(&alias.target))
    })
}

/// Validate a kept package's peer declarations against the delta and collect
/// any pre-existing unmet/mismatched `PeerWarning`s to carry forward.
///
/// Returns `None` (bail to full resolution) when the delta touches, adds, or
/// shadows any peer slot of this kept package, or when peer satisfaction cannot
/// be reproduced identically without full resolution.
fn collect_kept_package_peer_warnings(
    pkg: &InstallPackage,
    summary: &CachedKeptManifestSummary,
    peer_check_target_names: &HashSet<String>,
    lookup: &KeptPeerLookup<'_>,
    auto_install_peers: bool,
    root_package_name: Option<&str>,
    out_warnings: &mut Vec<lpm_resolver::PeerWarning>,
) -> Option<()> {
    let mut sorted_peers: Vec<&(String, String, bool)> = summary.peers.iter().collect();
    sorted_peers.sort_by(|left, right| left.0.cmp(&right.0));

    for (peer_local, peer_range, is_optional) in sorted_peers {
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
            return None;
        }

        let parsed_range = NpmRange::parse_registry_spec(effective_range.as_ref()).ok()?;
        if parsed_range.dist_tag().is_some() {
            return None;
        }

        if let Some(target_id) = pkg.peer_targets.get(peer_local) {
            match lookup.by_id.get(target_id) {
                Some((provider_name, provider_version))
                    if *provider_name == target_name.as_ref() =>
                {
                    let provider_version = provider_version.as_ref()?;
                    if parsed_range.is_wildcard() && provider_version.is_prerelease() {
                        return None;
                    }
                    if !parsed_range.satisfies(provider_version) {
                        out_warnings.push(lpm_resolver::PeerWarning {
                            package: pkg.name.clone(),
                            version: pkg.version.clone(),
                            peer: peer_local.clone(),
                            target: target_name.into_owned(),
                            required_range: effective_range.into_owned(),
                            resolved_version: Some(provider_version.to_string()),
                            optional: *is_optional,
                        });
                    }
                }
                _ => {
                    if root_package_name == Some(target_name.as_ref()) {
                        return None;
                    }
                    if !*is_optional {
                        if auto_install_peers {
                            return None;
                        }
                        out_warnings.push(lpm_resolver::PeerWarning {
                            package: pkg.name.clone(),
                            version: pkg.version.clone(),
                            peer: peer_local.clone(),
                            target: target_name.into_owned(),
                            required_range: effective_range.into_owned(),
                            resolved_version: None,
                            optional: false,
                        });
                    }
                }
            }
        } else if *is_optional && has_alias {
            // Optional aliased peers with no explicit peer_target resolve to Missing
            // in `check_unmet_peers` and emit no warning.
            continue;
        } else {
            match lookup.versions_by_name.get(target_name.as_ref()) {
                None => {
                    if root_package_name == Some(target_name.as_ref()) {
                        return None;
                    }
                    if !*is_optional {
                        if auto_install_peers {
                            return None;
                        }
                        out_warnings.push(lpm_resolver::PeerWarning {
                            package: pkg.name.clone(),
                            version: pkg.version.clone(),
                            peer: peer_local.clone(),
                            target: target_name.into_owned(),
                            required_range: effective_range.into_owned(),
                            resolved_version: None,
                            optional: false,
                        });
                    }
                }
                Some(versions) if versions.is_empty() => {
                    if root_package_name == Some(target_name.as_ref()) {
                        return None;
                    }
                    if !*is_optional {
                        if auto_install_peers {
                            return None;
                        }
                        out_warnings.push(lpm_resolver::PeerWarning {
                            package: pkg.name.clone(),
                            version: pkg.version.clone(),
                            peer: peer_local.clone(),
                            target: target_name.into_owned(),
                            required_range: effective_range.into_owned(),
                            resolved_version: None,
                            optional: false,
                        });
                    }
                }
                Some(versions) => {
                    let mut parsed_versions = Vec::with_capacity(versions.len());
                    for ver in versions {
                        let ver = ver.as_ref()?;
                        if parsed_range.is_wildcard() && ver.is_prerelease() {
                            return None;
                        }
                        parsed_versions.push(ver);
                    }
                    let any_satisfies = parsed_versions
                        .iter()
                        .any(|ver| parsed_range.satisfies(ver));
                    let any_unsatisfies = parsed_versions
                        .iter()
                        .any(|ver| !parsed_range.satisfies(ver));
                    if any_satisfies && any_unsatisfies {
                        return None;
                    }
                    if any_satisfies {
                        continue;
                    }
                    let first = parsed_versions[0];
                    if parsed_versions.iter().any(|ver| *ver != first) {
                        return None;
                    }
                    out_warnings.push(lpm_resolver::PeerWarning {
                        package: pkg.name.clone(),
                        version: pkg.version.clone(),
                        peer: peer_local.clone(),
                        target: target_name.into_owned(),
                        required_range: effective_range.into_owned(),
                        resolved_version: Some(first.to_string()),
                        optional: *is_optional,
                    });
                }
            }
        }
    }
    Some(())
}

/// Record which of the kept packages' peer and dependency edges their
/// manifests declare optional. False when a manifest doesn't name a peer an
/// edge binds, so the flag isn't known.
fn record_kept_optionality(
    kept_packages: &mut [InstallPackage],
    summaries: &[Arc<CachedKeptManifestSummary>],
) -> bool {
    for (package, summary) in kept_packages.iter_mut().zip(summaries) {
        for edge in &mut package.peers {
            let Some((_, _, optional)) = summary
                .peers
                .iter()
                .find(|(local_name, _, _)| *local_name == edge.local_name)
            else {
                return false;
            };
            edge.optional = *optional;
        }
        let mut optional_dependencies: Vec<String> = if summary.optional_deps.is_empty() {
            Vec::new()
        } else {
            package
                .dependencies
                .iter()
                .filter(|(local_name, _)| {
                    summary
                        .optional_deps
                        .iter()
                        .any(|(optional, _)| optional == local_name)
                })
                .map(|(local_name, _)| local_name.clone())
                .collect()
        };
        optional_dependencies.sort_unstable();
        package.optional_dependencies = Some(optional_dependencies);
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

fn platform_slices_prove_optional_dep_unresolvable<'a>(
    dist_tags: &HashMap<String, String>,
    versions: impl Iterator<Item = (&'a str, &'a [String], &'a [String], &'a [String])>,
    range_spec: &str,
) -> bool {
    let Ok(parsed_range) = NpmRange::parse_registry_spec(range_spec) else {
        return false;
    };
    let tagged_version = parsed_range.dist_tag().and_then(|tag| {
        dist_tags
            .get(tag)
            .and_then(|version| NpmVersion::parse(version).ok())
    });

    for (ver_str, os, cpu, libc) in versions {
        let Ok(ver) = NpmVersion::parse(ver_str) else {
            continue;
        };
        if !parsed_range.satisfies_with_dist_tag(&ver, tagged_version.as_ref())
            && !((parsed_range.is_wildcard() || parsed_range.is_latest_tag())
                && ver.is_prerelease())
        {
            continue;
        }
        let compatible = (os.is_empty() && cpu.is_empty() && libc.is_empty())
            || lpm_resolver::is_platform_compatible_values(
                os.iter().map(String::as_str),
                cpu.iter().map(String::as_str),
                libc.iter().map(String::as_str),
            );
        if compatible {
            return false;
        }
    }

    true
}

fn cached_platform_proves_optional_dep_unresolvable(
    metadata: &lpm_registry::CachedPlatformMetadata,
    range_spec: &str,
) -> bool {
    platform_slices_prove_optional_dep_unresolvable(
        &metadata.dist_tags,
        metadata.versions.iter().map(|(ver, meta)| {
            (
                ver.as_str(),
                meta.os.as_slice(),
                meta.cpu.as_slice(),
                meta.libc.as_slice(),
            )
        }),
        range_spec,
    )
}

fn package_metadata_proves_optional_dep_unresolvable(
    metadata: &lpm_registry::PackageMetadata,
    range_spec: &str,
) -> bool {
    platform_slices_prove_optional_dep_unresolvable(
        &metadata.dist_tags,
        metadata.versions.iter().map(|(ver, meta)| {
            (
                ver.as_str(),
                meta.os.as_slice(),
                meta.cpu.as_slice(),
                meta.libc.as_slice(),
            )
        }),
        range_spec,
    )
}

enum LocalScanEntry {
    Parsed {
        idx: usize,
        cache_key: String,
        summary: Arc<CachedKeptManifestSummary>,
    },
    Missing,
    Invalid,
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

/// The manifest summary of every kept package plus carried-forward pre-existing
/// peer warnings, or `None` when a kept package can't be reused as locked.
#[allow(clippy::too_many_arguments)]
async fn kept_package_summaries_for_incremental(
    kept_packages: &[InstallPackage],
    lockfile_version: u32,
    target_names: &HashSet<String>,
    auto_install_peers: bool,
    root_package_name: Option<&str>,
    store_v2_handle: Option<&Arc<lpm_store::v2::Store>>,
    client: &Arc<RegistryClient>,
    route_table: &RouteTable,
) -> Option<(
    Vec<Arc<CachedKeptManifestSummary>>,
    Vec<lpm_resolver::PeerWarning>,
)> {
    let host_active = host_active_kept_mask(kept_packages);
    let lookup = KeptPeerLookup::from_packages_with_active(kept_packages, &host_active);
    let lockfile_records_edge_optionality = lockfile_version
        >= lpm_lockfile::LOCKFILE_VERSION_WITH_OPTIONAL_PEER_EDGES
            .max(lpm_lockfile::LOCKFILE_VERSION_WITH_OPTIONAL_DEPENDENCY_EDGES);
    let mut summaries: Vec<Option<Arc<CachedKeptManifestSummary>>> =
        vec![None; kept_packages.len()];
    let mut uncached_indices: Vec<(usize, String, String)> = Vec::new();

    {
        let cache = kept_manifest_summary_cache()
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (idx, pkg) in kept_packages.iter().enumerate() {
            let integrity = pkg.integrity.as_deref()?;
            let route = route_table.route_for_package(&pkg.name);
            let reg_key =
                registry_summary_cache_key(client, &route, &pkg.name, &pkg.version, integrity);
            if let Some(summary) = cache.get(&reg_key) {
                if !summary_peers_disjoint_from_delta(summary, target_names) {
                    return None;
                }
                summaries[idx] = Some(Arc::clone(summary));
            } else {
                uncached_indices.push((idx, integrity.to_string(), reg_key));
            }
        }
    }

    // Load the compact per-cache-dir summary index once when any kept package
    // misses the in-process cache so warm CLI runs avoid per-package file reads
    // and zstd packument decompression.
    if !uncached_indices.is_empty()
        && let Some(cache_dir) = client.cache_dir().map(Path::to_path_buf)
    {
        let disk_entries =
            tokio::task::spawn_blocking(move || load_disk_kept_summary_index(&cache_dir))
                .await
                .unwrap_or_default();
        if !disk_entries.is_empty() {
            let mut remaining = Vec::with_capacity(uncached_indices.len());
            for (idx, integrity, reg_key) in uncached_indices {
                if let Some(summary) = disk_entries.get(&reg_key) {
                    if !summary_peers_disjoint_from_delta(summary, target_names) {
                        return None;
                    }
                    summaries[idx] = Some(Arc::clone(summary));
                } else {
                    remaining.push((idx, integrity, reg_key));
                }
            }
            uncached_indices = remaining;

            let mut cache = kept_manifest_summary_cache()
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (key, summary) in disk_entries {
                if cache.len() >= MAX_CACHED_MANIFEST_SUMMARIES && !cache.contains_key(&key) {
                    break;
                }
                cache.entry(key).or_insert(summary);
            }
        }
    }

    // Prefer registry metadata from cache so divergent registry peer declarations
    // (absent from tarball `package.json`) preserve full-resolution peer warnings.
    let mut need_store_fallback: Vec<(usize, String, String)> = Vec::new();
    if !uncached_indices.is_empty() {
        let fetched: Vec<(
            usize,
            String,
            String,
            Option<Arc<CachedKeptManifestSummary>>,
        )> = stream::iter(
            uncached_indices
                .into_iter()
                .map(|(idx, integrity, reg_key)| {
                    let pkg_name = kept_packages[idx].name.clone();
                    let pkg_version = kept_packages[idx].version.clone();
                    let route = route_table.route_for_package(&pkg_name);
                    let client = Arc::clone(client);
                    async move {
                        let summary = client
                            .cached_version_manifest_summary(&pkg_name, &pkg_version, &route)
                            .await
                            .map(summary_from_cached_version_manifest);
                        (idx, integrity, reg_key, summary)
                    }
                }),
        )
        .buffer_unordered(16)
        .collect()
        .await;

        let mut cache_updates: Vec<(String, Arc<CachedKeptManifestSummary>)> = Vec::new();
        for (idx, integrity, reg_key, summary) in fetched {
            if let Some(summary) = summary {
                if !summary_peers_disjoint_from_delta(&summary, target_names) {
                    return None;
                }
                cache_updates.push((reg_key, Arc::clone(&summary)));
                summaries[idx] = Some(summary);
            } else {
                need_store_fallback.push((idx, integrity, reg_key));
            }
        }
        if !cache_updates.is_empty() {
            let mut newly_added = Vec::new();
            {
                let mut cache = kept_manifest_summary_cache()
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for (key, summary) in cache_updates {
                    if cache.len() >= MAX_CACHED_MANIFEST_SUMMARIES && !cache.contains_key(&key) {
                        break;
                    }
                    if cache.get(&key).map(Arc::as_ref) != Some(summary.as_ref()) {
                        cache.insert(key.clone(), Arc::clone(&summary));
                        newly_added.push((key, summary));
                    }
                }
            }
            if !newly_added.is_empty()
                && let Some(cache_dir) = client.cache_dir().map(Path::to_path_buf)
            {
                let _ = tokio::task::spawn_blocking(move || {
                    persist_disk_kept_summary_index(&cache_dir, &newly_added);
                })
                .await;
            }
        }
    }

    if !need_store_fallback.is_empty() {
        let mut store_uncached: Vec<(usize, String)> = Vec::new();
        let mut foreign_registry_fallback: Vec<(usize, String)> = Vec::new();
        {
            let cache = kept_manifest_summary_cache()
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (idx, integrity, reg_key) in need_store_fallback {
                let pkg = &kept_packages[idx];
                let tar_key = format!("tar:{integrity}");
                if let Some(summary) = cache.get(&tar_key) {
                    if !summary_peers_disjoint_from_delta(summary, target_names) {
                        return None;
                    }
                    summaries[idx] = Some(Arc::clone(summary));
                } else if !host_active[idx] && pkg.optional {
                    // Platform-pruned optional rows are never downloaded into
                    // `store_v2`. On v15+ lockfiles where edge optionality is
                    // already recorded and no peers are bound in the lockfile,
                    // skip store/network lookup on cold caches (avoiding
                    // fetching dozens of foreign platform-binary packuments on
                    // the first add after clone); otherwise resolve from
                    // registry metadata.
                    if lockfile_records_edge_optionality
                        && pkg.peers.is_empty()
                        && pkg.peer_targets.is_empty()
                    {
                        summaries[idx] = Some(empty_manifest_summary());
                    } else {
                        foreign_registry_fallback.push((idx, reg_key));
                    }
                } else {
                    store_uncached.push((idx, integrity));
                }
            }
        }

        if !foreign_registry_fallback.is_empty() {
            if foreign_registry_fallback.len() > MAX_UNCACHED_OPTIONAL_PROBES {
                return None;
            }
            let fetched_foreign: Vec<(usize, String, Option<Arc<CachedKeptManifestSummary>>)> =
                stream::iter(foreign_registry_fallback.into_iter().map(|(idx, reg_key)| {
                    let pkg_name = kept_packages[idx].name.clone();
                    let pkg_version = kept_packages[idx].version.clone();
                    let route = route_table.route_for_package(&pkg_name);
                    let client = Arc::clone(client);
                    async move {
                        let summary = client
                            .get_npm_metadata_routed(&pkg_name, route)
                            .await
                            .ok()
                            .and_then(|meta| {
                                meta.versions
                                    .get(&pkg_version)
                                    .map(summary_from_version_metadata)
                            });
                        (idx, reg_key, summary)
                    }
                }))
                .buffer_unordered(16)
                .collect()
                .await;

            let mut foreign_cache_updates = Vec::new();
            for (idx, reg_key, summary) in fetched_foreign {
                let summary = summary?;
                if !summary_peers_disjoint_from_delta(&summary, target_names) {
                    return None;
                }
                foreign_cache_updates.push((reg_key, Arc::clone(&summary)));
                summaries[idx] = Some(summary);
            }
            if !foreign_cache_updates.is_empty() {
                let mut newly_added = Vec::new();
                {
                    let mut cache = kept_manifest_summary_cache()
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    for (key, summary) in foreign_cache_updates {
                        if cache.len() >= MAX_CACHED_MANIFEST_SUMMARIES && !cache.contains_key(&key)
                        {
                            break;
                        }
                        if cache.get(&key).map(Arc::as_ref) != Some(summary.as_ref()) {
                            cache.insert(key.clone(), Arc::clone(&summary));
                            newly_added.push((key, summary));
                        }
                    }
                }
                if !newly_added.is_empty()
                    && let Some(cache_dir) = client.cache_dir().map(Path::to_path_buf)
                {
                    let _ = tokio::task::spawn_blocking(move || {
                        persist_disk_kept_summary_index(&cache_dir, &newly_added);
                    })
                    .await;
                }
            }
        }

        if !store_uncached.is_empty() {
            let store_v2 = store_v2_handle?;
            let mut object_jobs: Vec<(usize, String, PathBuf)> =
                Vec::with_capacity(store_uncached.len());
            for (idx, integrity) in store_uncached {
                let Ok(dir) = store_v2.resolved_object_dir(&integrity) else {
                    return None;
                };
                object_jobs.push((idx, format!("tar:{integrity}"), dir.join("package.json")));
            }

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
                                let (idx, ref cache_key, ref manifest_path) = jobs_ref[pos];
                                let Ok(bytes) = lpm_common::read_file_capped(
                                    manifest_path,
                                    lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                                ) else {
                                    cancelled.store(true, Ordering::Relaxed);
                                    out.push(LocalScanEntry::Missing);
                                    break;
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
                                    cache_key: cache_key.clone(),
                                    summary,
                                });
                            }
                            out
                        }));
                    }
                    handles
                        .into_iter()
                        .map(|handle| {
                            handle
                                .join()
                                .unwrap_or_else(|_| vec![LocalScanEntry::Invalid])
                        })
                        .collect()
                });

                (cancelled.load(Ordering::Relaxed), worker_results)
            })
            .await;

            let Ok((cancelled, batches)) = scan_result else {
                return None;
            };
            let mut newly_parsed: Vec<(String, Arc<CachedKeptManifestSummary>)> = Vec::new();
            let mut saw_invalid_or_missing = cancelled;

            for batch in batches {
                for entry in batch {
                    match entry {
                        LocalScanEntry::Parsed {
                            idx,
                            cache_key,
                            summary,
                        } => {
                            newly_parsed.push((cache_key, Arc::clone(&summary)));
                            summaries[idx] = Some(summary);
                        }
                        LocalScanEntry::Missing | LocalScanEntry::Invalid => {
                            saw_invalid_or_missing = true;
                        }
                    }
                }
            }

            if !newly_parsed.is_empty() {
                let mut cache = kept_manifest_summary_cache()
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for (key, summary) in newly_parsed {
                    if cache.len() >= MAX_CACHED_MANIFEST_SUMMARIES && !cache.contains_key(&key) {
                        break;
                    }
                    cache.entry(key).or_insert(summary);
                }
            }

            if saw_invalid_or_missing {
                return None;
            }
        }
    }

    let resolved_summaries: Vec<Arc<CachedKeptManifestSummary>> =
        summaries.into_iter().collect::<Option<Vec<_>>>()?;

    let mut active_indices: Vec<usize> = (0..kept_packages.len())
        .filter(|&idx| host_active[idx])
        .collect();
    active_indices.sort_by(|&left, &right| {
        kept_packages[left]
            .name
            .cmp(&kept_packages[right].name)
            .then_with(|| {
                kept_packages[left]
                    .version
                    .cmp(&kept_packages[right].version)
            })
    });
    let mut carried_peer_warnings = Vec::new();
    for idx in active_indices {
        collect_kept_package_peer_warnings(
            &kept_packages[idx],
            &resolved_summaries[idx],
            target_names,
            &lookup,
            auto_install_peers,
            root_package_name,
            &mut carried_peer_warnings,
        )?;
    }

    let mut omitted_optional_deps: HashSet<(String, String)> = HashSet::new();
    for (idx, pkg) in kept_packages.iter().enumerate() {
        if !host_active[idx] {
            continue;
        }
        collect_omitted_optional_deps(pkg, &resolved_summaries[idx], &mut omitted_optional_deps);
    }

    if !omitted_optional_deps.is_empty() {
        let checks: Vec<(String, String, Option<bool>)> = stream::iter(
            omitted_optional_deps
                .into_iter()
                .map(|(target_name, target_range)| {
                    let route = route_table.route_for_package(&target_name);
                    let client = Arc::clone(client);
                    async move {
                        let result = client
                            .cached_platform_metadata(&target_name, &route)
                            .await
                            .map(|metadata| {
                                cached_platform_proves_optional_dep_unresolvable(
                                    &metadata,
                                    &target_range,
                                )
                            });
                        (target_name, target_range, result)
                    }
                }),
        )
        .buffer_unordered(16)
        .collect()
        .await;

        let mut uncached: Vec<(String, String)> = Vec::new();
        for (target_name, target_range, result) in checks {
            match result {
                Some(true) => {}
                Some(false) => return None,
                None => uncached.push((target_name, target_range)),
            }
        }

        // On a fresh clone with an empty metadata cache, probe only the omitted
        // optional packages (bounded) instead of falling back to full resolution
        // of the entire lockfile graph. This also warms the cache for future runs.
        if !uncached.is_empty() {
            if uncached.len() > MAX_UNCACHED_OPTIONAL_PROBES {
                return None;
            }
            let probed: Vec<bool> =
                stream::iter(uncached.into_iter().map(|(target_name, target_range)| {
                    let route = route_table.route_for_package(&target_name);
                    let client = Arc::clone(client);
                    async move {
                        let Ok(metadata) =
                            client.get_npm_metadata_routed(&target_name, route).await
                        else {
                            return false;
                        };
                        package_metadata_proves_optional_dep_unresolvable(&metadata, &target_range)
                    }
                }))
                .buffer_unordered(16)
                .collect()
                .await;

            if probed
                .into_iter()
                .any(|proven_unresolvable| !proven_unresolvable)
            {
                return None;
            }
        }
    }

    Some((resolved_summaries, carried_peer_warnings))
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
            optional_dependencies: None,
            peers: Vec::new(),
            peer_targets: HashMap::new(),
            integrity: Some("sha512-test".to_string()),
            unpacked_size: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            registry_publish_time_old_by_modified: false,
            packument_modified: None,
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
        let kept_root = make_pkg(
            "existing",
            "1.0.0",
            "existing",
            &[("ms", kept_shared_id)],
            true,
        );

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
    fn merge_allows_coexisting_versions_and_flags_name_for_peer_check() {
        let kept_shared = make_pkg("nanoid", "3.3.11", "postcss->nanoid", &[], false);
        let delta_shared = make_pkg("nanoid", "5.1.5", "nanoid", &[], true);

        let merged = unify_and_merge_delta_packages(vec![kept_shared], vec![delta_shared])
            .expect("distinct versions of the same package name must coexist");
        assert_eq!(merged.packages.len(), 2);
        assert!(merged_graph_invariants_hold(&merged.packages));
        assert!(
            merged.peer_check_target_names.contains("nanoid"),
            "coexisting version addition must still check kept peer slots on that name"
        );
    }

    #[test]
    fn merge_promotes_shared_transitive_to_direct_root_and_flags_for_peer_check() {
        let kept_shared = make_pkg("ms", "1.0.0", "existing->ms", &[], false);
        let kept_shared_id = kept_shared.instance_id.unwrap();
        let kept_root = make_pkg(
            "existing",
            "1.0.0",
            "existing",
            &[("ms", kept_shared_id)],
            true,
        );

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
    fn kept_peer_check_carries_forward_disjoint_warnings_and_bails_when_delta_touches_peer() {
        let kept_with_unmet = make_pkg("plugin", "1.0.0", "plugin", &[], true);
        let lookup = KeptPeerLookup::from_packages(std::slice::from_ref(&kept_with_unmet));
        let empty_targets = HashSet::new();
        let touching_targets = HashSet::from(["react".to_string()]);

        let required_missing = parse_kept_manifest_summary_bytes(
            br#"{"name":"plugin","peerDependencies":{"react":"^18.0.0"}}"#,
        )
        .expect("summary parses");
        let mut warnings = Vec::new();
        assert!(
            collect_kept_package_peer_warnings(
                &kept_with_unmet,
                &required_missing,
                &empty_targets,
                &lookup,
                false,
                None,
                &mut warnings,
            )
            .is_some(),
            "disjoint unmet required peer must carry forward when auto_install_peers is false"
        );
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].package, "plugin");
        assert_eq!(warnings[0].peer, "react");
        assert_eq!(warnings[0].resolved_version, None);
        assert!(!warnings[0].optional);

        let mut auto_warnings = Vec::new();
        assert!(
            collect_kept_package_peer_warnings(
                &kept_with_unmet,
                &required_missing,
                &empty_targets,
                &lookup,
                true,
                None,
                &mut auto_warnings,
            )
            .is_none(),
            "missing required peer with auto_install_peers enabled must bail so full resolve can install it"
        );

        let optional_missing = parse_kept_manifest_summary_bytes(
            br#"{"name":"plugin","peerDependencies":{"react":"^18.0.0"},"peerDependenciesMeta":{"react":{"optional":true}}}"#,
        )
        .expect("summary parses");
        let mut opt_warnings = Vec::new();
        assert!(
            collect_kept_package_peer_warnings(
                &kept_with_unmet,
                &optional_missing,
                &empty_targets,
                &lookup,
                true,
                None,
                &mut opt_warnings,
            )
            .is_some(),
            "missing optional peer emits no warning and stays eligible"
        );
        assert!(opt_warnings.is_empty());

        let react_17 = make_pkg("react", "17.0.2", "react", &[], true);
        let pkgs_with_mismatch = [kept_with_unmet.clone(), react_17];
        let lookup_with_mismatch = KeptPeerLookup::from_packages(&pkgs_with_mismatch);
        let mut mismatch_warnings = Vec::new();
        assert!(
            collect_kept_package_peer_warnings(
                &kept_with_unmet,
                &optional_missing,
                &empty_targets,
                &lookup_with_mismatch,
                true,
                None,
                &mut mismatch_warnings,
            )
            .is_some(),
            "disjoint pre-existing peer mismatch must carry forward instead of bailing"
        );
        assert_eq!(mismatch_warnings.len(), 1);
        assert_eq!(mismatch_warnings[0].package, "plugin");
        assert_eq!(mismatch_warnings[0].peer, "react");
        assert_eq!(
            mismatch_warnings[0].resolved_version.as_deref(),
            Some("17.0.2")
        );
        assert!(mismatch_warnings[0].optional);

        let mut touched_warnings = Vec::new();
        assert!(
            collect_kept_package_peer_warnings(
                &kept_with_unmet,
                &optional_missing,
                &touching_targets,
                &lookup_with_mismatch,
                true,
                None,
                &mut touched_warnings,
            )
            .is_none(),
            "delta touching a kept package peer slot must bail to full resolve"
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
            !package_metadata_proves_optional_dep_unresolvable(&metadata, "^1.0.0"),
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
            package_metadata_proves_optional_dep_unresolvable(&incompatible, "^1.0.0"),
            "optional dep incompatible with current platform remains eligible"
        );
    }

    #[test]
    fn disk_kept_manifest_summary_index_round_trips_persisted_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let entry = Arc::new(CachedKeptManifestSummary {
            peers: vec![("react".to_string(), "^18.0.0".to_string(), false)],
            optional_deps: vec![("@esbuild/linux-x64".to_string(), "0.25.0".to_string())],
        });
        persist_disk_kept_summary_index(
            tmp.path(),
            &[(
                "reg:test\x00pkg\x001.0.0\x00sha512-abc".to_string(),
                Arc::clone(&entry),
            )],
        );

        let loaded = load_disk_kept_summary_index(tmp.path());
        assert_eq!(
            loaded
                .get("reg:test\x00pkg\x001.0.0\x00sha512-abc")
                .map(Arc::as_ref),
            Some(entry.as_ref())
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

    #[test]
    fn incremental_keeps_lpm_registry_rows_and_bails_on_unsigned_weak_npm_rows_when_signatures_enabled()
     {
        let tmp = tempfile::tempdir().unwrap();
        let lockfile_path = tmp.path().join(lpm_lockfile::LOCKFILE_NAME);
        let client = Arc::new(RegistryClient::new());
        let route_table = RouteTable::new(
            lpm_registry::RouteMode::Direct,
            lpm_registry::NpmrcConfig::default(),
        )
        .unwrap();
        let gate_stats = GateStats::default();
        let overrides = OverrideSet::empty();
        let resolver_policy = lpm_resolver::ResolverPolicy::default();
        let empty_set = HashSet::new();
        let pre_resolve = V2WorkspaceRootPreResolveResult::default();
        let empty_source_deps = HashMap::new();
        let pkg = lpm_workspace::PackageJson {
            name: Some("consumer".to_string()),
            version: Some("1.0.0".to_string()),
            ..Default::default()
        };

        let make_lockfile = |name: &str, source: String, integrity: &str| {
            let mut lf = lpm_lockfile::Lockfile::new();
            let id = PackageInstanceId::derive(name, "1.0.0", &source, name);
            lf.packages.push(lpm_lockfile::LockedPackage {
                name: name.to_string(),
                version: "1.0.0".to_string(),
                source: Some(source.clone()),
                integrity: Some(integrity.to_string()),
                instance_id: Some(id),
                ..Default::default()
            });
            lf.root_resolutions.insert(
                name.to_string(),
                lpm_lockfile::LockedRootResolution {
                    instance_id: Some(id),
                    package: name.to_string(),
                    version: "1.0.0".to_string(),
                    source: Some(source),
                },
            );
            lf.importers.insert(
                ".".to_string(),
                lpm_lockfile::ImporterSnapshot {
                    auto_install_peers: Some(true),
                    dependencies: std::collections::BTreeMap::from([(
                        name.to_string(),
                        "1.0.0".to_string(),
                    )]),
                    ..Default::default()
                },
            );
            lf
        };

        let canonical_sha512 = lpm_common::integrity::Integrity::from_bytes(
            lpm_common::integrity::HashAlgorithm::Sha512,
            b"pkg",
        )
        .to_string();
        let weak_sha1 = lpm_common::integrity::Integrity::from_bytes(
            lpm_common::integrity::HashAlgorithm::Sha1,
            b"pkg",
        )
        .to_string();

        // 1. `@lpm.dev/*` from LPM registry never carries npm signatures and
        // must remain eligible for incremental reuse even when `signatures = true`
        // (tested with both canonical and non-canonical integrity).
        let lpm_name = "@lpm.dev/acme.pkg";
        let lpm_source = format!("registry+{}", client.base_url());
        let lpm_lf = make_lockfile(lpm_name, lpm_source, &weak_sha1);
        let lpm_rows: Vec<&lpm_lockfile::LockedPackage> = lpm_lf.packages.iter().collect();
        let current_lpm_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: std::collections::BTreeMap::from([
                (lpm_name.to_string(), "1.0.0".to_string()),
                ("added".to_string(), "1.0.0".to_string()),
            ]),
            ..Default::default()
        };
        let constrained_lpm = HashMap::from([
            (lpm_name.to_string(), "1.0.0".to_string()),
            ("added".to_string(), "1.0.0".to_string()),
        ]);
        let empty_own_peers = HashMap::new();
        let input_lpm = IncrementalResolutionInput {
            lockfile_path: &lockfile_path,
            current_importer_snapshot: &current_lpm_snapshot,
            catalog_resolutions: &[],
            dependency_catalog_resolution_count: 0,
            constrained_deps: &constrained_lpm,
            optional_registry_roots: &empty_set,
            own_required_registry_peers: &empty_own_peers,
            pkg: &pkg,
            arc_client: &client,
            route_table: &route_table,
            gate_stats: &gate_stats,
            store_v2_handle: None,
            override_set: &overrides,
            overrides_changed: false,
            workspace_root_provider_state_changed: false,
            force: false,
            verify_registry_signatures: true,
            auto_install_peers: true,
            strict_peer_dependencies: false,
            resolver_min_age_secs: 0,
            resolver_policy: &resolver_policy,
            npm_fanout: 4,
            locked_integrities: None,
            tarball_url_install_pkgs: &[],
            v2_workspace_root_pre_resolve: &pre_resolve,
            non_registry_source_deps: &empty_source_deps,
            promoted_workspace_registry_roots: &empty_set,
            workspace_member_deps: &[],
        };
        assert!(
            extract_kept_subgraph_spec_from_rows(&lpm_lf, &lpm_rows, &input_lpm).is_some(),
            "@lpm.dev/* row without npm signatures must stay eligible for incremental resolution"
        );

        // 2. Unsigned weak npm row (`sha1-...`) must bail out of incremental
        // resolution when `signatures = true` so full resolution upgrades it.
        let npm_source = format!("registry+{}", client.npm_registry_url());
        let weak_lf = make_lockfile("pinned", npm_source.clone(), &weak_sha1);
        let weak_rows: Vec<&lpm_lockfile::LockedPackage> = weak_lf.packages.iter().collect();
        let current_npm_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: std::collections::BTreeMap::from([
                ("pinned".to_string(), "1.0.0".to_string()),
                ("added".to_string(), "1.0.0".to_string()),
            ]),
            ..Default::default()
        };
        let constrained_npm = HashMap::from([
            ("pinned".to_string(), "1.0.0".to_string()),
            ("added".to_string(), "1.0.0".to_string()),
        ]);
        let input_weak = IncrementalResolutionInput {
            current_importer_snapshot: &current_npm_snapshot,
            constrained_deps: &constrained_npm,
            ..input_lpm
        };
        assert!(
            extract_kept_subgraph_spec_from_rows(&weak_lf, &weak_rows, &input_weak).is_none(),
            "unsigned weak npm row must bail out of incremental resolution when signatures = true"
        );

        // 3. Unsigned canonical-SHA-512 npm row remains eligible (signature
        // verification hydrates signatures directly for canonical hashes).
        let canonical_lf = make_lockfile("pinned", npm_source, &canonical_sha512);
        let canonical_rows: Vec<&lpm_lockfile::LockedPackage> =
            canonical_lf.packages.iter().collect();
        assert!(
            extract_kept_subgraph_spec_from_rows(&canonical_lf, &canonical_rows, &input_weak)
                .is_some(),
            "canonical sha512 npm row remains eligible for incremental resolution"
        );
    }

    #[test]
    fn foreign_optional_rows_stay_eligible_while_foreign_required_and_unverified_rows_bail() {
        let tmp = tempfile::tempdir().unwrap();
        let lockfile_path = tmp.path().join(lpm_lockfile::LOCKFILE_NAME);
        let client = Arc::new(RegistryClient::new());
        let route_table = RouteTable::new(
            lpm_registry::RouteMode::Direct,
            lpm_registry::NpmrcConfig::default(),
        )
        .unwrap();
        let gate_stats = GateStats::default();
        let overrides = OverrideSet::empty();
        let resolver_policy = lpm_resolver::ResolverPolicy::default();
        let empty_set = HashSet::new();
        let pre_resolve = V2WorkspaceRootPreResolveResult::default();
        let empty_source_deps = HashMap::new();
        let empty_own_peers = HashMap::new();
        let pkg = lpm_workspace::PackageJson {
            name: Some("consumer".to_string()),
            version: Some("1.0.0".to_string()),
            ..Default::default()
        };

        let npm_source = format!("registry+{}", client.npm_registry_url());
        let canonical_sha512 = lpm_common::integrity::Integrity::from_bytes(
            lpm_common::integrity::HashAlgorithm::Sha512,
            b"foreign-pkg",
        )
        .to_string();
        let weak_sha1 = lpm_common::integrity::Integrity::from_bytes(
            lpm_common::integrity::HashAlgorithm::Sha1,
            b"foreign-pkg",
        )
        .to_string();

        let build_lockfile = |foreign_optional: bool, foreign_integrity: Option<&str>| {
            let mut lf = lpm_lockfile::Lockfile::new();
            let foreign_id = PackageInstanceId::derive(
                "@esbuild/freebsd-arm64",
                "0.25.0",
                &npm_source,
                "esbuild->@esbuild/freebsd-arm64",
            );
            let root_id = PackageInstanceId::derive("esbuild", "0.25.0", &npm_source, "esbuild");
            lf.packages.push(lpm_lockfile::LockedPackage {
                name: "esbuild".to_string(),
                version: "0.25.0".to_string(),
                source: Some(npm_source.clone()),
                integrity: Some(canonical_sha512.clone()),
                instance_id: Some(root_id),
                dependencies: vec!["@esbuild/freebsd-arm64@0.25.0".to_string()],
                dependency_targets: std::collections::BTreeMap::from([(
                    "@esbuild/freebsd-arm64".to_string(),
                    foreign_id,
                )]),
                optional_dependencies: vec!["@esbuild/freebsd-arm64".to_string()],
                ..Default::default()
            });
            lf.packages.push(lpm_lockfile::LockedPackage {
                name: "@esbuild/freebsd-arm64".to_string(),
                version: "0.25.0".to_string(),
                source: Some(npm_source.clone()),
                integrity: foreign_integrity.map(str::to_string),
                instance_id: Some(foreign_id),
                os: vec!["freebsd".to_string()],
                cpu: vec!["arm64".to_string()],
                optional: foreign_optional,
                ..Default::default()
            });
            lf.root_resolutions.insert(
                "esbuild".to_string(),
                lpm_lockfile::LockedRootResolution {
                    instance_id: Some(root_id),
                    package: "esbuild".to_string(),
                    version: "0.25.0".to_string(),
                    source: Some(npm_source.clone()),
                },
            );
            lf.importers.insert(
                ".".to_string(),
                lpm_lockfile::ImporterSnapshot {
                    auto_install_peers: Some(true),
                    dependencies: std::collections::BTreeMap::from([(
                        "esbuild".to_string(),
                        "0.25.0".to_string(),
                    )]),
                    ..Default::default()
                },
            );
            lf
        };

        let current_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: std::collections::BTreeMap::from([
                ("esbuild".to_string(), "0.25.0".to_string()),
                ("added".to_string(), "1.0.0".to_string()),
            ]),
            ..Default::default()
        };
        let constrained = HashMap::from([
            ("esbuild".to_string(), "0.25.0".to_string()),
            ("added".to_string(), "1.0.0".to_string()),
        ]);
        let make_input = |verify_sigs: bool| IncrementalResolutionInput {
            lockfile_path: &lockfile_path,
            current_importer_snapshot: &current_snapshot,
            catalog_resolutions: &[],
            dependency_catalog_resolution_count: 0,
            constrained_deps: &constrained,
            optional_registry_roots: &empty_set,
            own_required_registry_peers: &empty_own_peers,
            pkg: &pkg,
            arc_client: &client,
            route_table: &route_table,
            gate_stats: &gate_stats,
            store_v2_handle: None,
            override_set: &overrides,
            overrides_changed: false,
            workspace_root_provider_state_changed: false,
            force: false,
            verify_registry_signatures: verify_sigs,
            auto_install_peers: true,
            strict_peer_dependencies: false,
            resolver_min_age_secs: 0,
            resolver_policy: &resolver_policy,
            npm_fanout: 4,
            locked_integrities: None,
            tarball_url_install_pkgs: &[],
            v2_workspace_root_pre_resolve: &pre_resolve,
            non_registry_source_deps: &empty_source_deps,
            promoted_workspace_registry_roots: &empty_set,
            workspace_member_deps: &[],
        };

        // Foreign optional row with valid integrity stays eligible.
        let lf_opt = build_lockfile(true, Some(&canonical_sha512));
        let rows_opt: Vec<&lpm_lockfile::LockedPackage> = lf_opt.packages.iter().collect();
        let spec = extract_kept_subgraph_spec_from_rows(&lf_opt, &rows_opt, &make_input(false))
            .expect("foreign-platform optional row must stay eligible");
        assert_eq!(spec.kept_row_indices.len(), 2);

        // Foreign REQUIRED row must still bail.
        let lf_req = build_lockfile(false, Some(&canonical_sha512));
        let rows_req: Vec<&lpm_lockfile::LockedPackage> = lf_req.packages.iter().collect();
        assert!(
            extract_kept_subgraph_spec_from_rows(&lf_req, &rows_req, &make_input(false)).is_none(),
            "foreign-platform required row must bail"
        );

        // Foreign optional row missing integrity must still bail.
        let lf_no_int = build_lockfile(true, None);
        let rows_no_int: Vec<&lpm_lockfile::LockedPackage> = lf_no_int.packages.iter().collect();
        assert!(
            extract_kept_subgraph_spec_from_rows(&lf_no_int, &rows_no_int, &make_input(false))
                .is_none(),
            "foreign optional row without integrity must bail"
        );

        // Unsigned weak sha1 foreign optional row with verify_registry_signatures=true must bail.
        let lf_weak = build_lockfile(true, Some(&weak_sha1));
        let rows_weak: Vec<&lpm_lockfile::LockedPackage> = lf_weak.packages.iter().collect();
        assert!(
            extract_kept_subgraph_spec_from_rows(&lf_weak, &rows_weak, &make_input(true)).is_none(),
            "unsigned weak foreign optional row must bail when signature verification is enabled"
        );
    }

    #[test]
    fn kept_peer_lookup_excludes_platform_pruned_optional_packages() {
        let mut foreign_fsevents = make_pkg("fsevents", "2.3.3", "fsevents", &[], true);
        foreign_fsevents.optional = true;
        foreign_fsevents.platform = Some(lpm_resolver::PlatformMeta {
            os: vec!["nonexistent-os".to_string()],
            cpu: Vec::new(),
            libc: Vec::new(),
        });
        let consumer = make_pkg("watcher", "1.0.0", "watcher", &[], true);
        let packages = [consumer.clone(), foreign_fsevents];
        let lookup = KeptPeerLookup::from_packages(&packages);
        assert!(
            !lookup.versions_by_name.contains_key("fsevents"),
            "platform-pruned optional package must be excluded from KeptPeerLookup"
        );
        let summary = parse_kept_manifest_summary_bytes(
            br#"{"name":"watcher","peerDependencies":{"fsevents":"^2.3.0"}}"#,
        )
        .unwrap();
        let mut warnings = Vec::new();
        assert!(
            collect_kept_package_peer_warnings(
                &consumer,
                &summary,
                &HashSet::new(),
                &lookup,
                true,
                None,
                &mut warnings,
            )
            .is_none(),
            "foreign optional package must not satisfy a host required peer"
        );
    }

    #[tokio::test]
    async fn foreign_optional_row_missing_from_store_succeeds_on_v15_lockfile_without_network() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;

        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        );
        let route_table = RouteTable::new(
            lpm_registry::RouteMode::Direct,
            lpm_registry::NpmrcConfig::default(),
        )
        .unwrap();
        let mut foreign = make_pkg(
            "@esbuild/freebsd-arm64",
            "0.25.0",
            "esbuild->@esbuild/freebsd-arm64",
            &[],
            false,
        );
        foreign.optional = true;
        foreign.integrity = Some("sha512-foreign-missing-from-store-unique-key".to_string());
        foreign.platform = Some(lpm_resolver::PlatformMeta {
            os: vec!["freebsd".to_string()],
            cpu: vec!["arm64".to_string()],
            libc: Vec::new(),
        });
        let foreign_id = foreign.instance_id.unwrap();
        let mut host_root = make_pkg(
            "esbuild",
            "0.25.0",
            "esbuild",
            &[("@esbuild/freebsd-arm64", foreign_id)],
            true,
        );
        host_root.integrity = Some("sha512-host-esbuild-unique-key".to_string());

        // Seed only the host root's summary in the in-memory cache; the foreign
        // optional package is absent from memory, disk, packument cache, and store_v2.
        let host_route = route_table.route_for_package("esbuild");
        let host_key = registry_summary_cache_key(
            &client,
            &host_route,
            "esbuild",
            "0.25.0",
            "sha512-host-esbuild-unique-key",
        );
        kept_manifest_summary_cache()
            .write()
            .unwrap()
            .insert(host_key, empty_manifest_summary());

        let summaries = kept_package_summaries_for_incremental(
            &[host_root, foreign],
            lpm_lockfile::LOCKFILE_VERSION,
            &HashSet::new(),
            true,
            None,
            None,
            &client,
            &route_table,
        )
        .await;
        assert!(
            summaries.is_some(),
            "peerless foreign optional row on a v15+ lockfile must succeed without network fetches"
        );
        assert!(
            server
                .received_requests()
                .await
                .unwrap_or_default()
                .is_empty(),
            "cold-cache v15+ foreign optional row must issue zero network requests"
        );
    }

    #[test]
    fn unchanged_workspace_member_deps_remain_eligible_while_changed_member_deps_bail() {
        let tmp = tempfile::tempdir().unwrap();
        let lockfile_path = tmp.path().join(lpm_lockfile::LOCKFILE_NAME);
        let client = Arc::new(RegistryClient::new());
        let route_table = RouteTable::new(
            lpm_registry::RouteMode::Direct,
            lpm_registry::NpmrcConfig::default(),
        )
        .unwrap();
        let gate_stats = GateStats::default();
        let overrides = OverrideSet::empty();
        let resolver_policy = lpm_resolver::ResolverPolicy::default();
        let empty_set = HashSet::new();
        let pre_resolve = V2WorkspaceRootPreResolveResult::default();
        let empty_source_deps = HashMap::new();
        let empty_own_peers = HashMap::new();
        let pkg = lpm_workspace::PackageJson {
            name: Some("root".to_string()),
            version: Some("1.0.0".to_string()),
            ..Default::default()
        };

        let npm_source = format!("registry+{}", client.npm_registry_url());
        let sha512 = lpm_common::integrity::Integrity::from_bytes(
            lpm_common::integrity::HashAlgorithm::Sha512,
            b"pinned",
        )
        .to_string();
        let mut lf = lpm_lockfile::Lockfile::new();
        let pinned_id = PackageInstanceId::derive("pinned", "1.0.0", &npm_source, "pinned");
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "pinned".to_string(),
            version: "1.0.0".to_string(),
            source: Some(npm_source.clone()),
            integrity: Some(sha512),
            instance_id: Some(pinned_id),
            ..Default::default()
        });
        lf.root_resolutions.insert(
            "pinned".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(pinned_id),
                package: "pinned".to_string(),
                version: "1.0.0".to_string(),
                source: Some(npm_source),
            },
        );
        lf.importers.insert(
            ".".to_string(),
            lpm_lockfile::ImporterSnapshot {
                auto_install_peers: Some(true),
                dependencies: std::collections::BTreeMap::from([
                    ("@acme/ui".to_string(), "workspace:*".to_string()),
                    ("pinned".to_string(), "1.0.0".to_string()),
                ]),
                ..Default::default()
            },
        );

        let member_dir = tmp.path().join("packages/ui");
        let member_link = WorkspaceMemberLink {
            name: "@acme/ui".to_string(),
            link_name: "@acme/ui".to_string(),
            version: "1.0.0".to_string(),
            package_dir: member_dir.clone(),
            source_dir: member_dir,
            optional: false,
        };
        let member_links = [member_link];
        let unchanged_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: std::collections::BTreeMap::from([
                ("@acme/ui".to_string(), "workspace:*".to_string()),
                ("pinned".to_string(), "1.0.0".to_string()),
                ("added".to_string(), "1.0.0".to_string()),
            ]),
            ..Default::default()
        };
        let constrained = HashMap::from([
            ("pinned".to_string(), "1.0.0".to_string()),
            ("added".to_string(), "1.0.0".to_string()),
        ]);
        let rows: Vec<&lpm_lockfile::LockedPackage> = lf.packages.iter().collect();
        let input_unchanged = IncrementalResolutionInput {
            lockfile_path: &lockfile_path,
            current_importer_snapshot: &unchanged_snapshot,
            catalog_resolutions: &[],
            dependency_catalog_resolution_count: 0,
            constrained_deps: &constrained,
            optional_registry_roots: &empty_set,
            own_required_registry_peers: &empty_own_peers,
            pkg: &pkg,
            arc_client: &client,
            route_table: &route_table,
            gate_stats: &gate_stats,
            store_v2_handle: None,
            override_set: &overrides,
            overrides_changed: false,
            workspace_root_provider_state_changed: false,
            force: false,
            verify_registry_signatures: false,
            auto_install_peers: true,
            strict_peer_dependencies: false,
            resolver_min_age_secs: 0,
            resolver_policy: &resolver_policy,
            npm_fanout: 4,
            locked_integrities: None,
            tarball_url_install_pkgs: &[],
            v2_workspace_root_pre_resolve: &pre_resolve,
            non_registry_source_deps: &empty_source_deps,
            promoted_workspace_registry_roots: &empty_set,
            workspace_member_deps: &member_links,
        };
        assert!(
            extract_kept_subgraph_spec_from_rows(&lf, &rows, &input_unchanged).is_some(),
            "unchanged workspace member deps must remain eligible for workspace root incremental add"
        );

        let changed_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: std::collections::BTreeMap::from([
                ("@acme/ui".to_string(), "workspace:^1.0.0".to_string()),
                ("pinned".to_string(), "1.0.0".to_string()),
                ("added".to_string(), "1.0.0".to_string()),
            ]),
            ..Default::default()
        };
        let input_changed = IncrementalResolutionInput {
            current_importer_snapshot: &changed_snapshot,
            ..input_unchanged
        };
        assert!(
            extract_kept_subgraph_spec_from_rows(&lf, &rows, &input_changed).is_none(),
            "changed workspace member dep spec must bail out of incremental add"
        );
    }

    #[tokio::test]
    async fn incremental_add_with_foreign_platform_optionals_produces_byte_identical_lockfile_to_full_resolve()
     {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let uri = server.uri();
        let make_sri = |tag: &[u8]| {
            lpm_common::integrity::Integrity::from_bytes(
                lpm_common::integrity::HashAlgorithm::Sha512,
                tag,
            )
            .to_string()
        };

        let packages_json = [
            (
                "esbuild",
                serde_json::json!({
                    "name": "esbuild",
                    "dist-tags": { "latest": "0.25.0" },
                    "versions": {
                        "0.25.0": {
                            "name": "esbuild",
                            "version": "0.25.0",
                            "optionalDependencies": {
                                "fsevents": "2.3.3",
                                "@esbuild/darwin-arm64": "0.25.0",
                                "@esbuild/linux-x64": "0.25.0",
                                "@esbuild/freebsd-arm64": "0.25.0"
                            },
                            "dist": {
                                "tarball": format!("{uri}/esbuild/-/esbuild-0.25.0.tgz"),
                                "integrity": make_sri(b"esbuild-0.25.0")
                            }
                        }
                    }
                }),
            ),
            (
                "fsevents",
                serde_json::json!({
                    "name": "fsevents",
                    "dist-tags": { "latest": "2.3.3" },
                    "versions": {
                        "2.3.3": {
                            "name": "fsevents",
                            "version": "2.3.3",
                            "os": ["darwin"],
                            "dist": {
                                "tarball": format!("{uri}/fsevents/-/fsevents-2.3.3.tgz"),
                                "integrity": make_sri(b"fsevents-2.3.3")
                            }
                        }
                    }
                }),
            ),
            (
                "@esbuild/darwin-arm64",
                serde_json::json!({
                    "name": "@esbuild/darwin-arm64",
                    "dist-tags": { "latest": "0.25.0" },
                    "versions": {
                        "0.25.0": {
                            "name": "@esbuild/darwin-arm64",
                            "version": "0.25.0",
                            "os": ["darwin"],
                            "cpu": ["arm64"],
                            "dist": {
                                "tarball": format!("{uri}/@esbuild/darwin-arm64/-/darwin-arm64-0.25.0.tgz"),
                                "integrity": make_sri(b"esbuild-darwin-arm64-0.25.0")
                            }
                        }
                    }
                }),
            ),
            (
                "@esbuild/linux-x64",
                serde_json::json!({
                    "name": "@esbuild/linux-x64",
                    "dist-tags": { "latest": "0.25.0" },
                    "versions": {
                        "0.25.0": {
                            "name": "@esbuild/linux-x64",
                            "version": "0.25.0",
                            "os": ["linux"],
                            "cpu": ["x64"],
                            "dist": {
                                "tarball": format!("{uri}/@esbuild/linux-x64/-/linux-x64-0.25.0.tgz"),
                                "integrity": make_sri(b"esbuild-linux-x64-0.25.0")
                            }
                        }
                    }
                }),
            ),
            (
                "@esbuild/freebsd-arm64",
                serde_json::json!({
                    "name": "@esbuild/freebsd-arm64",
                    "dist-tags": { "latest": "0.25.0" },
                    "versions": {
                        "0.25.0": {
                            "name": "@esbuild/freebsd-arm64",
                            "version": "0.25.0",
                            "os": ["freebsd"],
                            "cpu": ["arm64"],
                            "dist": {
                                "tarball": format!("{uri}/@esbuild/freebsd-arm64/-/freebsd-arm64-0.25.0.tgz"),
                                "integrity": make_sri(b"esbuild-freebsd-arm64-0.25.0")
                            }
                        }
                    }
                }),
            ),
            (
                "added-pkg",
                serde_json::json!({
                    "name": "added-pkg",
                    "dist-tags": { "latest": "1.0.0" },
                    "versions": {
                        "1.0.0": {
                            "name": "added-pkg",
                            "version": "1.0.0",
                            "dist": {
                                "tarball": format!("{uri}/added-pkg/-/added-pkg-1.0.0.tgz"),
                                "integrity": make_sri(b"added-pkg-1.0.0")
                            }
                        }
                    }
                }),
            ),
        ];

        for (pkg_name, body) in &packages_json {
            let encoded_path = format!("/{}", pkg_name.replace('/', "%2f"));
            let raw_path = format!("/{pkg_name}");
            Mock::given(method("GET"))
                .and(path(encoded_path))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&server)
                .await;
            if pkg_name.contains('/') {
                Mock::given(method("GET"))
                    .and(path(raw_path))
                    .respond_with(ResponseTemplate::new(200).set_body_json(body))
                    .mount(&server)
                    .await;
            }
        }

        let cache_dir = tempfile::tempdir().unwrap();
        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(uri.clone())
                .with_cache_dir(Some(cache_dir.path().to_path_buf())),
        );
        let route_table = RouteTable::new(
            lpm_registry::RouteMode::Direct,
            lpm_registry::NpmrcConfig::default(),
        )
        .unwrap();
        let resolver_policy = lpm_resolver::ResolverPolicy::default();
        let project_dir = tempfile::tempdir().unwrap();
        let lockfile_path = project_dir.path().join(lpm_lockfile::LOCKFILE_NAME);

        let build_test_lockfile =
            |packages: &[InstallPackage],
             deps_map: &HashMap<String, String>,
             snapshot: &lpm_lockfile::ImporterSnapshot| {
                let empty_removed = std::collections::BTreeMap::new();
                let empty_linked = HashMap::new();
                let empty_patches = lpm_lockfile::LockfilePatches::default();
                let empty_prov = std::collections::BTreeMap::new();
                let empty_urls = HashMap::new();
                let empty_pins = HashMap::new();
                let empty_repaired = HashMap::new();
                crate::install::lockfile::build_fresh_resolved_lockfile(
                    &crate::install::lockfile::OnlineLockfileWritePhaseInput {
                        project_dir: project_dir.path(),
                        lockfile_path: &lockfile_path,
                        used_lockfile: false,
                        resolved_with: "greedy-fusion",
                        auto_isolated_peer_conflicts: false,
                        packages_for_lockfile: packages,
                        deps: deps_map,
                        ambient_peer_installs_for_lockfile: &[],
                        removed_peers_for_lockfile: &empty_removed,
                        catalog_resolutions: &[],
                        dependency_catalog_resolution_count: 0,
                        linked_member_versions: &empty_linked,
                        override_catalog_resolutions: &[],
                        applied_overrides: &[],
                        current_lockfile_patches: &empty_patches,
                        current_importer_snapshot: snapshot,
                        verified_provenance: &empty_prov,
                        frozen_lockfile_active: false,
                        fast_path_lockfile: None,
                        fresh_urls: &empty_urls,
                        proven_pins: &empty_pins,
                        repaired_integrities: &empty_repaired,
                        unrecordable_tarball_hints: 0,
                        obsolete_binary_lockfile: false,
                        skip_write_when_unchanged: false,
                        json_output: true,
                    },
                )
                .unwrap()
            };

        // 1. Initial full resolve of `esbuild@0.25.0` (with cross-platform optionals).
        let initial_deps = HashMap::from([("esbuild".to_string(), "0.25.0".to_string())]);
        let initial_res = lpm_resolver::resolve_greedy_fused_attempt_roots(
            Arc::clone(&client),
            lpm_resolver::RootDependencies::required(initial_deps.clone()),
            OverrideSet::empty(),
            route_table.clone(),
            4,
            Arc::new(dashmap::DashMap::new()),
            true,
            true,
            resolver_policy.clone(),
            None,
            None,
        )
        .await
        .expect("initial resolve");
        let initial_pkgs = resolved_to_install_packages(
            &initial_res.packages,
            &initial_deps,
            &initial_res.root_aliases,
            &initial_res.root_resolutions,
            &initial_res.ambient_peer_installs,
            &initial_res.cache,
            RegistrySourceContext::new(&route_table, client.as_ref()),
        )
        .unwrap();
        let initial_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: std::collections::BTreeMap::from([(
                "esbuild".to_string(),
                "0.25.0".to_string(),
            )]),
            ..Default::default()
        };
        let initial_lockfile = build_test_lockfile(&initial_pkgs, &initial_deps, &initial_snapshot);
        initial_lockfile.write_to_file(&lockfile_path).unwrap();

        // 2. Add `added-pkg@1.0.0` via incremental resolution (with NO store_v2 so
        //    foreign optional rows cannot exist in store).
        let updated_deps = HashMap::from([
            ("esbuild".to_string(), "0.25.0".to_string()),
            ("added-pkg".to_string(), "1.0.0".to_string()),
        ]);
        let updated_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: std::collections::BTreeMap::from([
                ("added-pkg".to_string(), "1.0.0".to_string()),
                ("esbuild".to_string(), "0.25.0".to_string()),
            ]),
            ..Default::default()
        };
        let gate_stats = GateStats::default();
        let overrides = OverrideSet::empty();
        let empty_set = HashSet::new();
        let empty_own_peers = HashMap::new();
        let pre_resolve = V2WorkspaceRootPreResolveResult::default();
        let empty_source_deps = HashMap::new();
        let pkg = lpm_workspace::PackageJson {
            name: Some("differential-consumer".to_string()),
            version: Some("1.0.0".to_string()),
            ..Default::default()
        };

        let attempt = try_incremental_resolution(IncrementalResolutionInput {
            lockfile_path: &lockfile_path,
            current_importer_snapshot: &updated_snapshot,
            catalog_resolutions: &[],
            dependency_catalog_resolution_count: 0,
            constrained_deps: &updated_deps,
            optional_registry_roots: &empty_set,
            own_required_registry_peers: &empty_own_peers,
            pkg: &pkg,
            arc_client: &client,
            route_table: &route_table,
            gate_stats: &gate_stats,
            store_v2_handle: None,
            override_set: &overrides,
            overrides_changed: false,
            workspace_root_provider_state_changed: false,
            force: false,
            verify_registry_signatures: false,
            auto_install_peers: true,
            strict_peer_dependencies: false,
            resolver_min_age_secs: 0,
            resolver_policy: &resolver_policy,
            npm_fanout: 4,
            locked_integrities: None,
            tarball_url_install_pkgs: &[],
            v2_workspace_root_pre_resolve: &pre_resolve,
            non_registry_source_deps: &empty_source_deps,
            promoted_workspace_registry_roots: &empty_set,
            workspace_member_deps: &[],
        })
        .await
        .expect("incremental resolution must not error");

        let IncrementalResolutionAttempt::Hit(inc_outcome) = attempt else {
            panic!("expected incremental add hit with cross-platform optional deps");
        };
        let inc_lockfile =
            build_test_lockfile(&inc_outcome.packages, &updated_deps, &updated_snapshot);

        // 3. Full resolve of the same updated dependencies for byte-level differential check.
        let full_res = lpm_resolver::resolve_greedy_fused_attempt_roots(
            Arc::clone(&client),
            lpm_resolver::RootDependencies::required(updated_deps.clone()),
            OverrideSet::empty(),
            route_table.clone(),
            4,
            Arc::new(dashmap::DashMap::new()),
            true,
            true,
            resolver_policy,
            None,
            None,
        )
        .await
        .expect("full resolve");
        let full_pkgs = resolved_to_install_packages(
            &full_res.packages,
            &updated_deps,
            &full_res.root_aliases,
            &full_res.root_resolutions,
            &full_res.ambient_peer_installs,
            &full_res.cache,
            RegistrySourceContext::new(&route_table, client.as_ref()),
        )
        .unwrap();
        let full_lockfile = build_test_lockfile(&full_pkgs, &updated_deps, &updated_snapshot);

        let inc_toml = inc_lockfile.to_toml().unwrap();
        let full_toml = full_lockfile.to_toml().unwrap();
        assert_eq!(
            inc_toml, full_toml,
            "incremental add with foreign-platform optional deps must produce a byte-identical lpm.lock to full resolve"
        );
        for expected in [
            "fsevents",
            "@esbuild/darwin-arm64",
            "@esbuild/linux-x64",
            "@esbuild/freebsd-arm64",
            "added-pkg",
        ] {
            assert!(
                inc_toml.contains(expected),
                "lockfile must preserve {expected}"
            );
        }
    }

    #[tokio::test]
    async fn incremental_add_preserves_locked_shared_transitive_version_when_newer_patch_exists() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let make_sri = |seed: &[u8]| {
            lpm_common::integrity::Integrity::from_bytes(
                lpm_common::integrity::HashAlgorithm::Sha512,
                seed,
            )
            .to_string()
        };

        let server = MockServer::start().await;
        let uri = server.uri();

        let shared_initial = serde_json::json!({
            "name": "shared",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "shared",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": format!("{uri}/shared/-/shared-1.0.0.tgz"),
                        "integrity": make_sri(b"shared-1.0.0")
                    }
                }
            }
        });
        let existing_doc = serde_json::json!({
            "name": "existing",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "existing",
                    "version": "1.0.0",
                    "dependencies": { "shared": "^1.0.0" },
                    "dist": {
                        "tarball": format!("{uri}/existing/-/existing-1.0.0.tgz"),
                        "integrity": make_sri(b"existing-1.0.0")
                    }
                }
            }
        });
        let newpkg_doc = serde_json::json!({
            "name": "newpkg",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "newpkg",
                    "version": "1.0.0",
                    "dependencies": { "shared": "^1.0.0" },
                    "dist": {
                        "tarball": format!("{uri}/newpkg/-/newpkg-1.0.0.tgz"),
                        "integrity": make_sri(b"newpkg-1.0.0")
                    }
                }
            }
        });

        Mock::given(method("GET"))
            .and(path("/shared"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&shared_initial))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/existing"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&existing_doc))
            .mount(&server)
            .await;

        let cache_dir = tempfile::tempdir().unwrap();
        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(uri.clone())
                .with_cache_dir(Some(cache_dir.path().to_path_buf())),
        );
        let route_table = RouteTable::new(
            lpm_registry::RouteMode::Direct,
            lpm_registry::NpmrcConfig::default(),
        )
        .unwrap();
        let project_dir = tempfile::tempdir().unwrap();
        let lockfile_path = project_dir.path().join(lpm_lockfile::LOCKFILE_NAME);

        // 1. Initial lockfile locks `existing@1.0.0` -> `shared@1.0.0`.
        let initial_deps = HashMap::from([("existing".to_string(), "^1.0.0".to_string())]);
        let initial_res = lpm_resolver::resolve_greedy_fused_attempt_roots(
            Arc::clone(&client),
            lpm_resolver::RootDependencies::required(initial_deps.clone()),
            OverrideSet::empty(),
            route_table.clone(),
            4,
            Arc::new(dashmap::DashMap::new()),
            true,
            true,
            lpm_resolver::ResolverPolicy::default(),
            None,
            None,
        )
        .await
        .expect("initial resolve");
        let initial_pkgs = resolved_to_install_packages(
            &initial_res.packages,
            &initial_deps,
            &initial_res.root_aliases,
            &initial_res.root_resolutions,
            &initial_res.ambient_peer_installs,
            &initial_res.cache,
            RegistrySourceContext::new(&route_table, client.as_ref()),
        )
        .unwrap();
        let initial_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: std::collections::BTreeMap::from([(
                "existing".to_string(),
                "^1.0.0".to_string(),
            )]),
            ..Default::default()
        };
        let empty_removed = std::collections::BTreeMap::new();
        let empty_linked = HashMap::new();
        let empty_patches = lpm_lockfile::LockfilePatches::default();
        let empty_prov = std::collections::BTreeMap::new();
        let empty_urls = HashMap::new();
        let empty_pins = HashMap::new();
        let empty_repaired = HashMap::new();
        let initial_lockfile = crate::install::lockfile::build_fresh_resolved_lockfile(
            &crate::install::lockfile::OnlineLockfileWritePhaseInput {
                project_dir: project_dir.path(),
                lockfile_path: &lockfile_path,
                used_lockfile: false,
                resolved_with: "greedy-fusion",
                auto_isolated_peer_conflicts: false,
                packages_for_lockfile: &initial_pkgs,
                deps: &initial_deps,
                ambient_peer_installs_for_lockfile: &[],
                removed_peers_for_lockfile: &empty_removed,
                catalog_resolutions: &[],
                dependency_catalog_resolution_count: 0,
                linked_member_versions: &empty_linked,
                override_catalog_resolutions: &[],
                applied_overrides: &[],
                current_lockfile_patches: &empty_patches,
                current_importer_snapshot: &initial_snapshot,
                verified_provenance: &empty_prov,
                frozen_lockfile_active: false,
                fast_path_lockfile: None,
                fresh_urls: &empty_urls,
                proven_pins: &empty_pins,
                repaired_integrities: &empty_repaired,
                unrecordable_tarball_hints: 0,
                obsolete_binary_lockfile: false,
                skip_write_when_unchanged: false,
                json_output: true,
            },
        )
        .unwrap();
        initial_lockfile.write_to_file(&lockfile_path).unwrap();

        // 2. Publish `shared@1.0.5` and `newpkg@1.0.0` (which depends on `shared@^1.0.0`).
        server.reset().await;
        let shared_updated = serde_json::json!({
            "name": "shared",
            "dist-tags": { "latest": "1.0.5" },
            "versions": {
                "1.0.0": {
                    "name": "shared",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": format!("{uri}/shared/-/shared-1.0.0.tgz"),
                        "integrity": make_sri(b"shared-1.0.0")
                    }
                },
                "1.0.5": {
                    "name": "shared",
                    "version": "1.0.5",
                    "dist": {
                        "tarball": format!("{uri}/shared/-/shared-1.0.5.tgz"),
                        "integrity": make_sri(b"shared-1.0.5")
                    }
                }
            }
        });
        Mock::given(method("GET"))
            .and(path("/shared"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&shared_updated))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/existing"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&existing_doc))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/newpkg"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&newpkg_doc))
            .mount(&server)
            .await;

        let fresh_client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(uri.clone())
                .with_cache_dir(Some(cache_dir.path().to_path_buf())),
        );
        // Evict only `shared` from the metadata cache so the delta resolve MUST
        // fetch the updated `shared` packument containing both 1.0.0 and 1.0.5,
        // while `existing@1.0.0` remains cached from the prior install.
        if let Ok(entries) = std::fs::read_dir(cache_dir.path()) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.contains("shared"))
                {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        // Clear any in-memory cache on fresh_client (it's already empty) and
        // record `existing@1.0.0` summary as a real prior install does.
        record_resolved_manifest_summaries(
            fresh_client.as_ref(),
            &route_table,
            &initial_pkgs,
            &initial_res.cache,
        );
        let locked = super::super::super::locked_versions(
            project_dir.path(),
            &lockfile_path,
            &route_table,
            &fresh_client,
        )
        .unwrap();
        let excluded = HashSet::from([lpm_resolver::CanonicalKey::from_dep_name("newpkg")]);
        let preferred = locked
            .without_packages(&excluded)
            .map(Arc::new)
            .unwrap_or(locked);
        let policy_with_locked = lpm_resolver::ResolverPolicy::default()
            .with_preferred_versions(preferred)
            .with_enforced_locked_versions(true);

        let updated_deps = HashMap::from([
            ("existing".to_string(), "^1.0.0".to_string()),
            ("newpkg".to_string(), "^1.0.0".to_string()),
        ]);
        let updated_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: std::collections::BTreeMap::from([
                ("existing".to_string(), "^1.0.0".to_string()),
                ("newpkg".to_string(), "^1.0.0".to_string()),
            ]),
            ..Default::default()
        };
        let mut pkg = lpm_workspace::PackageJson::default();
        pkg.dependencies
            .insert("existing".to_string(), "^1.0.0".to_string());
        pkg.dependencies
            .insert("newpkg".to_string(), "^1.0.0".to_string());
        let empty_opt_roots = HashSet::new();
        let empty_own_peers = HashMap::new();
        let empty_non_reg = HashMap::new();
        let empty_promoted = HashSet::new();
        let empty_pre_resolve = V2WorkspaceRootPreResolveResult::default();
        let gate_stats = GateStats::default();
        let override_set = OverrideSet::empty();

        let attempt = try_incremental_resolution(IncrementalResolutionInput {
            lockfile_path: &lockfile_path,
            current_importer_snapshot: &updated_snapshot,
            catalog_resolutions: &[],
            dependency_catalog_resolution_count: 0,
            constrained_deps: &updated_deps,
            optional_registry_roots: &empty_opt_roots,
            own_required_registry_peers: &empty_own_peers,
            pkg: &pkg,
            arc_client: &fresh_client,
            route_table: &route_table,
            gate_stats: &gate_stats,
            store_v2_handle: None,
            override_set: &override_set,
            overrides_changed: false,
            workspace_root_provider_state_changed: false,
            force: false,
            verify_registry_signatures: false,
            auto_install_peers: true,
            strict_peer_dependencies: false,
            resolver_min_age_secs: 0,
            resolver_policy: &policy_with_locked,
            npm_fanout: 4,
            locked_integrities: None,
            tarball_url_install_pkgs: &[],
            v2_workspace_root_pre_resolve: &empty_pre_resolve,
            non_registry_source_deps: &empty_non_reg,
            promoted_workspace_registry_roots: &empty_promoted,
            workspace_member_deps: &[],
        })
        .await
        .expect("incremental resolution must not error");

        let IncrementalResolutionAttempt::Hit(outcome) = attempt else {
            panic!("adding newpkg with locked preferred versions must hit incremental resolution");
        };
        let shared_versions: Vec<&str> = outcome
            .packages
            .iter()
            .filter(|p| p.name == "shared")
            .map(|p| p.version.as_str())
            .collect();
        assert_eq!(
            shared_versions,
            vec!["1.0.0"],
            "incremental add must preserve locked shared@1.0.0 instead of drifting to 1.0.5"
        );
    }

    #[tokio::test]
    async fn incremental_add_with_coexisting_version_and_preexisting_peer_mismatch_matches_full_resolve()
     {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let make_sri = |seed: &[u8]| {
            lpm_common::integrity::Integrity::from_bytes(
                lpm_common::integrity::HashAlgorithm::Sha512,
                seed,
            )
            .to_string()
        };

        let server = MockServer::start().await;
        let uri = server.uri();

        let nanoid_doc = serde_json::json!({
            "name": "nanoid",
            "dist-tags": { "latest": "5.1.5" },
            "versions": {
                "3.3.11": {
                    "name": "nanoid",
                    "version": "3.3.11",
                    "dist": {
                        "tarball": format!("{uri}/nanoid/-/nanoid-3.3.11.tgz"),
                        "integrity": make_sri(b"nanoid-3.3.11")
                    }
                },
                "5.1.5": {
                    "name": "nanoid",
                    "version": "5.1.5",
                    "dist": {
                        "tarball": format!("{uri}/nanoid/-/nanoid-5.1.5.tgz"),
                        "integrity": make_sri(b"nanoid-5.1.5")
                    }
                }
            }
        });
        let postcss_doc = serde_json::json!({
            "name": "postcss",
            "dist-tags": { "latest": "8.5.0" },
            "versions": {
                "8.5.0": {
                    "name": "postcss",
                    "version": "8.5.0",
                    "dependencies": { "nanoid": "^3.3.8" },
                    "dist": {
                        "tarball": format!("{uri}/postcss/-/postcss-8.5.0.tgz"),
                        "integrity": make_sri(b"postcss-8.5.0")
                    }
                }
            }
        });
        let trpc_client_doc = serde_json::json!({
            "name": "trpc-client",
            "dist-tags": { "latest": "11.37.2" },
            "versions": {
                "11.37.2": {
                    "name": "trpc-client",
                    "version": "11.37.2",
                    "dist": {
                        "tarball": format!("{uri}/trpc-client/-/trpc-client-11.37.2.tgz"),
                        "integrity": make_sri(b"trpc-client-11.37.2")
                    }
                }
            }
        });
        let trpc_rq_doc = serde_json::json!({
            "name": "trpc-react-query",
            "dist-tags": { "latest": "11.28.5" },
            "versions": {
                "11.28.5": {
                    "name": "trpc-react-query",
                    "version": "11.28.5",
                    "peerDependencies": { "trpc-client": "11.28.5" },
                    "dist": {
                        "tarball": format!("{uri}/trpc-react-query/-/trpc-react-query-11.28.5.tgz"),
                        "integrity": make_sri(b"trpc-react-query-11.28.5")
                    }
                }
            }
        });

        for (pkg_path, doc) in [
            ("/nanoid", &nanoid_doc),
            ("/postcss", &postcss_doc),
            ("/trpc-client", &trpc_client_doc),
            ("/trpc-react-query", &trpc_rq_doc),
        ] {
            Mock::given(method("GET"))
                .and(path(pkg_path))
                .respond_with(ResponseTemplate::new(200).set_body_json(doc))
                .mount(&server)
                .await;
        }

        let cache_dir = tempfile::tempdir().unwrap();
        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(uri.clone())
                .with_cache_dir(Some(cache_dir.path().to_path_buf())),
        );
        let route_table = RouteTable::new(
            lpm_registry::RouteMode::Direct,
            lpm_registry::NpmrcConfig::default(),
        )
        .unwrap();
        let project_dir = tempfile::tempdir().unwrap();
        let lockfile_path = project_dir.path().join(lpm_lockfile::LOCKFILE_NAME);

        let initial_deps = HashMap::from([
            ("postcss".to_string(), "^8.5.0".to_string()),
            ("trpc-client".to_string(), "11.37.2".to_string()),
            ("trpc-react-query".to_string(), "11.28.5".to_string()),
        ]);
        let initial_res = lpm_resolver::resolve_greedy_fused_attempt_roots(
            Arc::clone(&client),
            lpm_resolver::RootDependencies::required(initial_deps.clone()),
            OverrideSet::empty(),
            route_table.clone(),
            4,
            Arc::new(dashmap::DashMap::new()),
            true,
            true,
            lpm_resolver::ResolverPolicy::default(),
            None,
            None,
        )
        .await
        .expect("initial resolve");
        let initial_pkgs = resolved_to_install_packages(
            &initial_res.packages,
            &initial_deps,
            &initial_res.root_aliases,
            &initial_res.root_resolutions,
            &initial_res.ambient_peer_installs,
            &initial_res.cache,
            RegistrySourceContext::new(&route_table, client.as_ref()),
        )
        .unwrap();
        let initial_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: initial_deps
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            ..Default::default()
        };
        let empty_removed = std::collections::BTreeMap::new();
        let empty_linked = HashMap::new();
        let empty_patches = lpm_lockfile::LockfilePatches::default();
        let empty_prov = std::collections::BTreeMap::new();
        let empty_urls = HashMap::new();
        let empty_pins = HashMap::new();
        let empty_repaired = HashMap::new();
        let initial_lockfile = crate::install::lockfile::build_fresh_resolved_lockfile(
            &crate::install::lockfile::OnlineLockfileWritePhaseInput {
                project_dir: project_dir.path(),
                lockfile_path: &lockfile_path,
                used_lockfile: false,
                resolved_with: "greedy-fusion",
                auto_isolated_peer_conflicts: false,
                packages_for_lockfile: &initial_pkgs,
                deps: &initial_deps,
                ambient_peer_installs_for_lockfile: &[],
                removed_peers_for_lockfile: &empty_removed,
                catalog_resolutions: &[],
                dependency_catalog_resolution_count: 0,
                linked_member_versions: &empty_linked,
                override_catalog_resolutions: &[],
                applied_overrides: &[],
                current_lockfile_patches: &empty_patches,
                current_importer_snapshot: &initial_snapshot,
                verified_provenance: &empty_prov,
                frozen_lockfile_active: false,
                fast_path_lockfile: None,
                fresh_urls: &empty_urls,
                proven_pins: &empty_pins,
                repaired_integrities: &empty_repaired,
                unrecordable_tarball_hints: 0,
                obsolete_binary_lockfile: false,
                skip_write_when_unchanged: false,
                json_output: true,
            },
        )
        .unwrap();
        initial_lockfile.write_to_file(&lockfile_path).unwrap();
        record_resolved_manifest_summaries(
            client.as_ref(),
            &route_table,
            &initial_pkgs,
            &initial_res.cache,
        );

        let updated_deps = HashMap::from([
            ("postcss".to_string(), "^8.5.0".to_string()),
            ("trpc-client".to_string(), "11.37.2".to_string()),
            ("trpc-react-query".to_string(), "11.28.5".to_string()),
            ("nanoid".to_string(), "^5.1.5".to_string()),
        ]);
        let updated_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: updated_deps
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            ..Default::default()
        };
        let mut pkg = lpm_workspace::PackageJson::default();
        for (k, v) in &updated_deps {
            pkg.dependencies.insert(k.clone(), v.clone());
        }

        let locked = super::super::super::locked_versions(
            project_dir.path(),
            &lockfile_path,
            &route_table,
            &client,
        )
        .unwrap();
        let policy = lpm_resolver::ResolverPolicy::default()
            .with_preferred_versions(locked)
            .with_enforced_locked_versions(true);
        let empty_opt_roots = HashSet::new();
        let empty_own_peers = HashMap::new();
        let empty_non_reg = HashMap::new();
        let empty_promoted = HashSet::new();
        let empty_pre_resolve = V2WorkspaceRootPreResolveResult::default();
        let gate_stats = GateStats::default();
        let override_set = OverrideSet::empty();

        let attempt = try_incremental_resolution(IncrementalResolutionInput {
            lockfile_path: &lockfile_path,
            current_importer_snapshot: &updated_snapshot,
            catalog_resolutions: &[],
            dependency_catalog_resolution_count: 0,
            constrained_deps: &updated_deps,
            optional_registry_roots: &empty_opt_roots,
            own_required_registry_peers: &empty_own_peers,
            pkg: &pkg,
            arc_client: &client,
            route_table: &route_table,
            gate_stats: &gate_stats,
            store_v2_handle: None,
            override_set: &override_set,
            overrides_changed: false,
            workspace_root_provider_state_changed: false,
            force: false,
            verify_registry_signatures: false,
            auto_install_peers: true,
            strict_peer_dependencies: false,
            resolver_min_age_secs: 0,
            resolver_policy: &policy,
            npm_fanout: 4,
            locked_integrities: None,
            tarball_url_install_pkgs: &[],
            v2_workspace_root_pre_resolve: &empty_pre_resolve,
            non_registry_source_deps: &empty_non_reg,
            promoted_workspace_registry_roots: &empty_promoted,
            workspace_member_deps: &[],
        })
        .await
        .expect("incremental resolve must not error");

        let IncrementalResolutionAttempt::Hit(inc_outcome) = attempt else {
            panic!(
                "coexisting nanoid@5 with pre-existing peer mismatch must hit incremental resolution"
            );
        };

        // Compare against full resolution: byte-identical lockfile and identical peer warnings.
        let full_res = lpm_resolver::resolve_greedy_fused_attempt_roots(
            Arc::clone(&client),
            lpm_resolver::RootDependencies::required(updated_deps.clone()),
            OverrideSet::empty(),
            route_table.clone(),
            4,
            Arc::new(dashmap::DashMap::new()),
            true,
            true,
            policy,
            None,
            None,
        )
        .await
        .expect("full resolve");
        let full_warnings = lpm_resolver::check_unmet_peers_with_removed_peers_and_root_package(
            &full_res.packages,
            &full_res.cache,
            &lpm_resolver::CompiledPeerRules::default(),
            &HashSet::new(),
            None,
        );
        let full_pkgs = resolved_to_install_packages(
            &full_res.packages,
            &updated_deps,
            &full_res.root_aliases,
            &full_res.root_resolutions,
            &full_res.ambient_peer_installs,
            &full_res.cache,
            RegistrySourceContext::new(&route_table, client.as_ref()),
        )
        .unwrap();

        type PeerWarningTuple<'a> = (
            &'a str,
            &'a str,
            &'a str,
            &'a str,
            &'a str,
            Option<&'a str>,
            bool,
        );
        fn warning_tuples(warnings: &[lpm_resolver::PeerWarning]) -> Vec<PeerWarningTuple<'_>> {
            warnings
                .iter()
                .map(|w| {
                    (
                        w.package.as_str(),
                        w.version.as_str(),
                        w.peer.as_str(),
                        w.target.as_str(),
                        w.required_range.as_str(),
                        w.resolved_version.as_deref(),
                        w.optional,
                    )
                })
                .collect()
        }
        assert_eq!(
            warning_tuples(&inc_outcome.peer_warnings),
            warning_tuples(&full_warnings)
        );
        assert_eq!(full_warnings.len(), 1);
        assert_eq!(full_warnings[0].package, "trpc-react-query");
        assert_eq!(full_warnings[0].peer, "trpc-client");
        assert_eq!(
            full_warnings[0].resolved_version.as_deref(),
            Some("11.37.2")
        );

        let build_lock = |pkgs: &[InstallPackage]| {
            crate::install::lockfile::build_fresh_resolved_lockfile(
                &crate::install::lockfile::OnlineLockfileWritePhaseInput {
                    project_dir: project_dir.path(),
                    lockfile_path: &lockfile_path,
                    used_lockfile: false,
                    resolved_with: "greedy-fusion",
                    auto_isolated_peer_conflicts: false,
                    packages_for_lockfile: pkgs,
                    deps: &updated_deps,
                    ambient_peer_installs_for_lockfile: &[],
                    removed_peers_for_lockfile: &empty_removed,
                    catalog_resolutions: &[],
                    dependency_catalog_resolution_count: 0,
                    linked_member_versions: &empty_linked,
                    override_catalog_resolutions: &[],
                    applied_overrides: &[],
                    current_lockfile_patches: &empty_patches,
                    current_importer_snapshot: &updated_snapshot,
                    verified_provenance: &empty_prov,
                    frozen_lockfile_active: false,
                    fast_path_lockfile: None,
                    fresh_urls: &empty_urls,
                    proven_pins: &empty_pins,
                    repaired_integrities: &empty_repaired,
                    unrecordable_tarball_hints: 0,
                    obsolete_binary_lockfile: false,
                    skip_write_when_unchanged: false,
                    json_output: true,
                },
            )
            .unwrap()
            .to_toml()
            .unwrap()
        };
        assert_eq!(
            build_lock(&inc_outcome.packages),
            build_lock(&full_pkgs),
            "incremental resolution must produce a byte-identical lpm.lock to full resolution"
        );

        // Outcome returns carried warnings and resolver_providers directly so
        // retain_peer_issues_for_packages_with_root preserves them without global state.
        let mut retained_warnings = inc_outcome.peer_warnings;
        let mut retained_conflicts = Vec::new();
        crate::install::retain_peer_issues_for_packages_with_root(
            &mut retained_warnings,
            &mut retained_conflicts,
            &inc_outcome.packages,
            &inc_outcome.resolver_providers,
            None,
        );
        assert_eq!(
            warning_tuples(&retained_warnings),
            warning_tuples(&full_warnings)
        );
    }

    #[test]
    fn kept_peer_check_bails_when_versions_contain_both_satisfying_and_nonsatisfying() {
        let kept_consumer = make_pkg("plugin", "1.0.0", "plugin", &[], true);
        let kept_react_18 = make_pkg("react", "18.2.0", "react-18", &[], true);
        let kept_react_17 = make_pkg("react", "17.0.2", "react-17", &[], false);
        let kept_react_17_id = kept_react_17.instance_id.unwrap();
        let kept_legacy = make_pkg(
            "legacy",
            "1.0.0",
            "legacy",
            &[("react", kept_react_17_id)],
            true,
        );
        let packages = [
            kept_consumer.clone(),
            kept_react_18,
            kept_legacy,
            kept_react_17,
        ];
        let lookup = KeptPeerLookup::from_packages(&packages);
        let summary = parse_kept_manifest_summary_bytes(
            br#"{"name":"plugin","peerDependencies":{"react":"^18.0.0"}}"#,
        )
        .expect("summary parses");
        let mut warnings = Vec::new();
        assert!(
            collect_kept_package_peer_warnings(
                &kept_consumer,
                &summary,
                &HashSet::new(),
                &lookup,
                false,
                None,
                &mut warnings,
            )
            .is_none(),
            "mixed satisfying and non-satisfying versions without explicit peer_target must bail"
        );
    }

    #[tokio::test]
    async fn incremental_add_falls_back_when_coexisting_ranges_overlap_with_locked_version() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let make_sri = |seed: &[u8]| {
            lpm_common::integrity::Integrity::from_bytes(
                lpm_common::integrity::HashAlgorithm::Sha512,
                seed,
            )
            .to_string()
        };

        let server = MockServer::start().await;
        let uri = server.uri();

        let react_initial = serde_json::json!({
            "name": "react",
            "dist-tags": { "latest": "18.2.0" },
            "versions": {
                "18.2.0": {
                    "name": "react",
                    "version": "18.2.0",
                    "dist": {
                        "tarball": format!("{uri}/react/-/react-18.2.0.tgz"),
                        "integrity": make_sri(b"react-18.2.0")
                    }
                }
            }
        });
        let react_updated = serde_json::json!({
            "name": "react",
            "dist-tags": { "latest": "18.3.1" },
            "versions": {
                "18.2.0": {
                    "name": "react",
                    "version": "18.2.0",
                    "dist": {
                        "tarball": format!("{uri}/react/-/react-18.2.0.tgz"),
                        "integrity": make_sri(b"react-18.2.0")
                    }
                },
                "18.3.1": {
                    "name": "react",
                    "version": "18.3.1",
                    "dist": {
                        "tarball": format!("{uri}/react/-/react-18.3.1.tgz"),
                        "integrity": make_sri(b"react-18.3.1")
                    }
                }
            }
        });
        let widget_doc = serde_json::json!({
            "name": "widget",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "widget",
                    "version": "1.0.0",
                    "dependencies": { "react": "^18.0.0" },
                    "dist": {
                        "tarball": format!("{uri}/widget/-/widget-1.0.0.tgz"),
                        "integrity": make_sri(b"widget-1.0.0")
                    }
                }
            }
        });

        Mock::given(method("GET"))
            .and(path("/react"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&react_initial))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/react"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&react_updated))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/widget"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&widget_doc))
            .mount(&server)
            .await;

        let route_table = RouteTable::new(
            lpm_registry::RouteMode::Direct,
            lpm_registry::NpmrcConfig::default(),
        )
        .unwrap();
        let project_dir = tempfile::tempdir().unwrap();
        let lockfile_path = project_dir.path().join(lpm_lockfile::LOCKFILE_NAME);

        // Lock react@^18.2.0 at 18.2.0.
        let initial_cache_dir = tempfile::tempdir().unwrap();
        let initial_client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(uri.clone())
                .with_cache_dir(Some(initial_cache_dir.path().to_path_buf())),
        );
        let initial_deps = HashMap::from([("react".to_string(), "^18.2.0".to_string())]);
        let initial_res = lpm_resolver::resolve_greedy_fused_attempt_roots(
            Arc::clone(&initial_client),
            lpm_resolver::RootDependencies::required(initial_deps.clone()),
            OverrideSet::empty(),
            route_table.clone(),
            4,
            Arc::new(dashmap::DashMap::new()),
            true,
            true,
            lpm_resolver::ResolverPolicy::default(),
            None,
            None,
        )
        .await
        .expect("initial resolve");
        let initial_pkgs = resolved_to_install_packages(
            &initial_res.packages,
            &initial_deps,
            &initial_res.root_aliases,
            &initial_res.root_resolutions,
            &initial_res.ambient_peer_installs,
            &initial_res.cache,
            RegistrySourceContext::new(&route_table, initial_client.as_ref()),
        )
        .unwrap();
        let initial_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: initial_deps
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            ..Default::default()
        };
        let empty_removed = std::collections::BTreeMap::new();
        let empty_linked = HashMap::new();
        let empty_patches = lpm_lockfile::LockfilePatches::default();
        let empty_prov = std::collections::BTreeMap::new();
        let empty_urls = HashMap::new();
        let empty_pins = HashMap::new();
        let empty_repaired = HashMap::new();
        let initial_lockfile = crate::install::lockfile::build_fresh_resolved_lockfile(
            &crate::install::lockfile::OnlineLockfileWritePhaseInput {
                project_dir: project_dir.path(),
                lockfile_path: &lockfile_path,
                used_lockfile: false,
                resolved_with: "greedy-fusion",
                auto_isolated_peer_conflicts: false,
                packages_for_lockfile: &initial_pkgs,
                deps: &initial_deps,
                ambient_peer_installs_for_lockfile: &[],
                removed_peers_for_lockfile: &empty_removed,
                catalog_resolutions: &[],
                dependency_catalog_resolution_count: 0,
                linked_member_versions: &empty_linked,
                override_catalog_resolutions: &[],
                applied_overrides: &[],
                current_lockfile_patches: &empty_patches,
                current_importer_snapshot: &initial_snapshot,
                verified_provenance: &empty_prov,
                frozen_lockfile_active: false,
                fast_path_lockfile: None,
                fresh_urls: &empty_urls,
                proven_pins: &empty_pins,
                repaired_integrities: &empty_repaired,
                unrecordable_tarball_hints: 0,
                obsolete_binary_lockfile: false,
                skip_write_when_unchanged: false,
                json_output: true,
            },
        )
        .unwrap();
        initial_lockfile.write_to_file(&lockfile_path).unwrap();

        // Now add widget@1.0.0 (depends on react@^18.0.0) when registry also offers react@18.3.1,
        // without preferred_versions forcing 18.2.0 so delta resolves react@18.3.1 in isolation.
        let fresh_cache_dir = tempfile::tempdir().unwrap();
        let fresh_client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(uri.clone())
                .with_cache_dir(Some(fresh_cache_dir.path().to_path_buf())),
        );
        let updated_deps = HashMap::from([
            ("react".to_string(), "^18.2.0".to_string()),
            ("widget".to_string(), "^1.0.0".to_string()),
        ]);
        let updated_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: updated_deps
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            ..Default::default()
        };
        let mut pkg = lpm_workspace::PackageJson::default();
        for (k, v) in &updated_deps {
            pkg.dependencies.insert(k.clone(), v.clone());
        }
        let empty_opt_roots = HashSet::new();
        let empty_own_peers = HashMap::new();
        let empty_non_reg = HashMap::new();
        let empty_promoted = HashSet::new();
        let empty_pre_resolve = V2WorkspaceRootPreResolveResult::default();
        let gate_stats = GateStats::default();
        let override_set = OverrideSet::empty();
        let policy = lpm_resolver::ResolverPolicy::default();

        let attempt = try_incremental_resolution(IncrementalResolutionInput {
            lockfile_path: &lockfile_path,
            current_importer_snapshot: &updated_snapshot,
            catalog_resolutions: &[],
            dependency_catalog_resolution_count: 0,
            constrained_deps: &updated_deps,
            optional_registry_roots: &empty_opt_roots,
            own_required_registry_peers: &empty_own_peers,
            pkg: &pkg,
            arc_client: &fresh_client,
            route_table: &route_table,
            gate_stats: &gate_stats,
            store_v2_handle: None,
            override_set: &override_set,
            overrides_changed: false,
            workspace_root_provider_state_changed: false,
            force: false,
            verify_registry_signatures: false,
            auto_install_peers: true,
            strict_peer_dependencies: false,
            resolver_min_age_secs: 0,
            resolver_policy: &policy,
            npm_fanout: 4,
            locked_integrities: None,
            tarball_url_install_pkgs: &[],
            v2_workspace_root_pre_resolve: &empty_pre_resolve,
            non_registry_source_deps: &empty_non_reg,
            promoted_workspace_registry_roots: &empty_promoted,
            workspace_member_deps: &[],
        })
        .await
        .expect("incremental attempt must not error");

        assert!(
            matches!(attempt, IncrementalResolutionAttempt::Fallback { .. }),
            "overlapping react@^18.2.0 (locked 18.2.0) + delta react@^18.0.0 (resolved 18.3.1) must fall back to full resolution instead of duplicating react"
        );
    }

    #[tokio::test]
    async fn incremental_add_preserves_optional_peer_mismatch_warning_identical_to_full_resolve() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let make_sri = |seed: &[u8]| {
            lpm_common::integrity::Integrity::from_bytes(
                lpm_common::integrity::HashAlgorithm::Sha512,
                seed,
            )
            .to_string()
        };

        let server = MockServer::start().await;
        let uri = server.uri();

        let host_doc = serde_json::json!({
            "name": "host-lib",
            "dist-tags": { "latest": "2.0.0" },
            "versions": {
                "2.0.0": {
                    "name": "host-lib",
                    "version": "2.0.0",
                    "dist": {
                        "tarball": format!("{uri}/host-lib/-/host-lib-2.0.0.tgz"),
                        "integrity": make_sri(b"host-lib-2.0.0")
                    }
                }
            }
        });
        let plugin_doc = serde_json::json!({
            "name": "opt-peer-plugin",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "opt-peer-plugin",
                    "version": "1.0.0",
                    "peerDependencies": { "host-lib": "^1.0.0" },
                    "peerDependenciesMeta": { "host-lib": { "optional": true } },
                    "dist": {
                        "tarball": format!("{uri}/opt-peer-plugin/-/opt-peer-plugin-1.0.0.tgz"),
                        "integrity": make_sri(b"opt-peer-plugin-1.0.0")
                    }
                }
            }
        });
        let added_doc = serde_json::json!({
            "name": "tiny-leaf",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "tiny-leaf",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": format!("{uri}/tiny-leaf/-/tiny-leaf-1.0.0.tgz"),
                        "integrity": make_sri(b"tiny-leaf-1.0.0")
                    }
                }
            }
        });

        for (pkg_path, doc) in [
            ("/host-lib", &host_doc),
            ("/opt-peer-plugin", &plugin_doc),
            ("/tiny-leaf", &added_doc),
        ] {
            Mock::given(method("GET"))
                .and(path(pkg_path))
                .respond_with(ResponseTemplate::new(200).set_body_json(doc))
                .mount(&server)
                .await;
        }

        let cache_dir = tempfile::tempdir().unwrap();
        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(uri.clone())
                .with_cache_dir(Some(cache_dir.path().to_path_buf())),
        );
        let route_table = RouteTable::new(
            lpm_registry::RouteMode::Direct,
            lpm_registry::NpmrcConfig::default(),
        )
        .unwrap();
        let project_dir = tempfile::tempdir().unwrap();
        let lockfile_path = project_dir.path().join(lpm_lockfile::LOCKFILE_NAME);

        let initial_deps = HashMap::from([
            ("host-lib".to_string(), "2.0.0".to_string()),
            ("opt-peer-plugin".to_string(), "1.0.0".to_string()),
        ]);
        let initial_res = lpm_resolver::resolve_greedy_fused_attempt_roots(
            Arc::clone(&client),
            lpm_resolver::RootDependencies::required(initial_deps.clone()),
            OverrideSet::empty(),
            route_table.clone(),
            4,
            Arc::new(dashmap::DashMap::new()),
            true,
            true,
            lpm_resolver::ResolverPolicy::default(),
            None,
            None,
        )
        .await
        .expect("initial resolve");
        let initial_pkgs = resolved_to_install_packages(
            &initial_res.packages,
            &initial_deps,
            &initial_res.root_aliases,
            &initial_res.root_resolutions,
            &initial_res.ambient_peer_installs,
            &initial_res.cache,
            RegistrySourceContext::new(&route_table, client.as_ref()),
        )
        .unwrap();
        let initial_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: initial_deps
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            ..Default::default()
        };
        let empty_removed = std::collections::BTreeMap::new();
        let empty_linked = HashMap::new();
        let empty_patches = lpm_lockfile::LockfilePatches::default();
        let empty_prov = std::collections::BTreeMap::new();
        let empty_urls = HashMap::new();
        let empty_pins = HashMap::new();
        let empty_repaired = HashMap::new();
        let initial_lockfile = crate::install::lockfile::build_fresh_resolved_lockfile(
            &crate::install::lockfile::OnlineLockfileWritePhaseInput {
                project_dir: project_dir.path(),
                lockfile_path: &lockfile_path,
                used_lockfile: false,
                resolved_with: "greedy-fusion",
                auto_isolated_peer_conflicts: false,
                packages_for_lockfile: &initial_pkgs,
                deps: &initial_deps,
                ambient_peer_installs_for_lockfile: &[],
                removed_peers_for_lockfile: &empty_removed,
                catalog_resolutions: &[],
                dependency_catalog_resolution_count: 0,
                linked_member_versions: &empty_linked,
                override_catalog_resolutions: &[],
                applied_overrides: &[],
                current_lockfile_patches: &empty_patches,
                current_importer_snapshot: &initial_snapshot,
                verified_provenance: &empty_prov,
                frozen_lockfile_active: false,
                fast_path_lockfile: None,
                fresh_urls: &empty_urls,
                proven_pins: &empty_pins,
                repaired_integrities: &empty_repaired,
                unrecordable_tarball_hints: 0,
                obsolete_binary_lockfile: false,
                skip_write_when_unchanged: false,
                json_output: true,
            },
        )
        .unwrap();
        initial_lockfile.write_to_file(&lockfile_path).unwrap();
        record_resolved_manifest_summaries(
            client.as_ref(),
            &route_table,
            &initial_pkgs,
            &initial_res.cache,
        );

        let updated_deps = HashMap::from([
            ("host-lib".to_string(), "2.0.0".to_string()),
            ("opt-peer-plugin".to_string(), "1.0.0".to_string()),
            ("tiny-leaf".to_string(), "1.0.0".to_string()),
        ]);
        let updated_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: updated_deps
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            ..Default::default()
        };
        let mut pkg = lpm_workspace::PackageJson::default();
        for (k, v) in &updated_deps {
            pkg.dependencies.insert(k.clone(), v.clone());
        }
        let locked = super::super::super::locked_versions(
            project_dir.path(),
            &lockfile_path,
            &route_table,
            &client,
        )
        .unwrap();
        let policy = lpm_resolver::ResolverPolicy::default()
            .with_preferred_versions(locked)
            .with_enforced_locked_versions(true);
        let empty_opt_roots = HashSet::new();
        let empty_own_peers = HashMap::new();
        let empty_non_reg = HashMap::new();
        let empty_promoted = HashSet::new();
        let empty_pre_resolve = V2WorkspaceRootPreResolveResult::default();
        let gate_stats = GateStats::default();
        let override_set = OverrideSet::empty();

        let attempt = try_incremental_resolution(IncrementalResolutionInput {
            lockfile_path: &lockfile_path,
            current_importer_snapshot: &updated_snapshot,
            catalog_resolutions: &[],
            dependency_catalog_resolution_count: 0,
            constrained_deps: &updated_deps,
            optional_registry_roots: &empty_opt_roots,
            own_required_registry_peers: &empty_own_peers,
            pkg: &pkg,
            arc_client: &client,
            route_table: &route_table,
            gate_stats: &gate_stats,
            store_v2_handle: None,
            override_set: &override_set,
            overrides_changed: false,
            workspace_root_provider_state_changed: false,
            force: false,
            verify_registry_signatures: false,
            auto_install_peers: true,
            strict_peer_dependencies: false,
            resolver_min_age_secs: 0,
            resolver_policy: &policy,
            npm_fanout: 4,
            locked_integrities: None,
            tarball_url_install_pkgs: &[],
            v2_workspace_root_pre_resolve: &empty_pre_resolve,
            non_registry_source_deps: &empty_non_reg,
            promoted_workspace_registry_roots: &empty_promoted,
            workspace_member_deps: &[],
        })
        .await
        .expect("incremental resolve must not error");

        let IncrementalResolutionAttempt::Hit(inc_outcome) = attempt else {
            panic!("disjoint optional peer mismatch must hit incremental resolution");
        };

        let full_res = lpm_resolver::resolve_greedy_fused_attempt_roots(
            Arc::clone(&client),
            lpm_resolver::RootDependencies::required(updated_deps.clone()),
            OverrideSet::empty(),
            route_table.clone(),
            4,
            Arc::new(dashmap::DashMap::new()),
            true,
            true,
            policy,
            None,
            None,
        )
        .await
        .expect("full resolve");
        let full_warnings = lpm_resolver::check_unmet_peers_with_removed_peers_and_root_package(
            &full_res.packages,
            &full_res.cache,
            &lpm_resolver::CompiledPeerRules::default(),
            &HashSet::new(),
            None,
        );
        assert_eq!(full_warnings.len(), 1);
        assert!(full_warnings[0].optional);
        assert_eq!(full_warnings[0].resolved_version.as_deref(), Some("2.0.0"));

        let mut inc_warnings = inc_outcome.peer_warnings;
        let mut inc_conflicts = Vec::new();
        crate::install::retain_peer_issues_for_packages_with_root(
            &mut inc_warnings,
            &mut inc_conflicts,
            &inc_outcome.packages,
            &inc_outcome.resolver_providers,
            None,
        );
        assert_eq!(
            inc_warnings.len(),
            1,
            "optional peer mismatch warning must survive retain_peer_issues_for_packages_with_root"
        );
        assert!(inc_warnings[0].optional);
        assert_eq!(inc_warnings[0].package, "opt-peer-plugin");
        assert_eq!(inc_warnings[0].peer, "host-lib");
        assert_eq!(inc_warnings[0].resolved_version.as_deref(), Some("2.0.0"));
    }

    #[tokio::test]
    async fn foreign_platform_optional_dep_with_unbound_optional_peer_falls_back_when_cached() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let make_sri = |seed: &[u8]| {
            lpm_common::integrity::Integrity::from_bytes(
                lpm_common::integrity::HashAlgorithm::Sha512,
                seed,
            )
            .to_string()
        };

        let server = MockServer::start().await;
        let uri = server.uri();

        let host_doc = serde_json::json!({
            "name": "host-wrapper",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "host-wrapper",
                    "version": "1.0.0",
                    "optionalDependencies": { "foreign-opt-peer-dep": "1.0.0" },
                    "dist": {
                        "tarball": format!("{uri}/host-wrapper/-/host-wrapper-1.0.0.tgz"),
                        "integrity": make_sri(b"host-wrapper-1.0.0")
                    }
                }
            }
        });
        let foreign_doc = serde_json::json!({
            "name": "foreign-opt-peer-dep",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "foreign-opt-peer-dep",
                    "version": "1.0.0",
                    "os": ["nonexistent-os"],
                    "peerDependencies": { "new-opt-peer-target": "^1.0.0" },
                    "peerDependenciesMeta": { "new-opt-peer-target": { "optional": true } },
                    "dist": {
                        "tarball": format!("{uri}/foreign-opt-peer-dep/-/foreign-opt-peer-dep-1.0.0.tgz"),
                        "integrity": make_sri(b"foreign-opt-peer-dep-1.0.0-cached")
                    }
                }
            }
        });
        let peer_target_doc = serde_json::json!({
            "name": "new-opt-peer-target",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "new-opt-peer-target",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": format!("{uri}/new-opt-peer-target/-/new-opt-peer-target-1.0.0.tgz"),
                        "integrity": make_sri(b"new-opt-peer-target-1.0.0")
                    }
                }
            }
        });

        for (pkg_path, doc) in [
            ("/host-wrapper", &host_doc),
            ("/foreign-opt-peer-dep", &foreign_doc),
            ("/new-opt-peer-target", &peer_target_doc),
        ] {
            Mock::given(method("GET"))
                .and(path(pkg_path))
                .respond_with(ResponseTemplate::new(200).set_body_json(doc))
                .mount(&server)
                .await;
        }

        let seed_cache_dir = tempfile::tempdir().unwrap();
        let seed_client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(uri.clone())
                .with_cache_dir(Some(seed_cache_dir.path().to_path_buf())),
        );
        let route_table = RouteTable::new(
            lpm_registry::RouteMode::Direct,
            lpm_registry::NpmrcConfig::default(),
        )
        .unwrap();
        let project_dir = tempfile::tempdir().unwrap();
        let lockfile_path = project_dir.path().join(lpm_lockfile::LOCKFILE_NAME);

        let initial_deps = HashMap::from([("host-wrapper".to_string(), "1.0.0".to_string())]);
        let initial_res = lpm_resolver::resolve_greedy_fused_attempt_roots(
            Arc::clone(&seed_client),
            lpm_resolver::RootDependencies::required(initial_deps.clone()),
            OverrideSet::empty(),
            route_table.clone(),
            4,
            Arc::new(dashmap::DashMap::new()),
            true,
            true,
            lpm_resolver::ResolverPolicy::default(),
            None,
            None,
        )
        .await
        .expect("initial resolve");
        let initial_pkgs = resolved_to_install_packages(
            &initial_res.packages,
            &initial_deps,
            &initial_res.root_aliases,
            &initial_res.root_resolutions,
            &initial_res.ambient_peer_installs,
            &initial_res.cache,
            RegistrySourceContext::new(&route_table, seed_client.as_ref()),
        )
        .unwrap();
        let foreign_pkg = initial_pkgs
            .iter()
            .find(|p| p.name == "foreign-opt-peer-dep")
            .expect("foreign optional dep must be recorded in lockfile");
        assert!(foreign_pkg.optional);
        assert!(
            foreign_pkg.peers.is_empty() && foreign_pkg.peer_targets.is_empty(),
            "unbound optional peer is absent from lockfile peers"
        );

        let initial_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: initial_deps
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            ..Default::default()
        };
        let empty_removed = std::collections::BTreeMap::new();
        let empty_linked = HashMap::new();
        let empty_patches = lpm_lockfile::LockfilePatches::default();
        let empty_prov = std::collections::BTreeMap::new();
        let empty_urls = HashMap::new();
        let empty_pins = HashMap::new();
        let empty_repaired = HashMap::new();
        let initial_lockfile = crate::install::lockfile::build_fresh_resolved_lockfile(
            &crate::install::lockfile::OnlineLockfileWritePhaseInput {
                project_dir: project_dir.path(),
                lockfile_path: &lockfile_path,
                used_lockfile: false,
                resolved_with: "greedy-fusion",
                auto_isolated_peer_conflicts: false,
                packages_for_lockfile: &initial_pkgs,
                deps: &initial_deps,
                ambient_peer_installs_for_lockfile: &[],
                removed_peers_for_lockfile: &empty_removed,
                catalog_resolutions: &[],
                dependency_catalog_resolution_count: 0,
                linked_member_versions: &empty_linked,
                override_catalog_resolutions: &[],
                applied_overrides: &[],
                current_lockfile_patches: &empty_patches,
                current_importer_snapshot: &initial_snapshot,
                verified_provenance: &empty_prov,
                frozen_lockfile_active: false,
                fast_path_lockfile: None,
                fresh_urls: &empty_urls,
                proven_pins: &empty_pins,
                repaired_integrities: &empty_repaired,
                unrecordable_tarball_hints: 0,
                obsolete_binary_lockfile: false,
                skip_write_when_unchanged: false,
                json_output: true,
            },
        )
        .unwrap();
        initial_lockfile.write_to_file(&lockfile_path).unwrap();
        seed_client.flush_pending_cache_writes().await;

        let updated_deps = HashMap::from([
            ("host-wrapper".to_string(), "1.0.0".to_string()),
            ("new-opt-peer-target".to_string(), "1.0.0".to_string()),
        ]);
        let updated_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: updated_deps
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            ..Default::default()
        };
        let mut pkg = lpm_workspace::PackageJson::default();
        for (k, v) in &updated_deps {
            pkg.dependencies.insert(k.clone(), v.clone());
        }
        let locked = super::super::super::locked_versions(
            project_dir.path(),
            &lockfile_path,
            &route_table,
            &seed_client,
        )
        .unwrap();
        let policy = lpm_resolver::ResolverPolicy::default()
            .with_preferred_versions(locked)
            .with_enforced_locked_versions(true);
        let empty_opt_roots = HashSet::new();
        let empty_own_peers = HashMap::new();
        let empty_non_reg = HashMap::new();
        let empty_promoted = HashSet::new();
        let empty_pre_resolve = V2WorkspaceRootPreResolveResult::default();
        let gate_stats = GateStats::default();
        let override_set = OverrideSet::empty();

        // Warm metadata cache (without in-process summary seeding) checks cached
        // foreign packument peers and bails to full resolution.
        let attempt = try_incremental_resolution(IncrementalResolutionInput {
            lockfile_path: &lockfile_path,
            current_importer_snapshot: &updated_snapshot,
            catalog_resolutions: &[],
            dependency_catalog_resolution_count: 0,
            constrained_deps: &updated_deps,
            optional_registry_roots: &empty_opt_roots,
            own_required_registry_peers: &empty_own_peers,
            pkg: &pkg,
            arc_client: &seed_client,
            route_table: &route_table,
            gate_stats: &gate_stats,
            store_v2_handle: None,
            override_set: &override_set,
            overrides_changed: false,
            workspace_root_provider_state_changed: false,
            force: false,
            verify_registry_signatures: false,
            auto_install_peers: true,
            strict_peer_dependencies: false,
            resolver_min_age_secs: 0,
            resolver_policy: &policy,
            npm_fanout: 4,
            locked_integrities: None,
            tarball_url_install_pkgs: &[],
            v2_workspace_root_pre_resolve: &empty_pre_resolve,
            non_registry_source_deps: &empty_non_reg,
            promoted_workspace_registry_roots: &empty_promoted,
            workspace_member_deps: &[],
        })
        .await
        .expect("incremental resolve must not error");

        assert!(
            matches!(attempt, IncrementalResolutionAttempt::Fallback { .. }),
            "adding a package matching a cached foreign-platform optional dep's unbound optional peer must fall back to full resolve"
        );
    }

    #[tokio::test]
    async fn incremental_add_hits_when_delta_reuses_kept_version_and_introduces_disjoint_coexisting_version()
     {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let make_sri = |seed: &[u8]| {
            lpm_common::integrity::Integrity::from_bytes(
                lpm_common::integrity::HashAlgorithm::Sha512,
                seed,
            )
            .to_string()
        };

        let server = MockServer::start().await;
        let uri = server.uri();

        let ms_doc = serde_json::json!({
            "name": "ms",
            "dist-tags": { "latest": "2.1.3" },
            "versions": {
                "1.0.0": {
                    "name": "ms",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": format!("{uri}/ms/-/ms-1.0.0.tgz"),
                        "integrity": make_sri(b"ms-1.0.0")
                    }
                },
                "2.1.3": {
                    "name": "ms",
                    "version": "2.1.3",
                    "dist": {
                        "tarball": format!("{uri}/ms/-/ms-2.1.3.tgz"),
                        "integrity": make_sri(b"ms-2.1.3")
                    }
                }
            }
        });
        let debug_doc = serde_json::json!({
            "name": "debug",
            "dist-tags": { "latest": "4.4.1" },
            "versions": {
                "4.4.1": {
                    "name": "debug",
                    "version": "4.4.1",
                    "dependencies": { "ms": "^2.1.3" },
                    "dist": {
                        "tarball": format!("{uri}/debug/-/debug-4.4.1.tgz"),
                        "integrity": make_sri(b"debug-4.4.1")
                    }
                }
            }
        });
        let reuser_doc = serde_json::json!({
            "name": "ms-reuser",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "ms-reuser",
                    "version": "1.0.0",
                    "dependencies": { "ms": "^2.1.3" },
                    "dist": {
                        "tarball": format!("{uri}/ms-reuser/-/ms-reuser-1.0.0.tgz"),
                        "integrity": make_sri(b"ms-reuser-1.0.0")
                    }
                }
            }
        });
        let legacy_doc = serde_json::json!({
            "name": "ms-legacy",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "ms-legacy",
                    "version": "1.0.0",
                    "dependencies": { "ms": "^1.0.0" },
                    "dist": {
                        "tarball": format!("{uri}/ms-legacy/-/ms-legacy-1.0.0.tgz"),
                        "integrity": make_sri(b"ms-legacy-1.0.0")
                    }
                }
            }
        });
        let combo_doc = serde_json::json!({
            "name": "ms-combo",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "ms-combo",
                    "version": "1.0.0",
                    "dependencies": {
                        "ms-reuser": "^1.0.0",
                        "ms-legacy": "^1.0.0"
                    },
                    "dist": {
                        "tarball": format!("{uri}/ms-combo/-/ms-combo-1.0.0.tgz"),
                        "integrity": make_sri(b"ms-combo-1.0.0")
                    }
                }
            }
        });

        for (pkg_path, doc) in [
            ("/ms", &ms_doc),
            ("/debug", &debug_doc),
            ("/ms-reuser", &reuser_doc),
            ("/ms-legacy", &legacy_doc),
            ("/ms-combo", &combo_doc),
        ] {
            Mock::given(method("GET"))
                .and(path(pkg_path))
                .respond_with(ResponseTemplate::new(200).set_body_json(doc))
                .mount(&server)
                .await;
        }

        let cache_dir = tempfile::tempdir().unwrap();
        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(uri.clone())
                .with_cache_dir(Some(cache_dir.path().to_path_buf())),
        );
        let route_table = RouteTable::new(
            lpm_registry::RouteMode::Direct,
            lpm_registry::NpmrcConfig::default(),
        )
        .unwrap();
        let project_dir = tempfile::tempdir().unwrap();
        let lockfile_path = project_dir.path().join(lpm_lockfile::LOCKFILE_NAME);

        let initial_deps = HashMap::from([("debug".to_string(), "4.4.1".to_string())]);
        let initial_res = lpm_resolver::resolve_greedy_fused_attempt_roots(
            Arc::clone(&client),
            lpm_resolver::RootDependencies::required(initial_deps.clone()),
            OverrideSet::empty(),
            route_table.clone(),
            4,
            Arc::new(dashmap::DashMap::new()),
            true,
            true,
            lpm_resolver::ResolverPolicy::default(),
            None,
            None,
        )
        .await
        .expect("initial resolve");
        let initial_pkgs = resolved_to_install_packages(
            &initial_res.packages,
            &initial_deps,
            &initial_res.root_aliases,
            &initial_res.root_resolutions,
            &initial_res.ambient_peer_installs,
            &initial_res.cache,
            RegistrySourceContext::new(&route_table, client.as_ref()),
        )
        .unwrap();
        let initial_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: initial_deps
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            ..Default::default()
        };
        let empty_removed = std::collections::BTreeMap::new();
        let empty_linked = HashMap::new();
        let empty_patches = lpm_lockfile::LockfilePatches::default();
        let empty_prov = std::collections::BTreeMap::new();
        let empty_urls = HashMap::new();
        let empty_pins = HashMap::new();
        let empty_repaired = HashMap::new();
        let initial_lockfile = crate::install::lockfile::build_fresh_resolved_lockfile(
            &crate::install::lockfile::OnlineLockfileWritePhaseInput {
                project_dir: project_dir.path(),
                lockfile_path: &lockfile_path,
                used_lockfile: false,
                resolved_with: "greedy-fusion",
                auto_isolated_peer_conflicts: false,
                packages_for_lockfile: &initial_pkgs,
                deps: &initial_deps,
                ambient_peer_installs_for_lockfile: &[],
                removed_peers_for_lockfile: &empty_removed,
                catalog_resolutions: &[],
                dependency_catalog_resolution_count: 0,
                linked_member_versions: &empty_linked,
                override_catalog_resolutions: &[],
                applied_overrides: &[],
                current_lockfile_patches: &empty_patches,
                current_importer_snapshot: &initial_snapshot,
                verified_provenance: &empty_prov,
                frozen_lockfile_active: false,
                fast_path_lockfile: None,
                fresh_urls: &empty_urls,
                proven_pins: &empty_pins,
                repaired_integrities: &empty_repaired,
                unrecordable_tarball_hints: 0,
                obsolete_binary_lockfile: false,
                skip_write_when_unchanged: false,
                json_output: true,
            },
        )
        .unwrap();
        initial_lockfile.write_to_file(&lockfile_path).unwrap();
        record_resolved_manifest_summaries(
            client.as_ref(),
            &route_table,
            &initial_pkgs,
            &initial_res.cache,
        );

        let updated_deps = HashMap::from([
            ("debug".to_string(), "4.4.1".to_string()),
            ("ms-combo".to_string(), "1.0.0".to_string()),
        ]);
        let updated_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: updated_deps
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            ..Default::default()
        };
        let mut pkg = lpm_workspace::PackageJson::default();
        for (k, v) in &updated_deps {
            pkg.dependencies.insert(k.clone(), v.clone());
        }
        let locked = super::super::super::locked_versions(
            project_dir.path(),
            &lockfile_path,
            &route_table,
            &client,
        )
        .unwrap();
        let policy = lpm_resolver::ResolverPolicy::default()
            .with_preferred_versions(locked)
            .with_enforced_locked_versions(true);
        let empty_opt_roots = HashSet::new();
        let empty_own_peers = HashMap::new();
        let empty_non_reg = HashMap::new();
        let empty_promoted = HashSet::new();
        let empty_pre_resolve = V2WorkspaceRootPreResolveResult::default();
        let gate_stats = GateStats::default();
        let override_set = OverrideSet::empty();

        let attempt = try_incremental_resolution(IncrementalResolutionInput {
            lockfile_path: &lockfile_path,
            current_importer_snapshot: &updated_snapshot,
            catalog_resolutions: &[],
            dependency_catalog_resolution_count: 0,
            constrained_deps: &updated_deps,
            optional_registry_roots: &empty_opt_roots,
            own_required_registry_peers: &empty_own_peers,
            pkg: &pkg,
            arc_client: &client,
            route_table: &route_table,
            gate_stats: &gate_stats,
            store_v2_handle: None,
            override_set: &override_set,
            overrides_changed: false,
            workspace_root_provider_state_changed: false,
            force: false,
            verify_registry_signatures: false,
            auto_install_peers: true,
            strict_peer_dependencies: false,
            resolver_min_age_secs: 0,
            resolver_policy: &policy,
            npm_fanout: 4,
            locked_integrities: None,
            tarball_url_install_pkgs: &[],
            v2_workspace_root_pre_resolve: &empty_pre_resolve,
            non_registry_source_deps: &empty_non_reg,
            promoted_workspace_registry_roots: &empty_promoted,
            workspace_member_deps: &[],
        })
        .await
        .expect("incremental resolve must not error");

        let IncrementalResolutionAttempt::Hit(inc_outcome) = attempt else {
            panic!(
                "delta reusing kept ms@2.1.3 while introducing range-disjoint ms@1.0.0 must hit incremental resolution"
            );
        };

        let mut inc_versions: Vec<(String, String)> = inc_outcome
            .packages
            .iter()
            .map(|p| (p.name.clone(), p.version.clone()))
            .collect();
        inc_versions.sort();
        assert_eq!(
            inc_versions,
            vec![
                ("debug".to_string(), "4.4.1".to_string()),
                ("ms".to_string(), "1.0.0".to_string()),
                ("ms".to_string(), "2.1.3".to_string()),
                ("ms-combo".to_string(), "1.0.0".to_string()),
                ("ms-legacy".to_string(), "1.0.0".to_string()),
                ("ms-reuser".to_string(), "1.0.0".to_string()),
            ]
        );
    }

    #[tokio::test]
    async fn coexisting_versions_range_check_bails_when_kept_row_lacks_instance_id() {
        let mut kept_without_id = make_pkg("ms", "2.1.3", "ms-kept", &[], true);
        kept_without_id.instance_id = None;
        let brand_new = make_pkg("ms", "1.0.0", "ms-new", &[], true);
        let coexisting = HashSet::from(["ms".to_string()]);
        let empty_map = HashMap::new();
        let delta_resolve = lpm_resolver::ResolveResult {
            packages: Vec::new(),
            cache: Arc::new(HashMap::new()),
            applied_overrides: Vec::new(),
            override_warnings: Vec::new(),
            root_aliases: HashMap::new(),
            root_resolutions: HashMap::new(),
            ambient_peer_installs: Vec::new(),
            removed_peers: HashSet::new(),
            peer_conflicts: Vec::new(),
            local_override_nodes: HashSet::new(),
            platform_skipped: 0,
            stage_timing: Default::default(),
        };
        let client = Arc::new(RegistryClient::new());
        let route_table = RouteTable::new(
            lpm_registry::RouteMode::Direct,
            lpm_registry::NpmrcConfig::default(),
        )
        .unwrap();
        let disjoint = coexisting_versions_are_range_disjoint(
            &[kept_without_id],
            &[brand_new],
            &coexisting,
            &empty_map,
            &empty_map,
            &delta_resolve,
            &[empty_manifest_summary()],
            None,
            &client,
            &route_table,
        )
        .await;
        assert!(
            !disjoint,
            "coexisting kept package without instance_id must bail to full resolution"
        );
    }

    #[tokio::test]
    async fn incremental_add_bails_when_kept_root_version_satisfies_delta_transitive_edge() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let make_sri = |seed: &[u8]| {
            lpm_common::integrity::Integrity::from_bytes(
                lpm_common::integrity::HashAlgorithm::Sha512,
                seed,
            )
            .to_string()
        };

        let server = MockServer::start().await;
        let uri = server.uri();

        let ms_doc = serde_json::json!({
            "name": "ms",
            "dist-tags": { "latest": "2.1.3" },
            "versions": {
                "1.0.0": {
                    "name": "ms",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": format!("{uri}/ms/-/ms-1.0.0.tgz"),
                        "integrity": make_sri(b"ms-pref-1.0.0")
                    }
                },
                "2.1.0": {
                    "name": "ms",
                    "version": "2.1.0",
                    "dist": {
                        "tarball": format!("{uri}/ms/-/ms-2.1.0.tgz"),
                        "integrity": make_sri(b"ms-pref-2.1.0")
                    }
                },
                "2.1.3": {
                    "name": "ms",
                    "version": "2.1.3",
                    "dist": {
                        "tarball": format!("{uri}/ms/-/ms-2.1.3.tgz"),
                        "integrity": make_sri(b"ms-pref-2.1.3")
                    }
                }
            }
        });
        let debug_doc = serde_json::json!({
            "name": "debug",
            "dist-tags": { "latest": "4.4.1" },
            "versions": {
                "4.4.1": {
                    "name": "debug",
                    "version": "4.4.1",
                    "dependencies": { "ms": "^2.1.3" },
                    "dist": {
                        "tarball": format!("{uri}/debug/-/debug-4.4.1.tgz"),
                        "integrity": make_sri(b"debug-pref-4.4.1")
                    }
                }
            }
        });
        let reuser_doc = serde_json::json!({
            "name": "ms-reuser",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "ms-reuser",
                    "version": "1.0.0",
                    "dependencies": { "ms": "^2.0.0" },
                    "dist": {
                        "tarball": format!("{uri}/ms-reuser/-/ms-reuser-1.0.0.tgz"),
                        "integrity": make_sri(b"ms-reuser-pref-1.0.0")
                    }
                }
            }
        });
        let legacy_doc = serde_json::json!({
            "name": "ms-legacy",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "ms-legacy",
                    "version": "1.0.0",
                    "dependencies": { "ms": "^1.0.0" },
                    "dist": {
                        "tarball": format!("{uri}/ms-legacy/-/ms-legacy-1.0.0.tgz"),
                        "integrity": make_sri(b"ms-legacy-pref-1.0.0")
                    }
                }
            }
        });
        let combo_doc = serde_json::json!({
            "name": "ms-combo",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "ms-combo",
                    "version": "1.0.0",
                    "dependencies": {
                        "ms-reuser": "^1.0.0",
                        "ms-legacy": "^1.0.0"
                    },
                    "dist": {
                        "tarball": format!("{uri}/ms-combo/-/ms-combo-1.0.0.tgz"),
                        "integrity": make_sri(b"ms-combo-pref-1.0.0")
                    }
                }
            }
        });

        for (pkg_path, doc) in [
            ("/ms", &ms_doc),
            ("/debug", &debug_doc),
            ("/ms-reuser", &reuser_doc),
            ("/ms-legacy", &legacy_doc),
            ("/ms-combo", &combo_doc),
        ] {
            Mock::given(method("GET"))
                .and(path(pkg_path))
                .respond_with(ResponseTemplate::new(200).set_body_json(doc))
                .mount(&server)
                .await;
        }

        let cache_dir = tempfile::tempdir().unwrap();
        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(uri.clone())
                .with_cache_dir(Some(cache_dir.path().to_path_buf())),
        );
        let route_table = RouteTable::new(
            lpm_registry::RouteMode::Direct,
            lpm_registry::NpmrcConfig::default(),
        )
        .unwrap();
        let project_dir = tempfile::tempdir().unwrap();
        let lockfile_path = project_dir.path().join(lpm_lockfile::LOCKFILE_NAME);

        // Lock kept root `ms: 2.1.0` alongside `debug@4.4.1 -> ms@2.1.3`.
        let initial_deps = HashMap::from([
            ("ms".to_string(), "2.1.0".to_string()),
            ("debug".to_string(), "4.4.1".to_string()),
        ]);
        let initial_res = lpm_resolver::resolve_greedy_fused_attempt_roots(
            Arc::clone(&client),
            lpm_resolver::RootDependencies::required(initial_deps.clone()),
            OverrideSet::empty(),
            route_table.clone(),
            4,
            Arc::new(dashmap::DashMap::new()),
            true,
            true,
            lpm_resolver::ResolverPolicy::default(),
            None,
            None,
        )
        .await
        .expect("initial resolve");
        let initial_pkgs = resolved_to_install_packages(
            &initial_res.packages,
            &initial_deps,
            &initial_res.root_aliases,
            &initial_res.root_resolutions,
            &initial_res.ambient_peer_installs,
            &initial_res.cache,
            RegistrySourceContext::new(&route_table, client.as_ref()),
        )
        .unwrap();
        let initial_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: initial_deps
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            ..Default::default()
        };
        let empty_removed = std::collections::BTreeMap::new();
        let empty_linked = HashMap::new();
        let empty_patches = lpm_lockfile::LockfilePatches::default();
        let empty_prov = std::collections::BTreeMap::new();
        let empty_urls = HashMap::new();
        let empty_pins = HashMap::new();
        let empty_repaired = HashMap::new();
        let initial_lockfile = crate::install::lockfile::build_fresh_resolved_lockfile(
            &crate::install::lockfile::OnlineLockfileWritePhaseInput {
                project_dir: project_dir.path(),
                lockfile_path: &lockfile_path,
                used_lockfile: false,
                resolved_with: "greedy-fusion",
                auto_isolated_peer_conflicts: false,
                packages_for_lockfile: &initial_pkgs,
                deps: &initial_deps,
                ambient_peer_installs_for_lockfile: &[],
                removed_peers_for_lockfile: &empty_removed,
                catalog_resolutions: &[],
                dependency_catalog_resolution_count: 0,
                linked_member_versions: &empty_linked,
                override_catalog_resolutions: &[],
                applied_overrides: &[],
                current_lockfile_patches: &empty_patches,
                current_importer_snapshot: &initial_snapshot,
                verified_provenance: &empty_prov,
                frozen_lockfile_active: false,
                fast_path_lockfile: None,
                fresh_urls: &empty_urls,
                proven_pins: &empty_pins,
                repaired_integrities: &empty_repaired,
                unrecordable_tarball_hints: 0,
                obsolete_binary_lockfile: false,
                skip_write_when_unchanged: false,
                json_output: true,
            },
        )
        .unwrap();
        initial_lockfile.write_to_file(&lockfile_path).unwrap();
        record_resolved_manifest_summaries(
            client.as_ref(),
            &route_table,
            &initial_pkgs,
            &initial_res.cache,
        );

        let locked = super::super::super::locked_versions(
            project_dir.path(),
            &lockfile_path,
            &route_table,
            &client,
        )
        .unwrap();
        let policy = lpm_resolver::ResolverPolicy::default()
            .with_preferred_versions(locked)
            .with_enforced_locked_versions(true);
        let empty_opt_roots = HashSet::new();
        let empty_own_peers = HashMap::new();
        let empty_non_reg = HashMap::new();
        let empty_promoted = HashSet::new();
        let empty_pre_resolve = V2WorkspaceRootPreResolveResult::default();
        let gate_stats = GateStats::default();
        let override_set = OverrideSet::empty();

        // Both cases — (a) with coexisting `ms-legacy` (`ms@1.0.0`) and (b) plain reuse
        // without `ms-legacy` (`coexisting_names` empty) — must bail to full resolution
        // because full resolution binds `ms-reuser -> ms@2.1.0` (the kept root).
        for added_pkg in ["ms-combo", "ms-reuser"] {
            let updated_deps = HashMap::from([
                ("ms".to_string(), "2.1.0".to_string()),
                ("debug".to_string(), "4.4.1".to_string()),
                (added_pkg.to_string(), "1.0.0".to_string()),
            ]);
            let updated_snapshot = lpm_lockfile::ImporterSnapshot {
                auto_install_peers: Some(true),
                dependencies: updated_deps
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                ..Default::default()
            };
            let mut pkg = lpm_workspace::PackageJson::default();
            for (k, v) in &updated_deps {
                pkg.dependencies.insert(k.clone(), v.clone());
            }

            let full_res = lpm_resolver::resolve_greedy_fused_attempt_roots(
                Arc::clone(&client),
                lpm_resolver::RootDependencies::required(updated_deps.clone()),
                OverrideSet::empty(),
                route_table.clone(),
                4,
                Arc::new(dashmap::DashMap::new()),
                true,
                true,
                policy.clone(),
                None,
                None,
            )
            .await
            .expect("full resolve");
            let full_by_id: HashMap<_, _> = full_res
                .packages
                .iter()
                .map(|p| (p.resolution_id, p.version.to_string()))
                .collect();
            let full_reuser = full_res
                .packages
                .iter()
                .find(|p| p.package.canonical_name() == "ms-reuser")
                .expect("full resolution contains ms-reuser");
            let full_reuser_ms_ver = full_by_id
                .get(full_reuser.dependency_targets.get("ms").unwrap())
                .unwrap();
            assert_eq!(
                full_reuser_ms_ver, "2.1.0",
                "full resolution must prefer kept root ms@2.1.0 for ms-reuser when adding {added_pkg}"
            );

            let attempt = try_incremental_resolution(IncrementalResolutionInput {
                lockfile_path: &lockfile_path,
                current_importer_snapshot: &updated_snapshot,
                catalog_resolutions: &[],
                dependency_catalog_resolution_count: 0,
                constrained_deps: &updated_deps,
                optional_registry_roots: &empty_opt_roots,
                own_required_registry_peers: &empty_own_peers,
                pkg: &pkg,
                arc_client: &client,
                route_table: &route_table,
                gate_stats: &gate_stats,
                store_v2_handle: None,
                override_set: &override_set,
                overrides_changed: false,
                workspace_root_provider_state_changed: false,
                force: false,
                verify_registry_signatures: false,
                auto_install_peers: true,
                strict_peer_dependencies: false,
                resolver_min_age_secs: 0,
                resolver_policy: &policy,
                npm_fanout: 4,
                locked_integrities: None,
                tarball_url_install_pkgs: &[],
                v2_workspace_root_pre_resolve: &empty_pre_resolve,
                non_registry_source_deps: &empty_non_reg,
                promoted_workspace_registry_roots: &empty_promoted,
                workspace_member_deps: &[],
            })
            .await
            .expect("incremental resolve must not error");

            assert!(
                matches!(attempt, IncrementalResolutionAttempt::Fallback { .. }),
                "adding {added_pkg} must bail to full resolution so ms-reuser binds to kept root ms@2.1.0 instead of non-root ms@2.1.3"
            );
        }
    }

    #[tokio::test]
    async fn kept_parent_range_probe_prefers_cached_registry_metadata_over_store_manifest() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let make_sri = |seed: &[u8]| {
            lpm_common::integrity::Integrity::from_bytes(
                lpm_common::integrity::HashAlgorithm::Sha512,
                seed,
            )
            .to_string()
        };

        let server = MockServer::start().await;
        let uri = server.uri();

        let ms_doc = serde_json::json!({
            "name": "ms",
            "dist-tags": { "latest": "2.1.3" },
            "versions": {
                "1.0.0": {
                    "name": "ms",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": format!("{uri}/ms/-/ms-1.0.0.tgz"),
                        "integrity": make_sri(b"ms-diverge-1.0.0")
                    }
                },
                "2.1.3": {
                    "name": "ms",
                    "version": "2.1.3",
                    "dist": {
                        "tarball": format!("{uri}/ms/-/ms-2.1.3.tgz"),
                        "integrity": make_sri(b"ms-diverge-2.1.3")
                    }
                }
            }
        });
        // Cached registry packument declares wide `"ms": "*"` while the unpacked
        // store package.json below declares narrow `"ms": "^2.1.3"`.
        let debug_sri = make_sri(b"debug-diverge-4.4.1");
        let debug_doc = serde_json::json!({
            "name": "debug",
            "dist-tags": { "latest": "4.4.1" },
            "versions": {
                "4.4.1": {
                    "name": "debug",
                    "version": "4.4.1",
                    "dependencies": { "ms": "*" },
                    "dist": {
                        "tarball": format!("{uri}/debug/-/debug-4.4.1.tgz"),
                        "integrity": debug_sri
                    }
                }
            }
        });
        let legacy_doc = serde_json::json!({
            "name": "ms-legacy",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "ms-legacy",
                    "version": "1.0.0",
                    "dependencies": { "ms": "^1.0.0" },
                    "dist": {
                        "tarball": format!("{uri}/ms-legacy/-/ms-legacy-1.0.0.tgz"),
                        "integrity": make_sri(b"ms-legacy-diverge-1.0.0")
                    }
                }
            }
        });

        for (pkg_path, doc) in [
            ("/ms", &ms_doc),
            ("/debug", &debug_doc),
            ("/ms-legacy", &legacy_doc),
        ] {
            Mock::given(method("GET"))
                .and(path(pkg_path))
                .respond_with(ResponseTemplate::new(200).set_body_json(doc))
                .mount(&server)
                .await;
        }

        let cache_dir = tempfile::tempdir().unwrap();
        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(uri.clone())
                .with_cache_dir(Some(cache_dir.path().to_path_buf())),
        );
        let route_table = RouteTable::new(
            lpm_registry::RouteMode::Direct,
            lpm_registry::NpmrcConfig::default(),
        )
        .unwrap();
        let project_dir = tempfile::tempdir().unwrap();
        let lockfile_path = project_dir.path().join(lpm_lockfile::LOCKFILE_NAME);

        let initial_deps = HashMap::from([("debug".to_string(), "4.4.1".to_string())]);
        let initial_res = lpm_resolver::resolve_greedy_fused_attempt_roots(
            Arc::clone(&client),
            lpm_resolver::RootDependencies::required(initial_deps.clone()),
            OverrideSet::empty(),
            route_table.clone(),
            4,
            Arc::new(dashmap::DashMap::new()),
            true,
            true,
            lpm_resolver::ResolverPolicy::default(),
            None,
            None,
        )
        .await
        .expect("initial resolve");
        let initial_pkgs = resolved_to_install_packages(
            &initial_res.packages,
            &initial_deps,
            &initial_res.root_aliases,
            &initial_res.root_resolutions,
            &initial_res.ambient_peer_installs,
            &initial_res.cache,
            RegistrySourceContext::new(&route_table, client.as_ref()),
        )
        .unwrap();
        let initial_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: initial_deps
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            ..Default::default()
        };
        let empty_removed = std::collections::BTreeMap::new();
        let empty_linked = HashMap::new();
        let empty_patches = lpm_lockfile::LockfilePatches::default();
        let empty_prov = std::collections::BTreeMap::new();
        let empty_urls = HashMap::new();
        let empty_pins = HashMap::new();
        let empty_repaired = HashMap::new();
        let initial_lockfile = crate::install::lockfile::build_fresh_resolved_lockfile(
            &crate::install::lockfile::OnlineLockfileWritePhaseInput {
                project_dir: project_dir.path(),
                lockfile_path: &lockfile_path,
                used_lockfile: false,
                resolved_with: "greedy-fusion",
                auto_isolated_peer_conflicts: false,
                packages_for_lockfile: &initial_pkgs,
                deps: &initial_deps,
                ambient_peer_installs_for_lockfile: &[],
                removed_peers_for_lockfile: &empty_removed,
                catalog_resolutions: &[],
                dependency_catalog_resolution_count: 0,
                linked_member_versions: &empty_linked,
                override_catalog_resolutions: &[],
                applied_overrides: &[],
                current_lockfile_patches: &empty_patches,
                current_importer_snapshot: &initial_snapshot,
                verified_provenance: &empty_prov,
                frozen_lockfile_active: false,
                fast_path_lockfile: None,
                fresh_urls: &empty_urls,
                proven_pins: &empty_pins,
                repaired_integrities: &empty_repaired,
                unrecordable_tarball_hints: 0,
                obsolete_binary_lockfile: false,
                skip_write_when_unchanged: false,
                json_output: true,
            },
        )
        .unwrap();
        initial_lockfile.write_to_file(&lockfile_path).unwrap();
        record_resolved_manifest_summaries(
            client.as_ref(),
            &route_table,
            &initial_pkgs,
            &initial_res.cache,
        );
        client.flush_pending_cache_writes().await;

        // Populate a real store_v2 object for debug@4.4.1 whose unpacked package.json
        // declares a narrower `"ms": "^2.1.3"` range than cached registry metadata (`"*"`).
        let lpm_home = tempfile::tempdir().unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(lpm_home.path());
        let store_v2 = Arc::new(lpm_store::v2::Store::from_lpm_root(&lpm_root));
        let debug_obj_dir = store_v2.resolved_object_dir(&debug_sri).unwrap();
        std::fs::create_dir_all(&debug_obj_dir).unwrap();
        std::fs::write(
            debug_obj_dir.join("package.json"),
            r#"{"name":"debug","version":"4.4.1","dependencies":{"ms":"^2.1.3"}}"#,
        )
        .unwrap();

        let updated_deps = HashMap::from([
            ("debug".to_string(), "4.4.1".to_string()),
            ("ms-legacy".to_string(), "1.0.0".to_string()),
        ]);
        let updated_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: updated_deps
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            ..Default::default()
        };
        let mut pkg = lpm_workspace::PackageJson::default();
        for (k, v) in &updated_deps {
            pkg.dependencies.insert(k.clone(), v.clone());
        }
        let locked = super::super::super::locked_versions(
            project_dir.path(),
            &lockfile_path,
            &route_table,
            &client,
        )
        .unwrap();
        let policy = lpm_resolver::ResolverPolicy::default()
            .with_preferred_versions(locked)
            .with_enforced_locked_versions(true);
        let empty_opt_roots = HashSet::new();
        let empty_own_peers = HashMap::new();
        let empty_non_reg = HashMap::new();
        let empty_promoted = HashSet::new();
        let empty_pre_resolve = V2WorkspaceRootPreResolveResult::default();
        let gate_stats = GateStats::default();
        let override_set = OverrideSet::empty();

        let attempt = try_incremental_resolution(IncrementalResolutionInput {
            lockfile_path: &lockfile_path,
            current_importer_snapshot: &updated_snapshot,
            catalog_resolutions: &[],
            dependency_catalog_resolution_count: 0,
            constrained_deps: &updated_deps,
            optional_registry_roots: &empty_opt_roots,
            own_required_registry_peers: &empty_own_peers,
            pkg: &pkg,
            arc_client: &client,
            route_table: &route_table,
            gate_stats: &gate_stats,
            store_v2_handle: Some(&store_v2),
            override_set: &override_set,
            overrides_changed: false,
            workspace_root_provider_state_changed: false,
            force: false,
            verify_registry_signatures: false,
            auto_install_peers: true,
            strict_peer_dependencies: false,
            resolver_min_age_secs: 0,
            resolver_policy: &policy,
            npm_fanout: 4,
            locked_integrities: None,
            tarball_url_install_pkgs: &[],
            v2_workspace_root_pre_resolve: &empty_pre_resolve,
            non_registry_source_deps: &empty_non_reg,
            promoted_workspace_registry_roots: &empty_promoted,
            workspace_member_deps: &[],
        })
        .await
        .expect("incremental resolve must not error");

        assert!(
            matches!(attempt, IncrementalResolutionAttempt::Fallback { .. }),
            "kept-parent range probing must prefer cached registry metadata (`ms: \"*\"`) over narrower store package.json (`ms: \"^2.1.3\"`) and fall back to full resolution"
        );
    }

    #[tokio::test]
    async fn incremental_add_bails_when_added_root_promotes_kept_version_with_other_kept_versions()
    {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let make_sri = |seed: &[u8]| {
            lpm_common::integrity::Integrity::from_bytes(
                lpm_common::integrity::HashAlgorithm::Sha512,
                seed,
            )
            .to_string()
        };

        let server = MockServer::start().await;
        let uri = server.uri();

        let ms_doc = serde_json::json!({
            "name": "ms",
            "dist-tags": { "latest": "2.1.3" },
            "versions": {
                "2.1.0": {
                    "name": "ms",
                    "version": "2.1.0",
                    "dist": {
                        "tarball": format!("{uri}/ms/-/ms-2.1.0.tgz"),
                        "integrity": make_sri(b"ms-promote-2.1.0")
                    }
                },
                "2.1.3": {
                    "name": "ms",
                    "version": "2.1.3",
                    "dist": {
                        "tarball": format!("{uri}/ms/-/ms-2.1.3.tgz"),
                        "integrity": make_sri(b"ms-promote-2.1.3")
                    }
                }
            }
        });
        let pa_doc = serde_json::json!({
            "name": "pa",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "pa",
                    "version": "1.0.0",
                    "dependencies": { "ms": "^2.0.0" },
                    "dist": {
                        "tarball": format!("{uri}/pa/-/pa-1.0.0.tgz"),
                        "integrity": make_sri(b"pa-promote-1.0.0")
                    }
                }
            }
        });
        let pb_doc = serde_json::json!({
            "name": "pb",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "pb",
                    "version": "1.0.0",
                    "dependencies": { "ms": "2.1.0" },
                    "dist": {
                        "tarball": format!("{uri}/pb/-/pb-1.0.0.tgz"),
                        "integrity": make_sri(b"pb-promote-1.0.0")
                    }
                }
            }
        });
        for (pkg_path, doc) in [("/ms", &ms_doc), ("/pa", &pa_doc), ("/pb", &pb_doc)] {
            Mock::given(method("GET"))
                .and(path(pkg_path))
                .respond_with(ResponseTemplate::new(200).set_body_json(doc))
                .mount(&server)
                .await;
        }

        let cache_dir = tempfile::tempdir().unwrap();
        let client = Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(uri.clone())
                .with_cache_dir(Some(cache_dir.path().to_path_buf())),
        );
        let route_table = RouteTable::new(
            lpm_registry::RouteMode::Direct,
            lpm_registry::NpmrcConfig::default(),
        )
        .unwrap();
        let project_dir = tempfile::tempdir().unwrap();
        let lockfile_path = project_dir.path().join(lpm_lockfile::LOCKFILE_NAME);

        // Initial graph: pa -> ms@2.1.3 (^2.0.0), pb -> ms@2.1.0 (2.1.0); neither ms version is direct.
        let initial_deps = HashMap::from([
            ("pa".to_string(), "1.0.0".to_string()),
            ("pb".to_string(), "1.0.0".to_string()),
        ]);
        let initial_res = lpm_resolver::resolve_greedy_fused_attempt_roots(
            Arc::clone(&client),
            lpm_resolver::RootDependencies::required(initial_deps.clone()),
            OverrideSet::empty(),
            route_table.clone(),
            4,
            Arc::new(dashmap::DashMap::new()),
            true,
            true,
            lpm_resolver::ResolverPolicy::default(),
            None,
            None,
        )
        .await
        .expect("initial resolve");
        let initial_pkgs = resolved_to_install_packages(
            &initial_res.packages,
            &initial_deps,
            &initial_res.root_aliases,
            &initial_res.root_resolutions,
            &initial_res.ambient_peer_installs,
            &initial_res.cache,
            RegistrySourceContext::new(&route_table, client.as_ref()),
        )
        .unwrap();
        assert_eq!(
            initial_pkgs.iter().filter(|p| p.name == "ms").count(),
            2,
            "initial graph must hold both ms@2.1.0 and ms@2.1.3 as non-root packages"
        );
        let initial_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: initial_deps
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            ..Default::default()
        };
        let empty_removed = std::collections::BTreeMap::new();
        let empty_linked = HashMap::new();
        let empty_patches = lpm_lockfile::LockfilePatches::default();
        let empty_prov = std::collections::BTreeMap::new();
        let empty_urls = HashMap::new();
        let empty_pins = HashMap::new();
        let empty_repaired = HashMap::new();
        let initial_lockfile = crate::install::lockfile::build_fresh_resolved_lockfile(
            &crate::install::lockfile::OnlineLockfileWritePhaseInput {
                project_dir: project_dir.path(),
                lockfile_path: &lockfile_path,
                used_lockfile: false,
                resolved_with: "greedy-fusion",
                auto_isolated_peer_conflicts: false,
                packages_for_lockfile: &initial_pkgs,
                deps: &initial_deps,
                ambient_peer_installs_for_lockfile: &[],
                removed_peers_for_lockfile: &empty_removed,
                catalog_resolutions: &[],
                dependency_catalog_resolution_count: 0,
                linked_member_versions: &empty_linked,
                override_catalog_resolutions: &[],
                applied_overrides: &[],
                current_lockfile_patches: &empty_patches,
                current_importer_snapshot: &initial_snapshot,
                verified_provenance: &empty_prov,
                frozen_lockfile_active: false,
                fast_path_lockfile: None,
                fresh_urls: &empty_urls,
                proven_pins: &empty_pins,
                repaired_integrities: &empty_repaired,
                unrecordable_tarball_hints: 0,
                obsolete_binary_lockfile: false,
                skip_write_when_unchanged: false,
                json_output: true,
            },
        )
        .unwrap();
        initial_lockfile.write_to_file(&lockfile_path).unwrap();
        record_resolved_manifest_summaries(
            client.as_ref(),
            &route_table,
            &initial_pkgs,
            &initial_res.cache,
        );
        client.flush_pending_cache_writes().await;

        // Adding root `ms: 2.1.0` without `ms` pinned collapses full resolution to a single ms@2.1.0.
        let updated_deps = HashMap::from([
            ("pa".to_string(), "1.0.0".to_string()),
            ("pb".to_string(), "1.0.0".to_string()),
            ("ms".to_string(), "2.1.0".to_string()),
        ]);
        let full_res = lpm_resolver::resolve_greedy_fused_attempt_roots(
            Arc::clone(&client),
            lpm_resolver::RootDependencies::required(updated_deps.clone()),
            OverrideSet::empty(),
            route_table.clone(),
            4,
            Arc::new(dashmap::DashMap::new()),
            true,
            true,
            lpm_resolver::ResolverPolicy::default(),
            None,
            None,
        )
        .await
        .expect("full resolve");
        let full_ms_versions: Vec<String> = full_res
            .packages
            .iter()
            .filter(|p| p.package.canonical_name() == "ms")
            .map(|p| p.version.to_string())
            .collect();
        assert_eq!(full_ms_versions, vec!["2.1.0".to_string()]);

        let updated_snapshot = lpm_lockfile::ImporterSnapshot {
            auto_install_peers: Some(true),
            dependencies: updated_deps
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            ..Default::default()
        };
        let mut pkg = lpm_workspace::PackageJson::default();
        for (k, v) in &updated_deps {
            pkg.dependencies.insert(k.clone(), v.clone());
        }
        let policy = lpm_resolver::ResolverPolicy::default();
        let empty_opt_roots = HashSet::new();
        let empty_own_peers = HashMap::new();
        let empty_non_reg = HashMap::new();
        let empty_promoted = HashSet::new();
        let empty_pre_resolve = V2WorkspaceRootPreResolveResult::default();
        let gate_stats = GateStats::default();
        let override_set = OverrideSet::empty();

        let attempt = try_incremental_resolution(IncrementalResolutionInput {
            lockfile_path: &lockfile_path,
            current_importer_snapshot: &updated_snapshot,
            catalog_resolutions: &[],
            dependency_catalog_resolution_count: 0,
            constrained_deps: &updated_deps,
            optional_registry_roots: &empty_opt_roots,
            own_required_registry_peers: &empty_own_peers,
            pkg: &pkg,
            arc_client: &client,
            route_table: &route_table,
            gate_stats: &gate_stats,
            store_v2_handle: None,
            override_set: &override_set,
            overrides_changed: false,
            workspace_root_provider_state_changed: false,
            force: false,
            verify_registry_signatures: false,
            auto_install_peers: true,
            strict_peer_dependencies: false,
            resolver_min_age_secs: 0,
            resolver_policy: &policy,
            npm_fanout: 4,
            locked_integrities: None,
            tarball_url_install_pkgs: &[],
            v2_workspace_root_pre_resolve: &empty_pre_resolve,
            non_registry_source_deps: &empty_non_reg,
            promoted_workspace_registry_roots: &empty_promoted,
            workspace_member_deps: &[],
        })
        .await
        .expect("incremental resolve must not error");

        assert!(
            matches!(attempt, IncrementalResolutionAttempt::Fallback { .. }),
            "promoting a kept non-root version (`ms@2.1.0`) to a direct root while `ms@2.1.3` is also kept must fall back so full resolution can rebind `pa -> ms@2.1.0`"
        );
    }
}
