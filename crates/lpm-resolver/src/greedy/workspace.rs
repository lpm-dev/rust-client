use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use lpm_common::ResolutionNodeId;
use lpm_registry::{RegistryClient, RouteTable};

use super::version::{VersionPick, find_best_version_with_policy};
use super::{
    SharedMetadataConcurrency,
    resolve_greedy_fused_with_cache_options_policy_and_selected_events_roots,
};
use crate::npm_version::NpmVersion;
use crate::overrides::{OverrideHit, OverrideSet};
use crate::package::{CanonicalKey, ResolverPackage};
use crate::policy::ResolverPolicy;
use crate::provider::{
    CachedPackageInfo, SharedCache, select_override_target, version_allowed_by_policy,
};
use crate::ranges::NpmRange;
use crate::resolve::{
    ResolveError, ResolveResult, ResolvedPackage, RootDependencies, RootResolution, WorkspaceSpecs,
};
use crate::specifier::Specifier;

const MAX_AMBIENT_PEER_EXPANSION_PASSES: usize = 4;

pub enum WorkspaceResolveOutcome {
    Projected {
        results: Vec<Option<ResolveResult>>,
        timing: crate::resolve::WorkspaceUnionStageTiming,
    },
    RequiresIsolatedResolution,
}

struct RootSlot {
    synthetic: String,
    local: String,
    target: String,
    optional: bool,
    alias: bool,
    /// The importer's own manifest declares it, rather than resolving it for
    /// a workspace dependency.
    declared: bool,
}

struct UnionRoots {
    dependencies: RootDependencies,
    slots: Vec<Option<Vec<RootSlot>>>,
    eligible_importer_count: usize,
    root_specifier_isolated_count: usize,
}

type PeerRequirement = (usize, String, NpmRange, bool);

#[allow(clippy::too_many_arguments)]
pub fn resolve_greedy_fused_workspace_with_cache_options_and_policy(
    client: Arc<RegistryClient>,
    roots: Vec<RootDependencies>,
    overrides: OverrideSet,
    route_table: RouteTable,
    npm_fanout: usize,
    shared_cache: SharedCache,
    auto_install_peers: bool,
    include_optional_dependencies: bool,
    policies: Vec<ResolverPolicy>,
    shared_fact_cache: Option<SharedCache>,
    shared_metadata_concurrency: Option<SharedMetadataConcurrency>,
) -> lpm_common::BoxFuture<'static, Result<WorkspaceResolveOutcome, ResolveError>> {
    Box::pin(async move {
        resolve_greedy_fused_workspace_with_cache_options_policy_and_selected_events(
            client,
            roots,
            overrides,
            route_table,
            npm_fanout,
            shared_cache,
            auto_install_peers,
            include_optional_dependencies,
            policies,
            None,
            shared_fact_cache,
            shared_metadata_concurrency,
        )
        .await
    })
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_greedy_fused_workspace_with_cache_options_policy_and_selected_events(
    client: Arc<RegistryClient>,
    roots: Vec<RootDependencies>,
    overrides: OverrideSet,
    route_table: RouteTable,
    npm_fanout: usize,
    shared_cache: SharedCache,
    auto_install_peers: bool,
    include_optional_dependencies: bool,
    policies: Vec<ResolverPolicy>,
    selected_package_tx: Option<tokio::sync::mpsc::Sender<crate::resolve::SelectedPackageEvent>>,
    shared_fact_cache: Option<SharedCache>,
    shared_metadata_concurrency: Option<SharedMetadataConcurrency>,
) -> lpm_common::BoxFuture<'static, Result<WorkspaceResolveOutcome, ResolveError>> {
    Box::pin(async move {
        if roots.len() != policies.len() {
            return Err(ResolveError::Internal(format!(
                "workspace union received {} roots but {} policies",
                roots.len(),
                policies.len()
            )));
        }
        let has_promoted_path_overrides = !overrides.split_targets().is_empty()
            && roots.iter().any(|r| !r.promoted_source_parents.is_empty());
        let has_non_highest_resolution_mode = policies
            .iter()
            .any(|p| p.resolution_mode() != crate::policy::ResolutionMode::Highest);
        if overrides.has_removals()
            || overrides.has_aliases()
            || overrides.has_parent_ranges()
            || has_promoted_path_overrides
            || has_non_highest_resolution_mode
        {
            let reason = if overrides.has_removals() {
                "override-removals"
            } else if overrides.has_aliases() {
                "override-aliases"
            } else if overrides.has_parent_ranges() {
                "override-parent-ranges"
            } else if has_non_highest_resolution_mode {
                "resolution-mode"
            } else {
                "promoted-source-parents"
            };
            tracing::debug!(
                importers = roots.len(),
                reason,
                "workspace union resolution retained isolated importer fallbacks"
            );
            return Ok(WorkspaceResolveOutcome::RequiresIsolatedResolution);
        }
        let Some(first_policy) = policies.first() else {
            tracing::debug!(
                reason = "empty-union-group",
                "workspace union resolution retained isolated importer fallbacks"
            );
            return Ok(WorkspaceResolveOutcome::RequiresIsolatedResolution);
        };
        let group_key = first_policy.workspace_resolution_key();
        if policies
            .iter()
            .any(|policy| policy.workspace_resolution_key() != group_key)
        {
            tracing::debug!(
                importers = policies.len(),
                reason = "policy-key-mismatch",
                "workspace union resolution retained isolated importer fallbacks"
            );
            return Ok(WorkspaceResolveOutcome::RequiresIsolatedResolution);
        }
        let UnionRoots {
            mut dependencies,
            slots,
            eligible_importer_count,
            root_specifier_isolated_count,
        } = union_root_dependencies(&roots)?;
        if eligible_importer_count < 2 {
            tracing::debug!(
                importers = roots.len(),
                eligible_importers = eligible_importer_count,
                reason = "fewer-than-two-eligible-importers",
                "workspace union resolution retained isolated importer fallbacks"
            );
            return Ok(WorkspaceResolveOutcome::Projected {
                results: (0..roots.len()).map(|_| None).collect(),
                timing: crate::resolve::WorkspaceUnionStageTiming {
                    importer_count: usize_to_u64_saturating(roots.len()),
                    eligible_importer_count: usize_to_u64_saturating(eligible_importer_count),
                    isolated_importer_count: usize_to_u64_saturating(roots.len()),
                    root_specifier_isolated_count: usize_to_u64_saturating(
                        root_specifier_isolated_count,
                    ),
                    ..Default::default()
                },
            });
        };
        let union_policy = union_policy(first_policy, &policies, &slots);
        let mut supplemental_peers = HashSet::new();
        let mut retained_projections: Vec<Option<ResolveResult>> =
            (0..roots.len()).map(|_| None).collect();
        let mut expansion_pass = 0usize;
        let workspace_specs = dependencies.workspace_specs.clone();
        let history_source = PeerHistorySource {
            client: Arc::clone(&client),
            route_table: route_table.clone(),
            shared_cache: Arc::clone(&shared_cache),
            shared_fact_cache: shared_fact_cache.as_ref().map(Arc::clone),
            extension_overlay: Arc::new(crate::package_extensions::ExtendedManifestOverlay::new(
                union_policy.package_extensions().cloned(),
            )),
            policy: union_policy.clone(),
            concurrency: npm_fanout.clamp(1, 16),
        };
        let mut histories = PeerHistories::default();
        loop {
            let mut union =
                resolve_greedy_fused_with_cache_options_policy_and_selected_events_roots(
                    Arc::clone(&client),
                    dependencies.clone(),
                    overrides.clone(),
                    route_table.clone(),
                    npm_fanout,
                    None,
                    Arc::clone(&shared_cache),
                    auto_install_peers,
                    include_optional_dependencies,
                    union_policy.clone(),
                    selected_package_tx.clone(),
                    shared_fact_cache.as_ref().map(Arc::clone),
                    shared_metadata_concurrency.clone(),
                )
                .await
                .map_err(|error| naming_member_dependencies(error, &slots))?;
            reconcile_union_versions(&mut union, &dependencies, &overrides, &union_policy);
            let indexes = UnionIndexes::new(&union, &slots);
            let mut parsed_peers_cache: Vec<Option<Vec<ParsedUnionPeer>>> =
                (0..union.packages.len()).map(|_| None).collect();
            let mut pass = project_hydrating_peer_histories(
                &union,
                &indexes,
                &mut parsed_peers_cache,
                &slots,
                &roots,
                &overrides,
                auto_install_peers,
                &policies,
                workspace_specs.as_deref(),
                &mut retained_projections,
                false,
                &history_source,
                &mut histories,
            )
            .await?;
            let mut full_reprojected = false;
            if pass.missing_ambient_peers.is_empty() {
                if expansion_pass > 0 {
                    // Earlier passes may have projected importers before later ambient-peer
                    // roots changed root-preferred selections; re-project retained importers
                    // against the converged union so every graph matches a fresh projection.
                    pass = project_hydrating_peer_histories(
                        &union,
                        &indexes,
                        &mut parsed_peers_cache,
                        &slots,
                        &roots,
                        &overrides,
                        auto_install_peers,
                        &policies,
                        workspace_specs.as_deref(),
                        &mut retained_projections,
                        true,
                        &history_source,
                        &mut histories,
                    )
                    .await?;
                    full_reprojected = true;
                }
                if pass.missing_ambient_peers.is_empty() {
                    return Ok(pass.finalize_outcome(
                        retained_projections,
                        expansion_pass,
                        root_specifier_isolated_count,
                        false,
                        0,
                        0,
                    ));
                }
            }
            if expansion_pass >= MAX_AMBIENT_PEER_EXPANSION_PASSES {
                if expansion_pass > 0 && !full_reprojected {
                    pass = project_hydrating_peer_histories(
                        &union,
                        &indexes,
                        &mut parsed_peers_cache,
                        &slots,
                        &roots,
                        &overrides,
                        auto_install_peers,
                        &policies,
                        workspace_specs.as_deref(),
                        &mut retained_projections,
                        true,
                        &history_source,
                        &mut histories,
                    )
                    .await?;
                }
                let isolated_importers = pass.ambient_peer_pending_importer_count;
                tracing::warn!(
                    expansion_pass,
                    max_expansion_passes = MAX_AMBIENT_PEER_EXPANSION_PASSES,
                    isolated_importers,
                    reason = "ambient-peer-expansion-cap",
                    "workspace union ambient-peer expansion reached its cap; falling back to isolated resolution for unconverged importers"
                );
                return Ok(pass.finalize_outcome(
                    retained_projections,
                    expansion_pass,
                    root_specifier_isolated_count,
                    true,
                    isolated_importers,
                    0,
                ));
            }

            let mut added = 0usize;
            for (position, identity) in pass.missing_ambient_peers.iter().enumerate() {
                if !supplemental_peers.insert(identity.clone()) {
                    continue;
                }
                let synthetic = format!("lpm-workspace-peer-{expansion_pass}-{position}");
                dependencies
                    .dependencies
                    .insert(synthetic, format!("npm:{}@{}", identity.0, identity.1));
                added += 1;
            }
            if added == 0 && expansion_pass > 0 && !full_reprojected {
                // Re-project retained importers before concluding expansion stalled so any
                // newly uncovered ambient peer requirements still get a chance to expand.
                pass = project_hydrating_peer_histories(
                    &union,
                    &indexes,
                    &mut parsed_peers_cache,
                    &slots,
                    &roots,
                    &overrides,
                    auto_install_peers,
                    &policies,
                    workspace_specs.as_deref(),
                    &mut retained_projections,
                    true,
                    &history_source,
                    &mut histories,
                )
                .await?;
                if pass.missing_ambient_peers.is_empty() {
                    return Ok(pass.finalize_outcome(
                        retained_projections,
                        expansion_pass,
                        root_specifier_isolated_count,
                        false,
                        0,
                        0,
                    ));
                }
                for (position, identity) in pass.missing_ambient_peers.iter().enumerate() {
                    if !supplemental_peers.insert(identity.clone()) {
                        continue;
                    }
                    let synthetic =
                        format!("lpm-workspace-peer-{expansion_pass}-reproj-{position}");
                    dependencies
                        .dependencies
                        .insert(synthetic, format!("npm:{}@{}", identity.0, identity.1));
                    added += 1;
                }
            }
            if added == 0 {
                tracing::debug!(
                    expansion_pass,
                    reason = "ambient-peer-expansion-stalled",
                    "workspace union resolution retained isolated importer fallbacks"
                );
                let isolated_importers = pass.ambient_peer_pending_importer_count;
                return Ok(pass.finalize_outcome(
                    retained_projections,
                    expansion_pass,
                    root_specifier_isolated_count,
                    false,
                    0,
                    isolated_importers,
                ));
            }
            tracing::debug!(
                expansion_pass,
                added,
                "workspace union resolution expanding ambient peer packages"
            );
            expansion_pass += 1;
        }
    })
}

/// Where the union fetches a peer's whole history from.
struct PeerHistorySource {
    client: Arc<RegistryClient>,
    route_table: RouteTable,
    shared_cache: SharedCache,
    shared_fact_cache: Option<SharedCache>,
    extension_overlay: Arc<crate::package_extensions::ExtendedManifestOverlay>,
    policy: ResolverPolicy,
    concurrency: usize,
}

impl PeerHistorySource {
    /// Each package's whole history, merged into the shared cache. One that
    /// can't be fetched is left out, and its importers resolve on their own.
    async fn fetch(&self, packages: &[String]) -> Vec<(CanonicalKey, Arc<CachedPackageInfo>)> {
        use futures::StreamExt as _;

        let trace = lpm_registry::timing::metadata_fetch_detail_enabled();
        let canonicals = packages
            .iter()
            .map(|name| CanonicalKey::from_dep_name(name))
            .collect::<Vec<_>>();
        futures::stream::iter(canonicals)
            .map(|canonical| {
                let client = Arc::clone(&self.client);
                let route_table = self.route_table.clone();
                let shared_cache = Arc::clone(&self.shared_cache);
                let shared_fact_cache = self.shared_fact_cache.as_ref().map(Arc::clone);
                let extension_overlay = Arc::clone(&self.extension_overlay);
                let policy = self.policy.clone();
                async move {
                    match super::manifest::fetch_metadata_for_resolver_with_trace_detail(
                        &client,
                        &route_table,
                        &canonical,
                        &policy,
                        false,
                        trace,
                    )
                    .await
                    {
                        Ok(fetched) => {
                            super::manifest::publish_direct_base_fact(
                                shared_fact_cache.as_ref(),
                                &route_table,
                                &canonical,
                                fetched.shared_fact,
                            );
                            let info = crate::provider::insert_or_merge_cached_package_info(
                                &shared_cache,
                                canonical.clone(),
                                fetched.info,
                            );
                            let info = extension_overlay.apply(&canonical, info);
                            Some((canonical, info))
                        }
                        Err(error) => {
                            tracing::debug!(
                                peer = %canonical,
                                %error,
                                "workspace union could not fetch a peer's whole history"
                            );
                            None
                        }
                    }
                }
            })
            .buffer_unordered(self.concurrency)
            .filter_map(std::future::ready)
            .collect()
            .await
    }
}

/// Whole package histories the projections asked for during one workspace
/// resolution: fetched ones, and ones that couldn't be.
#[derive(Default)]
struct PeerHistories {
    fetched: HashMap<CanonicalKey, Arc<CachedPackageInfo>>,
    requested: HashSet<String>,
    unavailable: HashSet<String>,
}

impl PeerHistories {
    /// The metadata a peer is chosen from: its whole history once fetched.
    fn info<'a>(
        &'a self,
        cache: &'a HashMap<CanonicalKey, Arc<CachedPackageInfo>>,
        canonical: &CanonicalKey,
    ) -> Option<&'a Arc<CachedPackageInfo>> {
        self.fetched.get(canonical).or_else(|| cache.get(canonical))
    }

    /// Whether a projection may still ask for `package`'s whole history.
    fn obtainable(&self, package: &str) -> bool {
        !self.unavailable.contains(package)
    }
}

/// [`project_union_result`], first fetching the whole history of any peer an
/// importer can't choose from the versions the union holds. Each package is
/// fetched at most once per workspace resolution; one that can't be is
/// chosen from the versions known.
#[allow(clippy::too_many_arguments)]
async fn project_hydrating_peer_histories(
    union: &ResolveResult,
    indexes: &UnionIndexes,
    parsed_peers_cache: &mut [Option<Vec<ParsedUnionPeer>>],
    slots: &[Option<Vec<RootSlot>>],
    roots: &[RootDependencies],
    overrides: &OverrideSet,
    auto_install_peers: bool,
    policies: &[ResolverPolicy],
    workspace_specs: Option<&WorkspaceSpecs>,
    retained_projections: &mut [Option<ResolveResult>],
    mut reproject_retained: bool,
    source: &PeerHistorySource,
    histories: &mut PeerHistories,
) -> Result<WorkspaceProjectionPass, ResolveError> {
    loop {
        let pass = project_union_result(
            union,
            indexes,
            parsed_peers_cache,
            slots,
            roots,
            overrides,
            auto_install_peers,
            policies,
            workspace_specs,
            histories,
            retained_projections,
            reproject_retained,
        )?;
        let pending = pass
            .missing_peer_histories
            .iter()
            .filter(|package| !histories.requested.contains(*package))
            .cloned()
            .collect::<Vec<_>>();
        if pending.is_empty() {
            return Ok(pass);
        }
        histories.requested.extend(pending.iter().cloned());
        let mut fetched = source
            .fetch(&pending)
            .await
            .into_iter()
            .collect::<HashMap<_, _>>();
        for package in pending {
            match fetched.remove(&CanonicalKey::from_dep_name(&package)) {
                Some(info) => {
                    histories
                        .fetched
                        .insert(CanonicalKey::from_dep_name(&package), info);
                }
                None => {
                    histories.unavailable.insert(package);
                }
            }
        }
        reproject_retained = false;
    }
}

/// Deterministic workspace-union version deduplication.
///
/// When multiple versions of the same registry package appear in the union
/// graph (for example `@expo/metro` exact-pinning `metro@0.83.3` while
/// `react-native` asks for `metro@^0.83.1` and selects `0.83.8`, whose sibling
/// `metro-*@0.83.8` packages mutually pin each other), this pass computes the
/// set of nodes independently required via rigid edges from workspace roots
/// and deterministically redirects flexible edges onto the highest-semver
/// non-deprecated required version that satisfies the edge range without
/// adding new required peers. Unreachable duplicate subtrees are then pruned.
///
/// Preserves DECISIONS.md #4/#13 (locked preferred versions stay immovable),
/// #19 (never redirects a flexible edge onto a deprecated version), overrides,
/// local overrides, release-age/trust policy packages, and `LowestDirect` mode.
fn reconcile_union_versions(
    union: &mut ResolveResult,
    root_deps: &RootDependencies,
    overrides: &OverrideSet,
    policy: &ResolverPolicy,
) {
    if policy.resolution_mode() == crate::policy::ResolutionMode::LowestDirect
        || union.packages.len() < 2
    {
        return;
    }

    // Collect package families referenced as peer providers anywhere in the
    // union (including external/injected workspace or local source manifests)
    // so reconciliation never downgrades a provider or prunes an ancestor
    // providing a peer out of an incoming peer range.
    let mut peer_referenced_families: HashSet<String> =
        root_deps.external_peer_providers.iter().cloned().collect();
    for pkg in &union.packages {
        for peer in pkg.peers.iter() {
            peer_referenced_families.insert(peer.target_name.clone());
        }
        let canonical = CanonicalKey::from(&pkg.package);
        if let Some(info) = union.cache.get(&canonical) {
            let effective_info = if union.local_override_nodes.contains(&pkg.resolution_id) {
                info.local_override_info().unwrap_or(info.as_ref())
            } else {
                info.as_ref()
            };
            if let Some(peer_deps) =
                crate::effective_deps::effective_peer_dependencies(effective_info, &pkg.version)
            {
                for peer in peer_deps {
                    peer_referenced_families.insert(peer.alias.unwrap_or(peer.name).to_owned());
                }
            }
        }
    }

    // Reverse-BFS from peer-provider nodes over dependency edges so rewriting
    // an ancestor can never prune a peer provider out of an importer's closure.
    let mut peer_provider_protected: HashSet<ResolutionNodeId> = HashSet::new();
    if !peer_referenced_families.is_empty() {
        let mut reverse_parents: HashMap<ResolutionNodeId, Vec<ResolutionNodeId>> = HashMap::new();
        let mut rev_q: VecDeque<ResolutionNodeId> = VecDeque::new();
        for pkg in &union.packages {
            let cname = pkg.package.canonical_name();
            if peer_referenced_families.contains(cname.as_str())
                && peer_provider_protected.insert(pkg.resolution_id)
            {
                rev_q.push_back(pkg.resolution_id);
            }
            for &child_id in pkg.dependency_targets.values() {
                reverse_parents
                    .entry(child_id)
                    .or_default()
                    .push(pkg.resolution_id);
            }
        }
        while let Some(node_id) = rev_q.pop_front() {
            if let Some(parents) = reverse_parents.get(&node_id) {
                for &parent_id in parents {
                    if peer_provider_protected.insert(parent_id) {
                        rev_q.push_back(parent_id);
                    }
                }
            }
        }
    }

    // Step 1: Collect candidate multi-version npm families.
    let mut all_by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, pkg) in union.packages.iter().enumerate() {
        if let ResolverPackage::Npm {
            name,
            context: None,
        } = &pkg.package
        {
            all_by_name.entry(name.as_str()).or_default().push(idx);
        }
    }

    let mut families: HashMap<String, Vec<(NpmVersion, ResolutionNodeId, usize)>> = HashMap::new();
    for (name, indices) in all_by_name {
        if indices.len() < 2 {
            continue;
        }
        if peer_referenced_families.contains(name) {
            continue;
        }
        if indices.iter().any(|&i| {
            union
                .local_override_nodes
                .contains(&union.packages[i].resolution_id)
        }) {
            continue;
        }
        if !overrides.is_empty() && overrides.may_match_package(name) {
            continue;
        }
        if union
            .applied_overrides
            .iter()
            .any(|hit| hit.package == name || hit.via_parent.as_deref() == Some(name))
        {
            continue;
        }
        let canonical = CanonicalKey::npm(name);
        if policy.time_cutoff_applies_to_package(&canonical)
            || policy.release_times_needed_for_package(&canonical)
            || policy.trust_policy_applies_to_package(&canonical)
        {
            continue;
        }
        let Some(info) = union.cache.get(&canonical) else {
            continue;
        };
        if !info.workspace_versions.is_empty() {
            continue;
        }
        let mut versions: Vec<(NpmVersion, ResolutionNodeId, usize)> = indices
            .into_iter()
            .map(|i| {
                let p = &union.packages[i];
                (p.version.clone(), p.resolution_id, i)
            })
            .collect();
        versions.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        // Require distinct versions so ambiguous same-version nodes are never conflated.
        if versions.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            continue;
        }
        families.insert(name.to_owned(), versions);
    }
    if families.is_empty() {
        return;
    }

    let id_to_idx: HashMap<ResolutionNodeId, usize> = union
        .packages
        .iter()
        .enumerate()
        .map(|(idx, pkg)| (pkg.resolution_id, idx))
        .collect();

    let parse_registry_range = |raw: &str| -> Option<NpmRange> {
        match Specifier::parse(raw).ok()? {
            Specifier::SemverRange(range) | Specifier::NpmAlias { range, .. } => {
                NpmRange::parse(&range).ok()
            }
            _ => None,
        }
    };

    let is_deprecated = |canonical: &str, version: &NpmVersion| -> bool {
        union
            .cache
            .get(&CanonicalKey::npm(canonical))
            .is_none_or(|info| info.is_version_deprecated(version))
    };

    let is_lock_preferred = |canonical: &str, version: &NpmVersion| -> bool {
        policy
            .preferred_versions_for(&CanonicalKey::npm(canonical))
            .is_some_and(|prefs| prefs.contains(version))
    };

    // Collect ALL transitive peer declarations (both required and optional,
    // preserving manifest-local alias identity, target canonical name, range,
    // and optionality) across a node's dependency closure, failing closed on
    // any missing version or local-override metadata.
    let collect_transitive_peers =
        |root_id: ResolutionNodeId| -> Option<HashSet<(String, String, String, bool)>> {
            let mut declared: HashSet<(String, String, String, bool)> = HashSet::new();
            let mut visited: HashSet<ResolutionNodeId> = HashSet::new();
            let mut q: VecDeque<ResolutionNodeId> = VecDeque::new();
            visited.insert(root_id);
            q.push_back(root_id);
            while let Some(node_id) = q.pop_front() {
                let &idx = id_to_idx.get(&node_id)?;
                let pkg = &union.packages[idx];
                let canonical = CanonicalKey::from(&pkg.package);
                let info = union.cache.get(&canonical)?;
                let effective_info = if union.local_override_nodes.contains(&pkg.resolution_id) {
                    info.local_override_info()?
                } else {
                    info.as_ref()
                };
                let peer_deps = crate::effective_deps::effective_peer_dependencies(
                    effective_info,
                    &pkg.version,
                )?;
                for p in peer_deps {
                    let target = p.alias.unwrap_or(p.name);
                    declared.insert((
                        p.name.to_owned(),
                        target.to_owned(),
                        p.range.to_owned(),
                        p.optional,
                    ));
                }
                for &child_id in pkg.dependency_targets.values() {
                    if visited.insert(child_id) {
                        q.push_back(child_id);
                    }
                }
            }
            Some(declared)
        };

    let peer_compatible = |from_id: ResolutionNodeId, to_id: ResolutionNodeId| -> bool {
        let (Some(to_declared), Some(from_declared)) = (
            collect_transitive_peers(to_id),
            collect_transitive_peers(from_id),
        ) else {
            return false;
        };
        to_declared.is_subset(&from_declared)
    };

    // Determine whether an edge to `dst_id` with declared range `raw_range`
    // is flexible (can be satisfied by another non-optional, non-deprecated
    // existing node in `families`, without pruning any peer provider).
    let flexible_range_for_edge =
        |raw_range: Option<&str>, dst_id: ResolutionNodeId| -> Option<NpmRange> {
            if peer_provider_protected.contains(&dst_id) {
                return None;
            }
            let raw = raw_range?;
            let &dst_idx = id_to_idx.get(&dst_id)?;
            let dst_pkg = &union.packages[dst_idx];
            let ResolverPackage::Npm {
                name,
                context: None,
            } = &dst_pkg.package
            else {
                return None;
            };
            let candidates = families.get(name.as_str())?;
            let range = parse_registry_range(raw)?;
            if range.exact_version_ref().is_some() || range.dist_tag().is_some() {
                return None;
            }
            if is_lock_preferred(name, &dst_pkg.version) {
                return None;
            }
            let has_other_candidate = candidates.iter().any(|(cand_ver, cand_id, cand_idx)| {
                *cand_id != dst_id
                    && !union.packages[*cand_idx].optional
                    && range.satisfies(cand_ver)
                    && !is_deprecated(name, cand_ver)
                    && peer_compatible(dst_id, *cand_id)
            });
            has_other_candidate.then_some(range)
        };

    // Step 2: Classify all root and package edges as rigid vs flexible.
    let mut flexible_root_edges: HashMap<String, NpmRange> = HashMap::new();
    let mut rigid_roots: Vec<ResolutionNodeId> = Vec::new();
    for (local, res) in &union.root_resolutions {
        let raw = root_deps.dependencies.get(local).map(String::as_str);
        if let Some(range) = flexible_range_for_edge(raw, res.target) {
            flexible_root_edges.insert(local.clone(), range);
        } else if !root_deps.optional_names.contains(local) {
            rigid_roots.push(res.target);
        }
    }

    let mut flexible_pkg_edges: HashMap<(ResolutionNodeId, String), NpmRange> = HashMap::new();
    for pkg in &union.packages {
        if union.local_override_nodes.contains(&pkg.resolution_id) {
            continue;
        }
        let ResolverPackage::Npm {
            name: parent_name, ..
        } = &pkg.package
        else {
            continue;
        };
        let Some(parent_info) = union.cache.get(&CanonicalKey::npm(parent_name.as_str())) else {
            continue;
        };
        let parent_ver_str = pkg.version.to_string();
        for (local, &child_id) in &pkg.dependency_targets {
            let raw = parent_info
                .dependency(&parent_ver_str, local)
                .filter(|dep| !dep.bundled)
                .map(|dep| dep.range);
            if let Some(range) = flexible_range_for_edge(raw, child_id) {
                flexible_pkg_edges.insert((pkg.resolution_id, local.clone()), range);
            }
        }
    }

    if flexible_root_edges.is_empty() && flexible_pkg_edges.is_empty() {
        return;
    }

    // Step 3: BFS from non-optional roots over ONLY rigid non-optional edges
    // to identify nodes independently required by the graph (excluding
    // originally optional-only nodes and mutually-pinned redundant cycles).
    let mut required_nodes: HashSet<ResolutionNodeId> = HashSet::new();
    let mut queue: VecDeque<ResolutionNodeId> = VecDeque::new();
    for target in rigid_roots {
        if let Some(&idx) = id_to_idx.get(&target)
            && !union.packages[idx].optional
            && required_nodes.insert(target)
        {
            queue.push_back(target);
        }
    }
    while let Some(node_id) = queue.pop_front() {
        let Some(&idx) = id_to_idx.get(&node_id) else {
            continue;
        };
        let pkg = &union.packages[idx];
        for (local, &child_id) in &pkg.dependency_targets {
            if pkg.optional_dependencies.contains(local)
                || flexible_pkg_edges.contains_key(&(node_id, local.clone()))
            {
                continue;
            }
            if let Some(&child_idx) = id_to_idx.get(&child_id)
                && !union.packages[child_idx].optional
                && required_nodes.insert(child_id)
            {
                queue.push_back(child_id);
            }
        }
    }

    // Step 4: Deterministically choose the highest-semver required alternative
    // for every flexible edge whose current target is NOT independently required.
    let pick_required_target =
        |dst_id: ResolutionNodeId, range: &NpmRange| -> Option<(ResolutionNodeId, String)> {
            if required_nodes.contains(&dst_id) {
                return None;
            }
            let &dst_idx = id_to_idx.get(&dst_id)?;
            let dst_pkg = &union.packages[dst_idx];
            let ResolverPackage::Npm {
                name,
                context: None,
            } = &dst_pkg.package
            else {
                return None;
            };
            let candidates = families.get(name.as_str())?;
            // `candidates` is sorted descending by version, so the first match is
            // the unique highest-semver required non-deprecated candidate.
            candidates.iter().find_map(|(cand_ver, cand_id, cand_idx)| {
                (*cand_id != dst_id
                    && !union.packages[*cand_idx].optional
                    && required_nodes.contains(cand_id)
                    && range.satisfies(cand_ver)
                    && !is_deprecated(name, cand_ver)
                    && peer_compatible(dst_id, *cand_id))
                .then(|| (*cand_id, cand_ver.to_string()))
            })
        };

    let mut root_rewrites: Vec<(String, ResolutionNodeId, String)> = Vec::new();
    for (local, range) in &flexible_root_edges {
        if let Some(res) = union.root_resolutions.get(local)
            && let Some((new_id, new_ver)) = pick_required_target(res.target, range)
        {
            root_rewrites.push((local.clone(), new_id, new_ver));
        }
    }

    let mut pkg_rewrites: Vec<(usize, String, ResolutionNodeId, String)> = Vec::new();
    for ((parent_id, local), range) in &flexible_pkg_edges {
        let Some(&parent_idx) = id_to_idx.get(parent_id) else {
            continue;
        };
        if let Some(&child_id) = union.packages[parent_idx].dependency_targets.get(local)
            && let Some((new_id, new_ver)) = pick_required_target(child_id, range)
        {
            pkg_rewrites.push((parent_idx, local.clone(), new_id, new_ver));
        }
    }

    if root_rewrites.is_empty() && pkg_rewrites.is_empty() {
        return;
    }

    // Step 5: Apply rewrites, prune unreachable packages, and recompute optionality.
    let mut remapped_ids: HashMap<ResolutionNodeId, Option<(ResolutionNodeId, String)>> =
        HashMap::new();
    let record_remap = |map: &mut HashMap<ResolutionNodeId, Option<(ResolutionNodeId, String)>>,
                        old_id: ResolutionNodeId,
                        new_id: ResolutionNodeId,
                        new_ver: String| {
        map.entry(old_id)
            .and_modify(|slot| {
                if slot
                    .as_ref()
                    .is_some_and(|(existing, _)| *existing != new_id)
                {
                    *slot = None;
                }
            })
            .or_insert_with(|| Some((new_id, new_ver)));
    };
    for (local, new_id, new_ver) in root_rewrites {
        if let Some(res) = union.root_resolutions.get_mut(&local) {
            record_remap(&mut remapped_ids, res.target, new_id, new_ver.clone());
            res.target = new_id;
            res.version = new_ver;
        }
    }
    for (parent_idx, local, new_id, new_ver) in pkg_rewrites {
        let core = Arc::make_mut(&mut union.packages[parent_idx].shared);
        if let Some(old_id) = core.dependency_targets.insert(local.clone(), new_id) {
            record_remap(&mut remapped_ids, old_id, new_id, new_ver.clone());
        }
        if let Some((_, ver_slot)) = core.dependencies.iter_mut().find(|(k, _)| k == &local) {
            *ver_slot = new_ver;
        }
    }

    // Reachability BFS from updated root_resolutions.
    let mut reachable: HashSet<ResolutionNodeId> = HashSet::new();
    let mut reach_q: VecDeque<ResolutionNodeId> = VecDeque::new();
    for res in union.root_resolutions.values() {
        if reachable.insert(res.target) {
            reach_q.push_back(res.target);
        }
    }
    while let Some(node_id) = reach_q.pop_front() {
        let Some(&idx) = id_to_idx.get(&node_id) else {
            continue;
        };
        for &child_id in union.packages[idx].dependency_targets.values() {
            if reachable.insert(child_id) {
                reach_q.push_back(child_id);
            }
        }
    }

    let pruned_count = union
        .packages
        .iter()
        .filter(|pkg| !reachable.contains(&pkg.resolution_id))
        .count();
    if pruned_count > 0 {
        union
            .packages
            .retain(|pkg| reachable.contains(&pkg.resolution_id));
        union
            .local_override_nodes
            .retain(|id| reachable.contains(id));
        if !union.applied_overrides.is_empty() {
            let mut surviving_by_name: HashMap<String, HashSet<String>> = HashMap::new();
            for pkg in &union.packages {
                surviving_by_name
                    .entry(pkg.package.canonical_name())
                    .or_default()
                    .insert(pkg.version.to_string());
            }
            union.applied_overrides.retain_mut(|hit| {
                if let Some(via_parent) = hit.via_parent.as_deref() {
                    let Some(parent_versions) = surviving_by_name.get(via_parent) else {
                        return false;
                    };
                    if !hit.via_parent_versions.is_empty() {
                        hit.via_parent_versions
                            .retain(|ver| parent_versions.contains(ver));
                        if hit.via_parent_versions.is_empty() {
                            return false;
                        }
                    }
                }
                if hit.to_version == "-" {
                    true
                } else if let Some(alias) = crate::ranges::parse_npm_alias(&hit.to_version) {
                    surviving_by_name.contains_key(alias.target.as_str())
                } else {
                    surviving_by_name.contains_key(hit.package.as_str())
                }
            });
        }
        // Keep union peer_targets free of dangling pruned node IDs.
        for pkg in &mut union.packages {
            if pkg.peer_targets.values().any(|id| !reachable.contains(id)) {
                let mut new_targets = (*pkg.peer_targets).clone();
                let mut new_peers: Vec<lpm_common::PeerEdge> = pkg.peers.to_vec();
                let mut dropped_locals: HashSet<String> = HashSet::new();
                for (local, target_id) in new_targets.iter_mut() {
                    if !reachable.contains(target_id) {
                        if let Some(Some((replacement_id, replacement_ver))) =
                            remapped_ids.get(target_id)
                            && reachable.contains(replacement_id)
                        {
                            *target_id = *replacement_id;
                            if let Some(edge) =
                                new_peers.iter_mut().find(|p| p.local_name == *local)
                            {
                                edge.target_version = replacement_ver.clone();
                            }
                        } else {
                            dropped_locals.insert(local.clone());
                        }
                    }
                }
                if !dropped_locals.is_empty() {
                    new_targets.retain(|local, _| !dropped_locals.contains(local));
                    new_peers.retain(|edge| !dropped_locals.contains(&edge.local_name));
                }
                pkg.peer_targets = Arc::new(new_targets);
                pkg.peers = Arc::from(new_peers);
            }
        }
    }

    // Recompute required vs optional reachability from non-optional roots.
    let updated_idx: HashMap<ResolutionNodeId, usize> = union
        .packages
        .iter()
        .enumerate()
        .map(|(idx, pkg)| (pkg.resolution_id, idx))
        .collect();
    let mut required_reach: HashSet<ResolutionNodeId> = HashSet::new();
    let mut req_q: VecDeque<ResolutionNodeId> = VecDeque::new();
    for (local, res) in &union.root_resolutions {
        if !root_deps.optional_names.contains(local) && required_reach.insert(res.target) {
            req_q.push_back(res.target);
        }
    }
    while let Some(node_id) = req_q.pop_front() {
        let Some(&idx) = updated_idx.get(&node_id) else {
            continue;
        };
        let pkg = &union.packages[idx];
        for (local, &child_id) in &pkg.dependency_targets {
            if !pkg.optional_dependencies.contains(local) && required_reach.insert(child_id) {
                req_q.push_back(child_id);
            }
        }
    }
    for pkg in &mut union.packages {
        pkg.optional = !required_reach.contains(&pkg.resolution_id);
    }

    tracing::debug!(
        pruned_packages = pruned_count,
        "workspace union deduplication collapsed redundant multi-version packages"
    );
}

/// Indexes over one union resolution's packages, shared by every
/// projection of it.
struct UnionIndexes {
    package_index: HashMap<ResolutionNodeId, usize>,
    artifact_index: HashMap<(String, String), Vec<ResolutionNodeId>>,
    packages_by_canonical: HashMap<String, Vec<usize>>,
    declared_by_canonical: HashMap<String, Vec<usize>>,
    union_sorted: bool,
}

impl UnionIndexes {
    fn new(union: &ResolveResult, slots: &[Option<Vec<RootSlot>>]) -> Self {
        let package_index = package_indices_by_id(&union.packages);
        let declared_by_canonical =
            declared_package_indices_by_canonical(union, slots, &package_index);
        let union_sorted = union.packages.windows(2).all(|pair| {
            pair[0]
                .package
                .cmp_display(&pair[1].package)
                .then_with(|| pair[0].version.cmp(&pair[1].version))
                .is_le()
        });
        Self {
            artifact_index: package_ids_by_artifact(&union.packages, &union.local_override_nodes),
            packages_by_canonical: package_indices_by_canonical(
                &union.packages,
                &union.local_override_nodes,
            ),
            package_index,
            declared_by_canonical,
            union_sorted,
        }
    }
}

fn union_root_dependencies(roots: &[RootDependencies]) -> Result<UnionRoots, ResolveError> {
    let dependency_count = roots
        .iter()
        .map(|root| root.dependencies.len())
        .sum::<usize>();
    let mut dependencies = HashMap::with_capacity(dependency_count);
    let mut optional_names = HashSet::with_capacity(dependency_count);
    let mut declarations = HashMap::with_capacity(dependency_count);
    let mut all_slots = Vec::with_capacity(roots.len());
    let mut root_specifier_isolated_count = 0usize;

    for (root_index, root) in roots.iter().enumerate() {
        let mut entries = root.dependencies.iter().collect::<Vec<_>>();
        entries.sort_by(|left, right| left.0.cmp(right.0));
        let mut parsed_slots = Vec::with_capacity(entries.len());
        let mut ineligible = None;
        for (slot_index, (local, raw)) in entries.into_iter().enumerate() {
            let (target, range, alias) = match Specifier::parse(raw).map_err(|error| {
                ResolveError::Internal(format!(
                    "failed to parse workspace root dependency {local:?} ('{}'): {}",
                    crate::spec_without_url_secrets(raw),
                    error.reason(),
                ))
            })? {
                Specifier::SemverRange(range) => (local.clone(), range, false),
                Specifier::NpmAlias { target, range } => (target, range, true),
                specifier => {
                    ineligible = Some((local.as_str(), non_registry_specifier_kind(&specifier)));
                    break;
                }
            };
            let synthetic = format!("lpm-workspace-root-{root_index}-{slot_index}");
            let optional = root.optional_names.contains(local);
            parsed_slots.push((
                RootSlot {
                    synthetic,
                    local: local.clone(),
                    target,
                    optional,
                    alias,
                    declared: !root.undeclared_names.contains(local),
                },
                range,
            ));
        }
        if let Some((dependency, specifier_kind)) = ineligible {
            root_specifier_isolated_count += 1;
            tracing::debug!(
                importer_index = root_index,
                dependency,
                specifier_kind,
                reason = "ineligible-root-specifier",
                "workspace union importer requires isolated resolution"
            );
            all_slots.push(None);
            continue;
        }
        let mut slots = Vec::with_capacity(parsed_slots.len());
        for (slot, range) in parsed_slots {
            if slot.optional {
                optional_names.insert(slot.synthetic.clone());
            }
            if slot.declared {
                declarations.insert(slot.synthetic.clone(), (root_index, slot.local.clone()));
            }
            dependencies.insert(
                slot.synthetic.clone(),
                format!("npm:{}@{range}", slot.target),
            );
            slots.push(slot);
        }
        all_slots.push(Some(slots));
    }

    let eligible_importer_count = all_slots.iter().filter(|slots| slots.is_some()).count();
    let mut external_peer_providers: HashSet<String> = HashSet::new();
    for root in roots {
        external_peer_providers.extend(root.external_peer_providers.iter().cloned());
    }
    let mut union = RootDependencies::with_optional_names(dependencies, optional_names)
        .with_workspace_specs(union_workspace_specs(roots))
        .with_external_peer_providers(external_peer_providers);
    union.union_declarations = Some(crate::resolve::UnionDeclarations {
        by_root: declarations,
        importer_count: eligible_importer_count,
    });
    Ok(UnionRoots {
        dependencies: union,
        slots: all_slots,
        eligible_importer_count,
        root_specifier_isolated_count,
    })
}

/// The importers' workspace specs: in one workspace they share one set.
fn union_workspace_specs(roots: &[RootDependencies]) -> Option<Arc<WorkspaceSpecs>> {
    let mut sets = roots
        .iter()
        .filter_map(|root| root.workspace_specs.as_ref());
    let first = sets.next()?;
    if sets.clone().all(|specs| Arc::ptr_eq(specs, first)) {
        return Some(Arc::clone(first));
    }
    Some(Arc::new(WorkspaceSpecs::merged(
        roots
            .iter()
            .filter_map(|root| root.workspace_specs.as_deref()),
    )))
}

/// `error` from a union resolution, naming the member's own dependency where
/// it names the stand-in the union resolved it under.
fn naming_member_dependencies(
    error: ResolveError,
    slots: &[Option<Vec<RootSlot>>],
) -> ResolveError {
    let ResolveError::Resolution(mut context) = error else {
        return error;
    };
    if let Some(slot) = slots
        .iter()
        .flatten()
        .flatten()
        .find(|slot| slot.synthetic == context.dependency)
    {
        context.dependency.clone_from(&slot.local);
    }
    ResolveError::Resolution(context)
}

fn non_registry_specifier_kind(specifier: &Specifier) -> &'static str {
    match specifier {
        Specifier::Workspace(_) => "workspace",
        Specifier::Tarball { .. } => "tarball",
        Specifier::File { .. } => "file",
        Specifier::Link { .. } => "link",
        Specifier::Git { .. } => "git",
        Specifier::SemverRange(_) | Specifier::NpmAlias { .. } => "registry",
    }
}

struct WorkspaceProjectionPass {
    projected: Vec<Option<ResolveResult>>,
    final_union_cache: Option<Arc<HashMap<CanonicalKey, Arc<CachedPackageInfo>>>>,
    missing_ambient_peers: Vec<(String, String)>,
    /// Peers an importer can choose only from the package's whole history.
    missing_peer_histories: Vec<String>,
    union_stage_timing: crate::resolve::StageTiming,
    eligible_importer_count: usize,
    release_age_policy_isolated_count: usize,
    projection_isolated_count: usize,
    ambient_peer_pending_importer_count: usize,
}

impl WorkspaceProjectionPass {
    fn finalize_outcome(
        mut self,
        mut retained_projections: Vec<Option<ResolveResult>>,
        expansion_pass_count: usize,
        root_specifier_isolated_count: usize,
        expansion_capped: bool,
        ambient_peer_cap_isolated_count: usize,
        ambient_peer_stalled_isolated_count: usize,
    ) -> WorkspaceResolveOutcome {
        if let Some(cache) = self.final_union_cache.take() {
            for result in retained_projections.iter_mut().flatten() {
                result.cache = Arc::clone(&cache);
            }
        }
        self.projected = retained_projections;
        self.into_outcome(
            expansion_pass_count,
            root_specifier_isolated_count,
            expansion_capped,
            ambient_peer_cap_isolated_count,
            ambient_peer_stalled_isolated_count,
        )
    }

    fn into_outcome(
        mut self,
        expansion_pass_count: usize,
        root_specifier_isolated_count: usize,
        expansion_capped: bool,
        ambient_peer_cap_isolated_count: usize,
        ambient_peer_stalled_isolated_count: usize,
    ) -> WorkspaceResolveOutcome {
        let projected_importer_count = self.projected.iter().flatten().count();
        let timing = crate::resolve::WorkspaceUnionStageTiming {
            importer_count: usize_to_u64_saturating(self.projected.len()),
            eligible_importer_count: usize_to_u64_saturating(self.eligible_importer_count),
            projected_importer_count: usize_to_u64_saturating(projected_importer_count),
            isolated_importer_count: usize_to_u64_saturating(
                self.projected
                    .len()
                    .saturating_sub(projected_importer_count),
            ),
            ambient_peer_expansion_pass_count: usize_to_u64_saturating(expansion_pass_count),
            ambient_peer_expansion_capped: expansion_capped,
            root_specifier_isolated_count: usize_to_u64_saturating(root_specifier_isolated_count),
            release_age_policy_isolated_count: usize_to_u64_saturating(
                self.release_age_policy_isolated_count,
            ),
            projection_isolated_count: usize_to_u64_saturating(self.projection_isolated_count),
            ambient_peer_cap_isolated_count: usize_to_u64_saturating(
                ambient_peer_cap_isolated_count,
            ),
            ambient_peer_stalled_isolated_count: usize_to_u64_saturating(
                ambient_peer_stalled_isolated_count,
            ),
        };
        if let Some(result) = self.projected.iter_mut().flatten().next() {
            result.stage_timing = self.union_stage_timing;
            result.stage_timing.workspace_union = timing;
        }
        WorkspaceResolveOutcome::Projected {
            results: self.projected,
            timing,
        }
    }
}

struct ParsedUnionPeer {
    peer_name: String,
    target: String,
    range: NpmRange,
    optional: bool,
}

struct PackageSubset {
    included: Vec<bool>,
    required: Vec<bool>,
    included_indices: Vec<usize>,
}

impl PackageSubset {
    fn new(len: usize) -> Self {
        Self {
            included: vec![false; len],
            required: vec![false; len],
            included_indices: Vec::new(),
        }
    }

    #[inline]
    fn contains(&self, index: usize) -> bool {
        self.included[index]
    }

    #[inline]
    fn is_required(&self, index: usize) -> bool {
        self.required[index]
    }

    #[inline]
    fn insert_included(&mut self, index: usize) -> bool {
        if self.included[index] {
            false
        } else {
            self.included[index] = true;
            self.included_indices.push(index);
            true
        }
    }

    #[inline]
    fn insert_required(&mut self, index: usize) -> bool {
        if self.required[index] {
            false
        } else {
            self.required[index] = true;
            true
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.included_indices.len()
    }
}

fn parsed_peers_for_package<'a>(
    index: usize,
    union: &ResolveResult,
    cache: &'a mut [Option<Vec<ParsedUnionPeer>>],
) -> Result<&'a [ParsedUnionPeer], ResolveError> {
    if cache[index].is_none() {
        let package = &union.packages[index];
        let canonical = CanonicalKey::from(&package.package);
        let mut parsed = Vec::new();
        if let Some(info) = union.cache.get(&canonical) {
            let effective_info = if union.local_override_nodes.contains(&package.resolution_id) {
                info.local_override_info().unwrap_or(info.as_ref())
            } else {
                info.as_ref()
            };
            if let Some(peer_dependencies) =
                crate::effective_deps::effective_peer_dependencies(effective_info, &package.version)
            {
                for peer in peer_dependencies {
                    let target = peer.alias.unwrap_or(peer.name);
                    let range = NpmRange::parse_registry_spec(peer.range).map_err(|error| {
                        ResolveError::Internal(format!(
                            "failed to parse peer range {:?} for {target}: {error}",
                            peer.range
                        ))
                    })?;
                    parsed.push(ParsedUnionPeer {
                        peer_name: peer.name.to_owned(),
                        target: target.to_owned(),
                        range,
                        optional: peer.optional,
                    });
                }
            }
        }
        cache[index] = Some(parsed);
    }
    Ok(cache[index].as_deref().expect("populated above"))
}

enum ImporterProjection {
    Projected(Box<ResolveResult>),
    NeedsAmbientPeers(MissingPeerMetadata),
    RequiresIsolatedResolution,
}

/// What an importer's peers need from the registry before it projects.
#[derive(Default)]
struct MissingPeerMetadata {
    /// `(package, range or version)` for the union to resolve.
    artifacts: Vec<(String, String)>,
    /// Packages whose whole history the choice needs.
    histories: Vec<String>,
}

#[derive(Clone, Copy)]
struct ImporterProjectionContext<'a> {
    union: &'a ResolveResult,
    package_index: &'a HashMap<ResolutionNodeId, usize>,
    artifact_index: &'a HashMap<(String, String), Vec<ResolutionNodeId>>,
    packages_by_canonical: &'a HashMap<String, Vec<usize>>,
    /// The union packages some importer declares as a dependency, by name.
    declared_by_canonical: &'a HashMap<String, Vec<usize>>,
    union_sorted: bool,
    overrides: &'a OverrideSet,
    auto_install_peers: bool,
    policy: &'a ResolverPolicy,
    workspace_specs: Option<&'a WorkspaceSpecs>,
    histories: &'a PeerHistories,
    importer_index: usize,
    root_package: Option<&'a (String, crate::NpmVersion)>,
    own_peers: Option<&'a std::collections::BTreeMap<String, Vec<String>>>,
}

type SharedPeerBindingSlot = Option<(
    Arc<[lpm_common::PeerEdge]>,
    Arc<HashMap<String, ResolutionNodeId>>,
)>;

#[allow(clippy::too_many_arguments)]
fn project_union_result(
    union: &ResolveResult,
    indexes: &UnionIndexes,
    parsed_peers_cache: &mut [Option<Vec<ParsedUnionPeer>>],
    slots: &[Option<Vec<RootSlot>>],
    roots: &[RootDependencies],
    overrides: &OverrideSet,
    auto_install_peers: bool,
    policies: &[ResolverPolicy],
    workspace_specs: Option<&WorkspaceSpecs>,
    histories: &PeerHistories,
    retained_projections: &mut [Option<ResolveResult>],
    reproject_retained: bool,
) -> Result<WorkspaceProjectionPass, ResolveError> {
    if reproject_retained {
        for slot in retained_projections.iter_mut() {
            *slot = None;
        }
    }
    let union_stage_timing = union.stage_timing;
    let mut missing_ambient_peers = Vec::new();
    let mut missing_peer_histories = Vec::new();
    let mut release_age_policy_isolated_count = 0usize;
    let mut projection_isolated_count = 0usize;
    let mut ambient_peer_pending_importer_count = 0usize;
    let mut last_peer_bindings: Vec<SharedPeerBindingSlot> = vec![None; union.packages.len()];
    for (root_index, root_slots) in slots.iter().enumerate() {
        let Some(root_slots) = root_slots else {
            continue;
        };
        if !reproject_retained && retained_projections[root_index].is_some() {
            continue;
        }
        let context = ImporterProjectionContext {
            union,
            package_index: &indexes.package_index,
            artifact_index: &indexes.artifact_index,
            packages_by_canonical: &indexes.packages_by_canonical,
            declared_by_canonical: &indexes.declared_by_canonical,
            union_sorted: indexes.union_sorted,
            overrides,
            auto_install_peers,
            policy: &policies[root_index],
            workspace_specs,
            histories,
            importer_index: root_index,
            root_package: roots
                .get(root_index)
                .and_then(|root| root.root_package.as_ref()),
            own_peers: roots
                .get(root_index)
                .map(|root| &root.own_peers)
                .filter(|peers| !peers.is_empty()),
        };
        let result = project_importer(
            root_slots,
            &context,
            parsed_peers_cache,
            &mut last_peer_bindings,
        )?;
        match result {
            ImporterProjection::Projected(result)
                if projection_satisfies_release_age_policy(&result, &policies[root_index]) =>
            {
                retained_projections[root_index] = Some(*result);
            }
            ImporterProjection::Projected(_) => {
                release_age_policy_isolated_count += 1;
                tracing::debug!(
                    importer_index = root_index,
                    reason = "release-age-policy",
                    "workspace union importer requires isolated resolution"
                );
            }
            ImporterProjection::NeedsAmbientPeers(missing) => {
                ambient_peer_pending_importer_count += 1;
                missing_ambient_peers.extend(missing.artifacts);
                missing_peer_histories.extend(missing.histories);
            }
            ImporterProjection::RequiresIsolatedResolution => {
                projection_isolated_count += 1;
            }
        }
    }
    missing_ambient_peers.sort_unstable();
    missing_ambient_peers.dedup();
    missing_peer_histories.sort_unstable();
    missing_peer_histories.dedup();
    Ok(WorkspaceProjectionPass {
        projected: Vec::new(),
        final_union_cache: Some(Arc::clone(&union.cache)),
        missing_ambient_peers,
        missing_peer_histories,
        union_stage_timing,
        eligible_importer_count: slots.iter().flatten().count(),
        release_age_policy_isolated_count,
        projection_isolated_count,
        ambient_peer_pending_importer_count,
    })
}

/// The policy the union resolves under, built from the members it holds;
/// members left out of it resolve on their own.
fn union_policy(
    first_policy: &ResolverPolicy,
    policies: &[ResolverPolicy],
    slots: &[Option<Vec<RootSlot>>],
) -> ResolverPolicy {
    first_policy.for_workspace_union(
        policies
            .iter()
            .zip(slots)
            .filter_map(|(policy, slot)| slot.as_ref().map(|_| policy)),
    )
}

/// Whether every package in `result` that `policy`'s release age covers is
/// old enough. The age applies by package name, so a member's direct
/// dependency counts wherever another package pulls it in as well.
fn projection_satisfies_release_age_policy(
    result: &ResolveResult,
    policy: &ResolverPolicy,
) -> bool {
    result.packages.iter().all(|package| {
        if result.local_override_nodes.contains(&package.resolution_id) {
            return true;
        }
        let canonical = CanonicalKey::from(&package.package);
        if !policy.time_cutoff_applies_to_package(&canonical) {
            return true;
        }
        let status = match result.cache.get(&canonical) {
            Some(info) => crate::provider::release_age_status_for_version_unprofiled(
                &canonical,
                info,
                &package.version,
                policy,
            ),
            None => {
                policy.release_time_status_for_package_version(&canonical, &package.version, None)
            }
        };
        matches!(status, crate::ReleaseTimeStatus::Allowed)
            || (!policy.release_age_strict()
                && matches!(
                    status,
                    crate::ReleaseTimeStatus::TooNew { .. } | crate::ReleaseTimeStatus::Missing
                ))
    })
}

fn package_indices_by_id(packages: &[ResolvedPackage]) -> HashMap<ResolutionNodeId, usize> {
    let mut index = HashMap::with_capacity(packages.len());
    for (position, package) in packages.iter().enumerate() {
        index.insert(package.resolution_id, position);
    }
    index
}

fn package_ids_by_artifact(
    packages: &[ResolvedPackage],
    local_override_nodes: &HashSet<ResolutionNodeId>,
) -> HashMap<(String, String), Vec<ResolutionNodeId>> {
    let mut index = HashMap::with_capacity(packages.len());
    for package in packages {
        if local_override_nodes.contains(&package.resolution_id) {
            continue;
        }
        index
            .entry((
                package.package.canonical_name(),
                package.version.to_string(),
            ))
            .or_insert_with(Vec::new)
            .push(package.resolution_id);
    }
    index
}

fn declared_package_indices_by_canonical(
    union: &ResolveResult,
    slots: &[Option<Vec<RootSlot>>],
    package_index: &HashMap<ResolutionNodeId, usize>,
) -> HashMap<String, Vec<usize>> {
    let mut declared: HashMap<String, Vec<usize>> = HashMap::new();
    for slot in slots
        .iter()
        .flatten()
        .flatten()
        .filter(|slot| slot.declared && slot.local == slot.target)
    {
        let Some(&index) = union
            .root_resolutions
            .get(&slot.synthetic)
            .and_then(|resolution| package_index.get(&resolution.target))
        else {
            continue;
        };
        if union
            .local_override_nodes
            .contains(&union.packages[index].resolution_id)
        {
            continue;
        }
        let indices = declared
            .entry(union.packages[index].package.canonical_name())
            .or_default();
        if !indices.contains(&index) {
            indices.push(index);
        }
    }
    declared
}

fn package_indices_by_canonical(
    packages: &[ResolvedPackage],
    local_override_nodes: &HashSet<ResolutionNodeId>,
) -> HashMap<String, Vec<usize>> {
    let mut index: HashMap<String, Vec<usize>> = HashMap::with_capacity(packages.len());
    for (position, package) in packages.iter().enumerate() {
        if local_override_nodes.contains(&package.resolution_id) {
            continue;
        }
        index
            .entry(package.package.canonical_name())
            .or_default()
            .push(position);
    }
    for positions in index.values_mut() {
        positions
            .sort_unstable_by(|left, right| packages[*right].version.cmp(&packages[*left].version));
    }
    index
}

fn project_importer(
    slots: &[RootSlot],
    context: &ImporterProjectionContext<'_>,
    parsed_peers_cache: &mut [Option<Vec<ParsedUnionPeer>>],
    last_peer_bindings: &mut [SharedPeerBindingSlot],
) -> Result<ImporterProjection, ResolveError> {
    let union = context.union;
    let package_index = context.package_index;
    let importer_index = context.importer_index;
    let mut subset = PackageSubset::new(union.packages.len());
    let mut root_aliases = HashMap::with_capacity(slots.len());
    let mut root_resolutions = HashMap::with_capacity(slots.len());
    let mut skipped_optional_roots = HashSet::new();
    let mut seeds = Vec::with_capacity(slots.len());

    for slot in slots {
        if slot.alias {
            root_aliases.insert(slot.local.clone(), slot.target.clone());
        }
        let Some(resolution) = union.root_resolutions.get(&slot.synthetic) else {
            if slot.optional {
                skipped_optional_roots.insert(slot.local.as_str());
                continue;
            }
            tracing::debug!(
                importer_index,
                dependency = slot.local,
                reason = "missing-required-root",
                "workspace union importer requires isolated resolution"
            );
            return Ok(ImporterProjection::RequiresIsolatedResolution);
        };
        root_resolutions.insert(slot.local.clone(), resolution.clone());
        seeds.push((resolution.target, !slot.optional));
    }
    if !add_dependency_closure(&mut subset, seeds, &union.packages, package_index) {
        tracing::debug!(
            importer_index,
            reason = "dangling-exact-dependency-target",
            "workspace union importer requires isolated resolution"
        );
        return Ok(ImporterProjection::RequiresIsolatedResolution);
    }

    let owned_overrides = (!context.overrides.is_empty()).then(|| context.overrides.clone());
    let projection_overrides = owned_overrides.as_ref().unwrap_or(context.overrides);
    let peer_context = ImporterProjectionContext {
        overrides: projection_overrides,
        ..*context
    };
    let importer_roots: HashMap<&str, ImporterRoot<'_>> = slots
        .iter()
        .filter(|slot| slot.declared)
        .filter_map(|slot| {
            let resolution = root_resolutions.get(&slot.local)?;
            let &index = package_index.get(&resolution.target)?;
            (!union
                .local_override_nodes
                .contains(&union.packages[index].resolution_id)
                && union.packages[index]
                    .platform
                    .as_ref()
                    .is_none_or(crate::provider::is_platform_compatible))
            .then_some((
                slot.local.as_str(),
                ImporterRoot {
                    index,
                    package: resolution.package.as_str(),
                },
            ))
        })
        .collect();
    let peer_projection = project_peer_context(
        &mut subset,
        &peer_context,
        &importer_roots,
        parsed_peers_cache,
    )?;
    let (mut peer_bindings, ambient_root_resolutions, mut peer_conflicts, split_edges) =
        match peer_projection {
            PeerProjectionOutcome::Projected(projection) => {
                (projection.0, projection.1, projection.2, None)
            }
            PeerProjectionOutcome::ProjectedNeedsSplit {
                bindings,
                ambient,
                conflicts,
                edges,
            } => (bindings, ambient, conflicts, Some(edges)),
            PeerProjectionOutcome::NeedsAmbientPeers(missing) => {
                return Ok(ImporterProjection::NeedsAmbientPeers(missing));
            }
            PeerProjectionOutcome::RequiresIsolatedResolution => {
                return Ok(ImporterProjection::RequiresIsolatedResolution);
            }
        };
    let mut ambient_peer_installs = Vec::with_capacity(ambient_root_resolutions.len());
    for (name, resolution) in ambient_root_resolutions {
        if let Some(&idx) = context.package_index.get(&resolution.target) {
            let canonical = union.packages[idx].package.canonical_name();
            if name != canonical {
                root_aliases.entry(name.clone()).or_insert(canonical);
            }
        }
        if root_resolutions.contains_key(&name) {
            // An undeclared root is resolved for another package, not as the
            // importer's own copy: the importer's automatic peer still holds
            // the name, as in an importer's own resolution.
            if slots
                .iter()
                .any(|slot| slot.local == name && !slot.declared)
            {
                ambient_peer_installs.push(name);
            }
            continue;
        }
        ambient_peer_installs.push(name.clone());
        if !skipped_optional_roots.contains(name.as_str()) {
            root_resolutions.insert(name, resolution);
        }
    }
    ambient_peer_installs.sort_unstable();

    let packages = if let Some(split_edges) = split_edges {
        let Some(split) = split_projected_importer_in_place(
            slots,
            &subset,
            &peer_context,
            &root_resolutions,
            &root_aliases,
            &ambient_peer_installs,
            &split_edges,
            &peer_bindings,
        ) else {
            tracing::debug!(
                importer_index,
                reason = "conflicting-ancestor-peer-contexts",
                "workspace union importer requires isolated resolution"
            );
            return Ok(ImporterProjection::RequiresIsolatedResolution);
        };
        peer_conflicts.extend(split.peer_conflicts);
        peer_conflicts.sort_by(|a, b| a.canonical.cmp(&b.canonical));
        root_resolutions = split.root_resolutions;
        split.packages
    } else {
        if context.union_sorted {
            subset.included_indices.sort_unstable();
        }
        let mut packages = subset
            .included_indices
            .iter()
            .copied()
            .map(|index| {
                let union_pkg = &union.packages[index];
                let projected_peers = peer_bindings.remove(&index).unwrap_or_default();
                let (peers, peer_targets) = if projected_peers.is_empty() {
                    (
                        ResolvedPackage::empty_peers(),
                        ResolvedPackage::empty_peer_targets(),
                    )
                } else if projected_peers.len() == union_pkg.peers.len()
                    && projected_peers.iter().zip(union_pkg.peers.iter()).all(
                        |((edge, target), union_edge)| {
                            edge == union_edge
                                && union_pkg.peer_targets.get(&edge.local_name) == Some(target)
                        },
                    )
                {
                    (
                        Arc::clone(&union_pkg.peers),
                        Arc::clone(&union_pkg.peer_targets),
                    )
                } else if let Some((cached_edges, cached_targets)) = last_peer_bindings
                    .get(index)
                    .and_then(Option::as_ref)
                    .filter(|(edges, targets)| {
                        projected_peers.len() == edges.len()
                            && projected_peers.iter().zip(edges.iter()).all(
                                |((edge, target), cached_edge)| {
                                    edge == cached_edge
                                        && targets.get(&edge.local_name) == Some(target)
                                },
                            )
                    })
                {
                    (Arc::clone(cached_edges), Arc::clone(cached_targets))
                } else {
                    let mut targets = HashMap::with_capacity(projected_peers.len());
                    let mut edges = Vec::with_capacity(projected_peers.len());
                    for (edge, target) in projected_peers {
                        targets.insert(edge.local_name.clone(), target);
                        edges.push(edge);
                    }
                    let edges: Arc<[lpm_common::PeerEdge]> = Arc::from(edges);
                    let targets = Arc::new(targets);
                    if let Some(slot) = last_peer_bindings.get_mut(index) {
                        *slot = Some((Arc::clone(&edges), Arc::clone(&targets)));
                    }
                    (edges, targets)
                };
                ResolvedPackage {
                    shared: Arc::clone(&union_pkg.shared),
                    peers,
                    peer_targets,
                    optional: !subset.is_required(index),
                }
            })
            .collect::<Vec<_>>();
        if !all_projected_packages_reachable(
            &packages,
            &subset.included_indices,
            union.packages.len(),
            context.package_index,
            &root_resolutions,
        ) {
            tracing::debug!(
                importer_index,
                reason = "unreachable-projected-package",
                "workspace union importer requires isolated resolution"
            );
            return Ok(ImporterProjection::RequiresIsolatedResolution);
        }
        if !context.union_sorted {
            packages.sort_by(|left, right| {
                left.package
                    .cmp_display(&right.package)
                    .then_with(|| left.version.cmp(&right.version))
            });
        }
        packages
    };
    let owned_hits = owned_overrides
        .as_ref()
        .map(OverrideSet::take_hits)
        .unwrap_or_default();
    let mut applied_overrides = Vec::new();
    if !union.applied_overrides.is_empty() || !owned_hits.is_empty() {
        let projected_by_id: HashMap<ResolutionNodeId, usize> = packages
            .iter()
            .enumerate()
            .map(|(i, pkg)| (pkg.resolution_id, i))
            .collect();
        let target_matches_pkg = |target_name: &str, expected_ver: &str, pkg: &ResolvedPackage| {
            if pkg.package.canonical_name() != target_name {
                return false;
            }
            match NpmVersion::parse(expected_ver) {
                Ok(parsed) => pkg.version == parsed,
                Err(_) => true,
            }
        };
        let filter_and_trim_hit = |hit: &OverrideHit| -> Option<OverrideHit> {
            let is_removal = hit.to_version == "-";
            let (target_name, expected_ver): (String, String) = if is_removal {
                (hit.package.clone(), String::new())
            } else if let Some(alias) = crate::ranges::parse_npm_alias(&hit.to_version) {
                (alias.target, alias.range)
            } else {
                (hit.package.clone(), hit.to_version.clone())
            };
            if let Some(via_parent) = hit.via_parent.as_deref() {
                let mut surviving_parent_versions: Vec<String> = Vec::new();
                let mut matched_parent = false;
                for pkg in &packages {
                    if pkg.package.canonical_name() != via_parent {
                        continue;
                    }
                    let ver_str = pkg.version.to_string();
                    if !hit.via_parent_versions.is_empty()
                        && !hit.via_parent_versions.contains(&ver_str)
                    {
                        continue;
                    }
                    if !is_removal {
                        let edge_matches = pkg
                            .dependency_targets
                            .values()
                            .chain(pkg.peer_targets.values())
                            .filter_map(|id| projected_by_id.get(id).map(|&i| &packages[i]))
                            .any(|child| target_matches_pkg(&target_name, &expected_ver, child));
                        if !edge_matches {
                            continue;
                        }
                    }
                    matched_parent = true;
                    if !hit.via_parent_versions.is_empty()
                        && !surviving_parent_versions.contains(&ver_str)
                    {
                        surviving_parent_versions.push(ver_str);
                    }
                }
                if !matched_parent {
                    return None;
                }
                let mut trimmed = hit.clone();
                if !hit.via_parent_versions.is_empty() {
                    trimmed.via_parent_versions = surviving_parent_versions;
                }
                Some(trimmed)
            } else if !hit.via_root_slots.is_empty() {
                let matching_slots: Vec<String> = slots
                    .iter()
                    .filter(|slot| hit.via_root_slots.contains(&slot.synthetic))
                    .map(|slot| slot.synthetic.clone())
                    .collect();
                if matching_slots.is_empty() {
                    return None;
                }
                if !is_removal
                    && !packages
                        .iter()
                        .any(|pkg| target_matches_pkg(&target_name, &expected_ver, pkg))
                {
                    return None;
                }
                let mut trimmed = hit.clone();
                trimmed.via_root_slots = matching_slots;
                Some(trimmed)
            } else if is_removal {
                Some(hit.clone())
            } else {
                packages
                    .iter()
                    .any(|pkg| target_matches_pkg(&target_name, &expected_ver, pkg))
                    .then(|| hit.clone())
            }
        };
        for hit in &union.applied_overrides {
            if let Some(trimmed) = filter_and_trim_hit(hit) {
                applied_overrides.push(trimmed);
            }
        }
        for hit in &owned_hits {
            if let Some(trimmed) = filter_and_trim_hit(hit)
                && !applied_overrides.contains(&trimmed)
            {
                applied_overrides.push(trimmed);
            }
        }
        crate::overrides::sort_override_hits(&mut applied_overrides);
    }

    let local_override_nodes: HashSet<lpm_common::ResolutionNodeId> =
        if union.local_override_nodes.is_empty() {
            HashSet::new()
        } else {
            packages
                .iter()
                .filter_map(|pkg| {
                    union
                        .local_override_nodes
                        .contains(&pkg.resolution_id)
                        .then_some(pkg.resolution_id)
                })
                .collect()
        };

    let override_warnings = if union.override_warnings.is_empty() {
        Vec::new()
    } else {
        let resolved_names: HashSet<String> = packages
            .iter()
            .map(|pkg| pkg.package.canonical_name())
            .collect();
        let resolved_ids: HashSet<lpm_common::ResolutionNodeId> =
            packages.iter().map(|pkg| pkg.resolution_id).collect();
        let slot_names: HashSet<&str> = slots.iter().map(|slot| slot.synthetic.as_str()).collect();
        let mut filtered: Vec<crate::overrides::OverrideWarning> = Vec::new();
        for warning in &union.override_warnings {
            let has_package = resolved_names.contains(warning.package.as_str());
            let applies =
                if warning.via_root_slots.is_empty() && warning.parent_resolution_ids.is_empty() {
                    has_package
                } else {
                    warning
                        .via_root_slots
                        .iter()
                        .any(|slot| slot_names.contains(slot.as_str()))
                        || (has_package
                            && warning
                                .parent_resolution_ids
                                .iter()
                                .any(|parent_id| resolved_ids.contains(parent_id)))
                };
            if applies && !filtered.contains(warning) {
                let via_root_slots = warning
                    .via_root_slots
                    .iter()
                    .filter(|slot| slot_names.contains(slot.as_str()))
                    .cloned()
                    .collect();
                let parent_resolution_ids = if has_package {
                    warning
                        .parent_resolution_ids
                        .iter()
                        .filter(|parent_id| resolved_ids.contains(parent_id))
                        .copied()
                        .collect()
                } else {
                    Vec::new()
                };
                filtered.push(crate::overrides::OverrideWarning {
                    raw_key: warning.raw_key.clone(),
                    source: warning.source,
                    package: warning.package.clone(),
                    target: warning.target.clone(),
                    reason: warning.reason.clone(),
                    via_root_slots,
                    parent_resolution_ids,
                });
            }
        }
        filtered
    };

    Ok(ImporterProjection::Projected(Box::new(ResolveResult {
        packages,
        cache: Arc::clone(&union.cache),
        applied_overrides,
        override_warnings,
        platform_skipped: union.platform_skipped,
        root_aliases,
        root_resolutions,
        local_override_nodes,
        ambient_peer_installs,
        removed_peers: HashSet::new(),
        peer_conflicts,
        stage_timing: Default::default(),
    })))
}

fn usize_to_u64_saturating(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn all_projected_packages_reachable(
    packages: &[ResolvedPackage],
    included_indices: &[usize],
    union_len: usize,
    package_index: &HashMap<ResolutionNodeId, usize>,
    root_resolutions: &HashMap<String, RootResolution>,
) -> bool {
    let mut pos_by_union = vec![usize::MAX; union_len];
    for (pos, &union_idx) in included_indices.iter().enumerate() {
        pos_by_union[union_idx] = pos;
    }
    let mut visited = vec![false; packages.len()];
    let mut visited_count = 0usize;
    let mut queue = VecDeque::with_capacity(root_resolutions.len());
    for root in root_resolutions.values() {
        let Some(&union_idx) = package_index.get(&root.target) else {
            return false;
        };
        let pos = pos_by_union[union_idx];
        if pos == usize::MAX {
            return false;
        }
        if !visited[pos] {
            visited[pos] = true;
            visited_count += 1;
            queue.push_back(pos);
        }
    }
    while let Some(pos) = queue.pop_front() {
        let package = &packages[pos];
        for target in package
            .dependency_targets
            .values()
            .chain(package.peer_targets.values())
        {
            let Some(&union_idx) = package_index.get(target) else {
                return false;
            };
            let child_pos = pos_by_union[union_idx];
            if child_pos == usize::MAX {
                return false;
            }
            if !visited[child_pos] {
                visited[child_pos] = true;
                visited_count += 1;
                queue.push_back(child_pos);
            }
        }
    }
    visited_count == packages.len()
}

fn add_dependency_closure(
    subset: &mut PackageSubset,
    seeds: Vec<(ResolutionNodeId, bool)>,
    packages: &[ResolvedPackage],
    package_index: &HashMap<ResolutionNodeId, usize>,
) -> bool {
    let mut queue = VecDeque::with_capacity(seeds.len());
    queue.extend(seeds);
    while let Some((identity, required_path)) = queue.pop_front() {
        let Some(&index) = package_index.get(&identity) else {
            return false;
        };
        let was_included = subset.insert_included(index);
        let became_required = required_path && subset.insert_required(index);
        if !was_included && !became_required {
            continue;
        }
        let package = &packages[index];
        for (local, _) in &package.dependencies {
            let Some(&target) = package.dependency_targets.get(local) else {
                return false;
            };
            let edge_required = required_path && !package.optional_dependencies.contains(local);
            queue.push_back((target, edge_required));
        }
    }
    true
}

type PeerProjection = (
    HashMap<usize, Vec<(lpm_common::PeerEdge, ResolutionNodeId)>>,
    HashMap<String, RootResolution>,
    Vec<super::PeerConflictReport>,
);

struct SplitProjectedImporter {
    packages: Vec<ResolvedPackage>,
    root_resolutions: HashMap<String, RootResolution>,
    peer_conflicts: Vec<super::PeerConflictReport>,
}

#[allow(clippy::too_many_arguments)]
fn split_projected_importer_in_place(
    slots: &[RootSlot],
    subset: &PackageSubset,
    context: &ImporterProjectionContext<'_>,
    root_resolutions: &HashMap<String, RootResolution>,
    root_aliases: &HashMap<String, String>,
    ambient_peer_installs: &[String],
    edges: &[EvaluatedPeerEdge],
    peer_bindings: &HashMap<usize, Vec<(lpm_common::PeerEdge, ResolutionNodeId)>>,
) -> Option<SplitProjectedImporter> {
    let union = context.union;
    let package_index = context.package_index;
    if !union.local_override_nodes.is_empty() || !union.override_warnings.is_empty() {
        return None;
    }
    let root_idx = union.packages.len();
    let mut included = subset.included_indices.clone();
    included.sort_unstable();
    let node_count = included.len() + 1;
    let Ok(_) = u32::try_from(node_count) else {
        return None;
    };

    let mut union_to_node_id = vec![0u32; union.packages.len()];
    for (pos, &union_idx) in included.iter().enumerate() {
        let pkg = &union.packages[union_idx];
        let canonical = CanonicalKey::from(&pkg.package);
        if !union.cache.contains_key(&canonical) {
            return None;
        }
        union_to_node_id[union_idx] = (pos + 1) as u32;
    }

    let mut root_deps = HashMap::with_capacity(slots.len());
    let mut optional_names = HashSet::new();
    let mut undeclared_names = HashSet::new();
    let mut declared_slot_names = HashSet::new();
    for slot in slots {
        root_deps.insert(slot.local.clone(), "*".to_string());
        if slot.optional {
            optional_names.insert(slot.local.clone());
        }
        if slot.declared {
            declared_slot_names.insert(slot.local.as_str());
        } else {
            undeclared_names.insert(slot.local.clone());
        }
    }
    for ambient_name in ambient_peer_installs {
        if !declared_slot_names.contains(ambient_name.as_str()) {
            undeclared_names.insert(ambient_name.clone());
        }
    }

    let mut root_dependencies =
        crate::resolve::RootDependencies::with_optional_names(root_deps, optional_names)
            .with_undeclared_names(undeclared_names)
            .with_own_peers(context.own_peers.cloned().unwrap_or_default());
    if let Some((root_name, root_ver)) = context.root_package {
        root_dependencies =
            root_dependencies.with_root_package(root_name.clone(), root_ver.clone());
    }

    let mut state = super::state::ResolveState::new_with_root_dependencies_and_policy(
        root_dependencies,
        context.overrides.clone(),
        true,
        context.policy.clone(),
    );
    state.root_aliases = root_aliases.clone();
    state.ambient_peer_installs = ambient_peer_installs.to_vec();

    // Node 0: synthetic project root.
    state.nodes.push(super::state::ResolvedNodeBuilder {
        canonical: CanonicalKey::Root,
        version: NpmVersion::new(0, 0, 0),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    state
        .resolved
        .insert(CanonicalKey::Root, vec![(NpmVersion::new(0, 0, 0), 0)]);

    for (pos, &union_idx) in included.iter().enumerate() {
        let node_id = (pos + 1) as u32;
        let pkg = &union.packages[union_idx];
        let canonical = CanonicalKey::from(&pkg.package);
        let self_platform_compatible = pkg
            .platform
            .as_ref()
            .is_none_or(crate::provider::is_platform_compatible);
        let mut children = Vec::with_capacity(pkg.dependency_targets.len());
        for (local, target_res_id) in &pkg.dependency_targets {
            let &child_union = package_index.get(target_res_id)?;
            let child_node = union_to_node_id[child_union];
            if child_node == 0 {
                return None;
            }
            children.push((local.clone(), child_node));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        state.nodes.push(super::state::ResolvedNodeBuilder {
            canonical: canonical.clone(),
            version: pkg.version.clone(),
            optional: !subset.is_required(union_idx),
            self_platform_compatible,
            host_materializable: self_platform_compatible,
            deferred_selected_event: None,
            children,
        });
        state
            .resolved
            .entry(canonical)
            .or_default()
            .push((pkg.version.clone(), node_id));
    }

    let mut root_children: Vec<(String, u32)> = Vec::with_capacity(root_resolutions.len());
    for (local, res) in root_resolutions {
        let &union_idx = package_index.get(&res.target)?;
        let child_node = union_to_node_id[union_idx];
        if child_node == 0 {
            return None;
        }
        root_children.push((local.clone(), child_node));
        state.root_children_set.insert(child_node);
        if declared_slot_names.contains(local.as_str()) {
            let canonical = state.nodes[child_node as usize].canonical.clone();
            let entry = state.declared_root_nodes.entry(canonical).or_default();
            if !entry.contains(&child_node) {
                entry.push(child_node);
            }
        }
    }
    root_children.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    state.nodes[0].children = root_children;

    for ambient_name in ambient_peer_installs {
        if let Some(res) = root_resolutions.get(ambient_name)
            && let Some(&union_idx) = package_index.get(&res.target)
        {
            let child_node = union_to_node_id[union_idx];
            if child_node != 0 {
                let node = &state.nodes[child_node as usize];
                state
                    .ambient_peer_providers
                    .entry((node.canonical.clone(), false))
                    .or_insert((node.version.clone(), Some(child_node)));
            }
        }
    }

    state.node_parents = vec![Vec::new(); state.nodes.len()];
    for parent in 0..state.nodes.len() {
        let children: Vec<u32> = state.nodes[parent]
            .children
            .iter()
            .map(|&(_, c)| c)
            .collect();
        for child in children {
            let parents = &mut state.node_parents[child as usize];
            if !parents.contains(&(parent as u32)) {
                parents.push(parent as u32);
            }
        }
    }

    for (&union_idx, bindings) in peer_bindings {
        if union_idx >= union_to_node_id.len() {
            continue;
        }
        let consumer_id = union_to_node_id[union_idx];
        if consumer_id == 0 {
            continue;
        }
        for (edge, target_res_id) in bindings {
            let &target_union = package_index.get(target_res_id)?;
            let target_id = union_to_node_id[target_union];
            if target_id == 0 {
                return None;
            }
            state.record_exact_peer_binding(consumer_id, edge.local_name.clone(), target_id);
        }
    }

    for edge in edges {
        if edge.consumer_idx == root_idx || edge.consumer_idx >= union_to_node_id.len() {
            continue;
        }
        let consumer_id = union_to_node_id[edge.consumer_idx];
        if consumer_id == 0 {
            continue;
        }
        state
            .recorded_peer_requirements
            .push(super::types::PeerRequirement {
                consumer: consumer_id,
                peer_name: edge.peer_name.clone(),
                canonical: CanonicalKey::from_dep_name(&edge.target),
                range: edge.range.clone(),
                optional: edge.optional,
                range_overridden: edge.overridden,
                from_local_override: false,
            });
    }

    super::peer_scope::split_peer_context_nodes(&mut state, &union.cache);

    let split_peer_conflicts = std::mem::take(&mut state.peer_conflicts);
    let new_root_resolutions = state.root_resolutions();
    let packages = state.into_resolved_packages(&union.cache, root_aliases);

    // Verify all packages are reachable from the split root resolutions.
    let pos_by_id: HashMap<ResolutionNodeId, usize> = packages
        .iter()
        .enumerate()
        .map(|(i, pkg)| (pkg.resolution_id, i))
        .collect();
    let mut visited = vec![false; packages.len()];
    let mut visited_count = 0usize;
    let mut queue = VecDeque::with_capacity(new_root_resolutions.len());
    for root in new_root_resolutions.values() {
        let &pos = pos_by_id.get(&root.target)?;
        if !visited[pos] {
            visited[pos] = true;
            visited_count += 1;
            queue.push_back(pos);
        }
    }
    while let Some(pos) = queue.pop_front() {
        let pkg = &packages[pos];
        for target in pkg
            .dependency_targets
            .values()
            .chain(pkg.peer_targets.values())
        {
            let &child_pos = pos_by_id.get(target)?;
            if !visited[child_pos] {
                visited[child_pos] = true;
                visited_count += 1;
                queue.push_back(child_pos);
            }
        }
    }
    if visited_count != packages.len() {
        return None;
    }

    Some(SplitProjectedImporter {
        packages,
        root_resolutions: new_root_resolutions,
        peer_conflicts: split_peer_conflicts,
    })
}

enum PeerProjectionOutcome {
    Projected(PeerProjection),
    ProjectedNeedsSplit {
        bindings: HashMap<usize, Vec<(lpm_common::PeerEdge, ResolutionNodeId)>>,
        ambient: HashMap<String, RootResolution>,
        conflicts: Vec<super::PeerConflictReport>,
        edges: Vec<EvaluatedPeerEdge>,
    },
    NeedsAmbientPeers(MissingPeerMetadata),
    RequiresIsolatedResolution,
}

#[derive(Clone)]
struct EvaluatedPeerEdge {
    consumer_idx: usize,
    peer_name: String,
    target: String,
    range: NpmRange,
    optional: bool,
    /// An override set [`Self::range`].
    overridden: bool,
    /// Bound to the importer's own declaration or to the version installed
    /// for the edge's group, which no later provider replaces, as the
    /// importer's own resolution binds a peer once.
    final_binding: bool,
    /// An optional edge no required consumer needed when the projection
    /// reached it, left unbound as the importer's own resolution leaves it.
    settled: bool,
    bound_target: Option<(String, ResolutionNodeId)>,
}

/// A root dependency of the importer a peer can bind to: one the host runs.
#[derive(Clone, Copy)]
struct ImporterRoot<'a> {
    index: usize,
    /// The package the root names, which an alias's local name doesn't.
    package: &'a str,
}

fn project_peer_context(
    subset: &mut PackageSubset,
    context: &ImporterProjectionContext<'_>,
    importer_roots: &HashMap<&str, ImporterRoot<'_>>,
    parsed_peers_cache: &mut [Option<Vec<ParsedUnionPeer>>],
) -> Result<PeerProjectionOutcome, ResolveError> {
    let union = context.union;
    let package_index = context.package_index;
    let importer_index = context.importer_index;
    let root_idx = union.packages.len();
    let mut parents_by_idx: Vec<Vec<usize>> = vec![Vec::new(); root_idx];
    for root in importer_roots.values() {
        let parents = &mut parents_by_idx[root.index];
        if !parents.contains(&root_idx) {
            parents.push(root_idx);
        }
    }
    let mut ancestor_scratch = super::peer_scope::PeerAncestorScratch::default();

    let mut ambient: HashMap<String, RootResolution> = HashMap::new();
    let mut ambient_providers: HashMap<String, (NpmVersion, ResolutionNodeId)> = HashMap::new();
    let mut conflicts: Vec<super::PeerConflictReport> = Vec::new();
    let mut edges: Vec<EvaluatedPeerEdge> = Vec::new();
    let mut edges_by_target: HashMap<String, Vec<usize>> = HashMap::new();
    let mut unbound_targets: HashSet<String> = HashSet::new();
    let mut processed_cursor = 0usize;
    let has_overrides = !context.overrides.is_empty();

    // Seed project-owned required peerDependencies as consumer-root edges.
    if let Some(own_peers) = context.own_peers {
        for (peer_name, specs) in own_peers {
            for raw_spec in specs {
                let (target, effective_range) = match crate::ranges::parse_npm_alias(raw_spec) {
                    Some(alias) => (alias.target, alias.range),
                    None => (peer_name.clone(), raw_spec.clone()),
                };
                if super::version::is_workspace_specifier(&effective_range) {
                    continue;
                }
                let Ok(range) = NpmRange::parse_registry_spec(&effective_range) else {
                    continue;
                };
                let edge_idx = edges.len();
                edges.push(EvaluatedPeerEdge {
                    consumer_idx: root_idx,
                    peer_name: peer_name.clone(),
                    target: target.clone(),
                    range,
                    optional: false,
                    overridden: false,
                    final_binding: false,
                    settled: false,
                    bound_target: None,
                });
                edges_by_target
                    .entry(target.clone())
                    .or_default()
                    .push(edge_idx);
                unbound_targets.insert(target);
            }
        }
    }

    let build_bindings = |edges: &[EvaluatedPeerEdge]| {
        let mut bindings = HashMap::<usize, Vec<(lpm_common::PeerEdge, ResolutionNodeId)>>::new();
        for edge in edges {
            if edge.consumer_idx == root_idx {
                continue;
            }
            if let Some((version, target_id)) = &edge.bound_target {
                bindings.entry(edge.consumer_idx).or_default().push((
                    lpm_common::PeerEdge::registry(&edge.peer_name, &edge.target, version)
                        .optional(edge.optional),
                    *target_id,
                ));
            }
        }
        normalize_peer_bindings(&mut bindings);
        bindings
    };

    let finalize_projection = |subset: &mut PackageSubset,
                               edges: &mut [EvaluatedPeerEdge],
                               parents_by_idx: &[Vec<usize>],
                               ancestor_scratch: &mut super::peer_scope::PeerAncestorScratch,
                               mut ambient: HashMap<String, RootResolution>,
                               mut conflicts: Vec<super::PeerConflictReport>|
     -> PeerProjectionOutcome {
        // Ensure every bound consumer-root `own_peers` edge is linked at the
        // importer's root under its requested local name (preserving aliases
        // and `is_direct = false` via `ambient`) and marked required in `subset`
        // so `--omit=optional` retains it.
        let mut own_peer_required_targets = Vec::new();
        let mut aliased_own_peer_targets: Vec<String> = Vec::new();
        for edge in edges.iter() {
            if edge.consumer_idx == root_idx
                && let Some((_, target_id)) = edge.bound_target
                && let Some(&target_idx) = package_index.get(&target_id)
            {
                own_peer_required_targets.push((target_id, true));
                if edge.peer_name != edge.target {
                    aliased_own_peer_targets.push(edge.target.clone());
                }
                if !importer_roots.contains_key(edge.peer_name.as_str()) {
                    let pkg = &union.packages[target_idx];
                    ambient
                        .entry(edge.peer_name.clone())
                        .or_insert_with(|| RootResolution {
                            target: target_id,
                            package: pkg.package.canonical_name(),
                            version: pkg.version.to_string(),
                        });
                }
            }
        }
        // If an aliased own peer (`"my-react": "npm:react@^18"`) was the only
        // consumer of `react`, do not also link an undeclared `react` at root.
        for canonical_target in aliased_own_peer_targets {
            let needed_by_canonical_name = edges.iter().any(|edge| {
                edge.bound_target.is_some()
                    && edge.target == canonical_target
                    && (edge.consumer_idx != root_idx || edge.peer_name == canonical_target)
            });
            if !needed_by_canonical_name {
                ambient.remove(&canonical_target);
            }
        }
        if !own_peer_required_targets.is_empty()
            && !add_dependency_closure(
                subset,
                own_peer_required_targets,
                &union.packages,
                package_index,
            )
        {
            return PeerProjectionOutcome::RequiresIsolatedResolution;
        }

        // Finalization: re-check any still-unbound optional edges against providers
        // that entered the subset in later passes, then fall back to an
        // out-of-range non-aliased declared root (preserving pnpm compat).
        for edge in edges.iter_mut() {
            if edge.bound_target.is_some() || edge.settled || !edge.optional {
                continue;
            }
            let target_info = union
                .cache
                .get(&CanonicalKey::from_dep_name(&edge.target))
                .map(Arc::as_ref);
            let found = find_union_ancestor_provider(
                ancestor_scratch,
                parents_by_idx,
                root_idx,
                subset,
                importer_roots,
                package_index,
                &union.packages,
                edge.consumer_idx,
                &edge.peer_name,
                &edge.target,
                &edge.range,
                edge.overridden,
                target_info,
            )
            .or_else(|| {
                newest_included_provider(
                    subset,
                    context.packages_by_canonical,
                    &union.packages,
                    &edge.target,
                    &edge.range,
                    target_info,
                )
            });
            if let Some(target) = found {
                edge.bound_target = Some(target);
                continue;
            }
            if super::peer_scope::should_bind_out_of_range_declared_root(
                edge.optional,
                edge.overridden,
                &edge.peer_name,
                &edge.target,
            ) && let Some(root) = importer_roots
                .get(edge.peer_name.as_str())
                .filter(|root| root.package == edge.target)
            {
                let pkg = &union.packages[root.index];
                edge.bound_target = Some((pkg.version.to_string(), pkg.resolution_id));
            }
        }

        // Multi-context guard: fast borrowed check for any canonical with >= 2
        // distinct versions in this importer's subset that is consumed as a
        // non-overridden peer BEFORE allocating local index tables.
        let has_multi_version_peer = {
            let mut first_ver: ahash::AHashMap<std::borrow::Cow<'_, str>, &NpmVersion> =
                ahash::AHashMap::new();
            let mut multi_ver: ahash::AHashSet<std::borrow::Cow<'_, str>> = ahash::AHashSet::new();
            for &union_idx in &subset.included_indices {
                let pkg = &union.packages[union_idx];
                let can = pkg.package.as_canonical_cow();
                match first_ver.get(&can) {
                    None => {
                        first_ver.insert(can, &pkg.version);
                    }
                    Some(prev) if **prev != pkg.version => {
                        multi_ver.insert(can);
                    }
                    Some(_) => {}
                }
            }
            !multi_ver.is_empty()
                && edges
                    .iter()
                    .any(|e| !e.overridden && multi_ver.contains(e.target.as_str()))
        };
        if has_multi_version_peer {
            let mut union_to_local = vec![usize::MAX; union.packages.len()];
            for (pos, &union_idx) in subset.included_indices.iter().enumerate() {
                union_to_local[union_idx] = pos;
            }
            let declared_roots: Vec<(String, usize)> = importer_roots
                .iter()
                .filter_map(|(&local, root)| {
                    let pos = union_to_local[root.index];
                    (pos != usize::MAX).then(|| (local.to_string(), pos))
                })
                .collect();
            // Traversal seeds include declared roots, ambient roots, AND any
            // undeclared / file: / local-override root entries that have no
            // in-subset parent (while `declared_roots` stays declared-only).
            let mut seed_set: Vec<usize> = declared_roots.iter().map(|(_, pos)| *pos).collect();
            for amb in ambient.values() {
                if let Some(&union_idx) = package_index.get(&amb.target) {
                    let pos = union_to_local[union_idx];
                    if pos != usize::MAX {
                        seed_set.push(pos);
                    }
                }
            }
            for (pos, &union_idx) in subset.included_indices.iter().enumerate() {
                let has_in_subset_parent = parents_by_idx[union_idx]
                    .iter()
                    .any(|&p| p != root_idx && union_to_local[p] != usize::MAX);
                if !has_in_subset_parent {
                    seed_set.push(pos);
                }
            }
            seed_set.sort_unstable();
            seed_set.dedup();

            let mut edges_by_local: Vec<Vec<(String, String, NpmRange, bool)>> =
                vec![Vec::new(); subset.included_indices.len()];
            for edge in edges.iter() {
                if edge.consumer_idx >= union_to_local.len() {
                    continue;
                }
                let pos = union_to_local[edge.consumer_idx];
                if pos != usize::MAX {
                    edges_by_local[pos].push((
                        edge.peer_name.clone(),
                        edge.target.clone(),
                        edge.range.clone(),
                        edge.overridden,
                    ));
                }
            }
            let needs_split = super::peer_scope::graph_has_conflicting_peer_contexts(
                subset.included_indices.len(),
                &declared_roots,
                &seed_set,
                |pos| {
                    let pkg = &union.packages[subset.included_indices[pos]];
                    pkg.dependency_targets
                        .iter()
                        .filter_map(|(local, target_id)| {
                            let child_union = *package_index.get(target_id)?;
                            let child_pos = union_to_local[child_union];
                            (child_pos != usize::MAX).then(|| (local.clone(), child_pos))
                        })
                        .collect()
                },
                |pos| {
                    union.packages[subset.included_indices[pos]]
                        .package
                        .canonical_name()
                },
                |pos| union.packages[subset.included_indices[pos]].version.clone(),
                |pos| edges_by_local[pos].clone(),
                |target_canonical, range, version| {
                    let key = CanonicalKey::from_dep_name(target_canonical);
                    union.cache.get(&key).map_or_else(
                        || range.satisfies(version),
                        |info| info.range_satisfies(range, version),
                    )
                },
            );
            if needs_split {
                let bindings = build_bindings(edges);
                conflicts.sort_by(|left, right| left.canonical.cmp(&right.canonical));
                return PeerProjectionOutcome::ProjectedNeedsSplit {
                    bindings,
                    ambient,
                    conflicts,
                    edges: edges.to_vec(),
                };
            }
        }

        let bindings = build_bindings(edges);
        conflicts.sort_by(|left, right| left.canonical.cmp(&right.canonical));
        PeerProjectionOutcome::Projected((bindings, ambient, conflicts))
    };

    loop {
        let mut new_positions = subset.included_indices[processed_cursor..].to_vec();
        new_positions.sort_unstable();
        let added_canonicals: HashSet<String> = if processed_cursor > 0 {
            new_positions
                .iter()
                .map(|&idx| union.packages[idx].package.canonical_name())
                .collect()
        } else {
            HashSet::new()
        };
        processed_cursor = subset.included_indices.len();

        for &idx in &new_positions {
            for target_id in union.packages[idx].dependency_targets.values() {
                if let Some(&child_idx) = package_index.get(target_id) {
                    let parents = &mut parents_by_idx[child_idx];
                    if !parents.contains(&idx) {
                        parents.push(idx);
                    }
                }
            }
        }

        for index in new_positions {
            let parsed_peers = parsed_peers_for_package(index, union, parsed_peers_cache)?;
            if parsed_peers.is_empty() {
                continue;
            }
            let package = &union.packages[index];
            for peer in parsed_peers {
                let (range, overridden) = if has_overrides {
                    let Some(range) = apply_projected_peer_override(
                        package,
                        &peer.target,
                        peer.range.clone(),
                        context.overrides,
                        context.policy,
                        &union.cache,
                        importer_index,
                    )?
                    else {
                        return Ok(PeerProjectionOutcome::RequiresIsolatedResolution);
                    };
                    range
                } else {
                    (peer.range.clone(), false)
                };
                let edge_idx = edges.len();
                edges.push(EvaluatedPeerEdge {
                    consumer_idx: index,
                    peer_name: peer.peer_name.clone(),
                    target: peer.target.clone(),
                    range,
                    optional: peer.optional,
                    overridden,
                    final_binding: false,
                    settled: false,
                    bound_target: None,
                });
                edges_by_target
                    .entry(peer.target.clone())
                    .or_default()
                    .push(edge_idx);
                unbound_targets.insert(peer.target.clone());
            }
        }

        // Re-open any unbound non-settled edges whose canonical just entered `subset`.
        for canonical in added_canonicals {
            let Some(edge_indices) = edges_by_target.get(&canonical) else {
                continue;
            };
            let target_info = union
                .cache
                .get(&CanonicalKey::from_dep_name(&canonical))
                .map(Arc::as_ref);
            for &edge_idx in edge_indices {
                let edge = &mut edges[edge_idx];
                if edge.final_binding || edge.settled || edge.bound_target.is_some() {
                    continue;
                }
                if let Some(found) = find_union_ancestor_provider(
                    &mut ancestor_scratch,
                    &parents_by_idx,
                    root_idx,
                    subset,
                    importer_roots,
                    package_index,
                    &union.packages,
                    edge.consumer_idx,
                    &edge.peer_name,
                    &edge.target,
                    &edge.range,
                    edge.overridden,
                    target_info,
                )
                .or_else(|| {
                    newest_included_provider(
                        subset,
                        context.packages_by_canonical,
                        &union.packages,
                        &edge.target,
                        &edge.range,
                        target_info,
                    )
                }) {
                    edge.bound_target = Some(found);
                }
            }
        }

        // Step 1-4: Resolve ancestor, root self-provide, and declared root
        // bindings using the shared peer-scope precedence.
        if !unbound_targets.is_empty() {
            let mut pre_targets = unbound_targets.iter().cloned().collect::<Vec<_>>();
            pre_targets.sort();
            for canonical in pre_targets {
                let Some(edge_indices) = edges_by_target.get(&canonical) else {
                    continue;
                };
                let target_info = union
                    .cache
                    .get(&CanonicalKey::from_dep_name(&canonical))
                    .map(Arc::as_ref);
                for &edge_idx in edge_indices {
                    let edge = &mut edges[edge_idx];
                    if edge.bound_target.is_some() || edge.settled {
                        continue;
                    }
                    // 1. Nearest compatible ancestor (for root, ONLY importer_roots).
                    if let Some(found) = find_union_ancestor_provider(
                        &mut ancestor_scratch,
                        &parents_by_idx,
                        root_idx,
                        subset,
                        importer_roots,
                        package_index,
                        &union.packages,
                        edge.consumer_idx,
                        &edge.peer_name,
                        &edge.target,
                        &edge.range,
                        edge.overridden,
                        target_info,
                    ) {
                        edge.bound_target = Some(found);
                        edge.final_binding = true;
                        continue;
                    }
                    // 2. Root self-provide.
                    if let Some((self_name, self_ver)) = context.root_package
                        && !edge.overridden
                        && edge.peer_name == *self_name
                        && edge.target == *self_name
                        && edge.range.satisfies(self_ver)
                    {
                        edge.settled = true;
                        continue;
                    }
                    // 3. Declared root (compatible or out-of-range fallback).
                    if !edge.overridden
                        && let Some(root) = importer_roots
                            .get(edge.peer_name.as_str())
                            .filter(|root| root.package == edge.target)
                    {
                        let pkg = &union.packages[root.index];
                        let declared_satisfies = target_info.map_or_else(
                            || edge.range.satisfies(&pkg.version),
                            |info| info.range_satisfies(&edge.range, &pkg.version),
                        );
                        if declared_satisfies {
                            edge.bound_target = Some((pkg.version.to_string(), pkg.resolution_id));
                            edge.final_binding = true;
                            continue;
                        }
                        if let Some(existing) = newest_included_provider(
                            subset,
                            context.packages_by_canonical,
                            &union.packages,
                            &edge.target,
                            &edge.range,
                            target_info,
                        ) {
                            edge.bound_target = Some(existing);
                            edge.final_binding = true;
                            continue;
                        }
                        if !edge.optional
                            && super::peer_scope::should_bind_out_of_range_declared_root(
                                edge.optional,
                                edge.overridden,
                                &edge.peer_name,
                                &edge.target,
                            )
                        {
                            edge.bound_target = Some((pkg.version.to_string(), pkg.resolution_id));
                            edge.final_binding = true;
                        }
                        // Optional out-of-range declared roots stay open until
                        // finalization so a compatible version entering later wins first.
                    }
                }
                if edge_indices.iter().all(|&idx| {
                    let e = &edges[idx];
                    e.bound_target.is_some() || e.settled
                }) {
                    unbound_targets.remove(&canonical);
                }
            }
        }

        if unbound_targets.is_empty() {
            return Ok(finalize_projection(
                subset,
                &mut edges,
                &parents_by_idx,
                &mut ancestor_scratch,
                ambient,
                conflicts,
            ));
        }

        let mut synthesized = Vec::new();
        let mut unfetched_histories = Vec::new();
        let mut canonical_names = unbound_targets.iter().cloned().collect::<Vec<_>>();
        canonical_names.sort();
        let mut pending_queue: VecDeque<String> = canonical_names.into_iter().collect();
        let mut in_queue: HashSet<String> = pending_queue.iter().cloned().collect();
        let mut deferred_this_pass: HashSet<String> = HashSet::new();

        // Build expanded provided peers map: single-version peer-target subset
        // nodes ∪ ambient_providers ∪ importer_roots (matching standalone peer.rs).
        let peer_targets_set: HashSet<&str> = edges_by_target.keys().map(String::as_str).collect();
        let mut provided_peers = build_union_provided_peers(
            subset,
            &union.packages,
            importer_roots,
            &ambient_providers,
            &peer_targets_set,
        );

        while let Some(canonical) = pending_queue.pop_front() {
            in_queue.remove(&canonical);
            let Some(edge_indices) = edges_by_target.get(&canonical) else {
                continue;
            };
            let target_info = union
                .cache
                .get(&CanonicalKey::from_dep_name(&canonical))
                .map(Arc::as_ref);
            let open = |edge: &EvaluatedPeerEdge| edge.bound_target.is_none() && !edge.settled;
            let mut group = edge_indices
                .iter()
                .copied()
                .filter(|&edge_idx| open(&edges[edge_idx]))
                .collect::<Vec<_>>();
            if group.is_empty() {
                unbound_targets.remove(&canonical);
                continue;
            }
            group.sort_by_key(|&edge_idx| edges[edge_idx].consumer_idx);

            // Ambient singleton guard (non-overridden only): reuse
            // already-established root-level ambient provider for non-overridden
            // requirements while letting explicitly overridden peer edges
            // resolve their own overridden range.
            if let Some((ambient_ver, ambient_target)) = ambient_providers.get(&canonical).cloned()
            {
                let (overridden_group, normal_group): (Vec<usize>, Vec<usize>) = group
                    .into_iter()
                    .partition(|&edge_idx| edges[edge_idx].overridden);
                if !normal_group.is_empty() {
                    let mut unsatisfied_list = Vec::new();
                    for &edge_idx in &normal_group {
                        let edge = &mut edges[edge_idx];
                        if edge.optional {
                            if super::peer_scope::optional_requirement_accepts_version(
                                &edge.range,
                                &ambient_ver,
                                target_info,
                            ) {
                                edge.bound_target = Some((ambient_ver.to_string(), ambient_target));
                            }
                        } else {
                            let ok = target_info.map_or_else(
                                || edge.range.satisfies(&ambient_ver),
                                |info| info.range_satisfies(&edge.range, &ambient_ver),
                            );
                            if !ok {
                                let consumer = if edge.consumer_idx == root_idx {
                                    context
                                        .root_package
                                        .map_or_else(|| "<root>".to_string(), |(n, _)| n.clone())
                                } else {
                                    union.packages[edge.consumer_idx].package.canonical_name()
                                };
                                unsatisfied_list.push((consumer, edge.range.to_string()));
                            }
                            edge.bound_target = Some((ambient_ver.to_string(), ambient_target));
                            edge.final_binding = true;
                        }
                    }
                    if !unsatisfied_list.is_empty() {
                        conflicts.push(super::PeerConflictReport {
                            canonical: canonical.clone(),
                            chosen_version: ambient_ver.to_string(),
                            unsatisfied_consumers: unsatisfied_list,
                        });
                    }
                }
                if overridden_group.is_empty() {
                    unbound_targets.remove(&canonical);
                    continue;
                }
                group = overridden_group;
            }

            let all_required_overridden = group
                .iter()
                .filter(|&&edge_idx| !edges[edge_idx].optional)
                .all(|&edge_idx| edges[edge_idx].overridden);

            let any_required = group.iter().any(|&edge_idx| !edges[edge_idx].optional);
            if !any_required || !context.auto_install_peers {
                // Bind any existing compatible copy in subset; do NOT mark
                // unbound optional edges as `settled` so later ambient closures
                // can still re-bind them.
                for &edge_idx in &group {
                    let edge = &mut edges[edge_idx];
                    if let Some(found) = newest_included_provider(
                        subset,
                        context.packages_by_canonical,
                        &union.packages,
                        &edge.target,
                        &edge.range,
                        target_info,
                    ) {
                        edge.bound_target = Some(found);
                        if !edge.optional {
                            edge.final_binding = true;
                        }
                    }
                }
                unbound_targets.remove(&canonical);
                continue;
            }

            // Check if ONE existing package in `subset` satisfies ALL required
            // consumers. Do NOT promote a private transitive copy into
            // `ambient_providers`.
            if let Some((chosen_ver, target_id)) = existing_subset_provider_satisfying_all_required(
                subset,
                context.packages_by_canonical,
                &union.packages,
                &canonical,
                &group,
                &edges,
                target_info,
            ) {
                for &edge_idx in &group {
                    let edge = &mut edges[edge_idx];
                    if edge.optional {
                        if super::peer_scope::optional_requirement_accepts_version(
                            &edge.range,
                            &chosen_ver,
                            target_info,
                        ) {
                            edge.bound_target = Some((chosen_ver.to_string(), target_id));
                        }
                    } else {
                        edge.bound_target = Some((chosen_ver.to_string(), target_id));
                        edge.final_binding = true;
                    }
                }
                provided_peers.insert(canonical.clone(), (canonical.clone(), chosen_ver));
                unbound_targets.remove(&canonical);
                continue;
            }

            // If multiple existing packages in `subset` collectively satisfy
            // EVERY required consumer, bind each consumer to its compatible
            // existing copy without synthesizing a new ambient install or
            // emitting a false PeerConflictReport.
            let existing_matches: Vec<(usize, Option<(String, ResolutionNodeId)>)> = group
                .iter()
                .map(|&edge_idx| {
                    let edge = &edges[edge_idx];
                    let found = newest_included_provider(
                        subset,
                        context.packages_by_canonical,
                        &union.packages,
                        &edge.target,
                        &edge.range,
                        target_info,
                    );
                    (edge_idx, found)
                })
                .collect();
            if existing_matches
                .iter()
                .all(|(edge_idx, found)| edges[*edge_idx].optional || found.is_some())
            {
                for (edge_idx, found) in existing_matches {
                    if let Some(found) = found {
                        let edge = &mut edges[edge_idx];
                        edge.bound_target = Some(found);
                        if !edge.optional {
                            edge.final_binding = true;
                        }
                    }
                }
                unbound_targets.remove(&canonical);
                continue;
            }

            let requirements: Vec<PeerRequirement> = group
                .iter()
                .map(|&edge_idx| {
                    let edge = &edges[edge_idx];
                    (
                        edge.consumer_idx,
                        edge.peer_name.clone(),
                        edge.range.clone(),
                        edge.optional,
                    )
                })
                .collect();
            let requirement_refs = requirements.iter().collect::<Vec<_>>();
            let key = CanonicalKey::from_dep_name(&canonical);
            let Some(info) = context.histories.info(&union.cache, &key) else {
                tracing::debug!(
                    importer_index,
                    peer = canonical,
                    reason = "no-ambient-peer-candidate",
                    "workspace union importer requires isolated resolution"
                );
                return Ok(PeerProjectionOutcome::RequiresIsolatedResolution);
            };

            // Dependency-order deferral: if the policy-preferred top candidate
            // has a required peer still pending in `in_queue`, defer once so
            // that peer resolves first.
            let can_defer = !all_required_overridden
                && !deferred_this_pass.contains(&canonical)
                && !in_queue.is_empty();
            let policy_top_ver = can_defer
                .then(|| {
                    let has_platform = info.has_platform_metadata();
                    let matches_required = |v: &NpmVersion| {
                        !info.is_version_refused(v)
                            && version_allowed_by_policy(&key, info, v, context.policy)
                            && (!has_platform || info.platform_is_compatible_for(v).unwrap_or(true))
                            && requirement_refs
                                .iter()
                                .filter(|r| !r.3)
                                .all(|r| info.range_satisfies(&r.2, v))
                    };
                    info.latest_version
                        .as_ref()
                        .filter(|v| matches_required(v))
                        .or_else(|| info.versions.iter().filter(|v| matches_required(v)).max())
                })
                .flatten();
            if let Some(top_ver) = policy_top_ver
                && crate::effective_deps::effective_peer_dependencies(info, top_ver)
                    .into_iter()
                    .flatten()
                    .any(|peer| {
                        if peer.optional {
                            return false;
                        }
                        let target_name = peer.alias.unwrap_or(peer.name);
                        target_name != canonical
                            && !provided_peers.contains_key(peer.name)
                            && in_queue.contains(target_name)
                    })
            {
                deferred_this_pass.insert(canonical.clone());
                in_queue.insert(canonical.clone());
                pending_queue.push_back(canonical);
                continue;
            }

            let (version, unsatisfied) = match select_union_peer_candidate(
                &canonical,
                &requirement_refs,
                [
                    context.declared_by_canonical.get(&canonical),
                    context.packages_by_canonical.get(&canonical),
                ],
                &union.packages,
                info,
                context.histories.obtainable(&canonical),
                context.overrides,
                context.policy,
                &provided_peers,
                context.workspace_specs,
            ) {
                UnionPeerCandidate::Selected {
                    version,
                    unsatisfied,
                } => (version, unsatisfied),
                UnionPeerCandidate::NeedsHistory => {
                    unfetched_histories.push(canonical);
                    continue;
                }
                UnionPeerCandidate::Unavailable => {
                    tracing::debug!(
                        importer_index,
                        peer = canonical,
                        reason = "no-ambient-peer-candidate",
                        "workspace union importer requires isolated resolution"
                    );
                    return Ok(PeerProjectionOutcome::RequiresIsolatedResolution);
                }
            };
            if !all_required_overridden && let Ok(parsed_ver) = NpmVersion::parse(&version) {
                provided_peers.insert(canonical.clone(), (canonical.clone(), parsed_ver));
            }
            if !unsatisfied.is_empty() {
                conflicts.push(super::PeerConflictReport {
                    canonical: canonical.clone(),
                    chosen_version: version.clone(),
                    unsatisfied_consumers: unsatisfied
                        .into_iter()
                        .map(|requirement| {
                            let consumer = if requirement.0 == root_idx {
                                context
                                    .root_package
                                    .map_or_else(|| "<root>".to_string(), |(n, _)| n.clone())
                            } else {
                                union.packages[requirement.0].package.canonical_name()
                            };
                            (consumer, requirement.2.to_string())
                        })
                        .collect(),
                });
            }
            synthesized.push(((canonical, version), group, all_required_overridden));
        }
        if !unfetched_histories.is_empty() {
            return Ok(PeerProjectionOutcome::NeedsAmbientPeers(
                MissingPeerMetadata {
                    artifacts: Vec::new(),
                    histories: unfetched_histories,
                },
            ));
        }
        if synthesized.is_empty() {
            return Ok(finalize_projection(
                subset,
                &mut edges,
                &parents_by_idx,
                &mut ancestor_scratch,
                ambient,
                conflicts,
            ));
        }
        let missing_ambient_peers = synthesized
            .iter()
            .filter_map(|(identity, _, _)| {
                (!context.artifact_index.contains_key(identity)).then_some(identity.clone())
            })
            .collect::<Vec<_>>();
        if !missing_ambient_peers.is_empty() {
            return Ok(PeerProjectionOutcome::NeedsAmbientPeers(
                MissingPeerMetadata {
                    artifacts: missing_ambient_peers,
                    histories: Vec::new(),
                },
            ));
        }
        let before = subset.len();
        let mut synthesized_targets = Vec::with_capacity(synthesized.len());
        for (identity, group, is_overridden_batch) in synthesized {
            let Some(targets) = context.artifact_index.get(&identity) else {
                unreachable!("missing ambient artifacts returned above");
            };
            let [target] = targets.as_slice() else {
                tracing::debug!(
                    importer_index,
                    package = identity.0,
                    version = identity.1,
                    candidates = targets.len(),
                    reason = "ambiguous-ambient-peer-target",
                    "workspace union importer requires isolated resolution"
                );
                return Ok(PeerProjectionOutcome::RequiresIsolatedResolution);
            };
            let chosen_info = union
                .cache
                .get(&CanonicalKey::from_dep_name(&identity.0))
                .map(Arc::as_ref);
            let parsed_ver = NpmVersion::parse(&identity.1).ok();
            // Required consumers bind unconditionally; optional consumers bind
            // only when the chosen version satisfies their range.
            for edge_idx in group {
                let edge = &mut edges[edge_idx];
                if edge.optional {
                    if parsed_ver.as_ref().is_some_and(|v| {
                        super::peer_scope::optional_requirement_accepts_version(
                            &edge.range,
                            v,
                            chosen_info,
                        )
                    }) {
                        edge.bound_target = Some((identity.1.clone(), *target));
                    }
                } else {
                    edge.bound_target = Some((identity.1.clone(), *target));
                    edge.final_binding = true;
                }
            }
            if !is_overridden_batch && let Some(v) = parsed_ver {
                ambient_providers.insert(identity.0.clone(), (v, *target));
            }
            unbound_targets.remove(&identity.0);
            ambient.entry(identity.0.clone()).or_insert(RootResolution {
                target: *target,
                package: identity.0,
                version: identity.1,
            });
            synthesized_targets.push((*target, true));
        }
        if !add_dependency_closure(subset, synthesized_targets, &union.packages, package_index) {
            return Ok(PeerProjectionOutcome::RequiresIsolatedResolution);
        }
        if subset.len() == before && !unbound_targets.is_empty() {
            tracing::debug!(
                importer_index,
                reason = "ambient-peer-closure-did-not-grow",
                "workspace union importer requires isolated resolution"
            );
            return Ok(PeerProjectionOutcome::RequiresIsolatedResolution);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn find_union_ancestor_provider(
    scratch: &mut super::peer_scope::PeerAncestorScratch,
    parents_by_idx: &[Vec<usize>],
    root_idx: usize,
    subset: &PackageSubset,
    importer_roots: &HashMap<&str, ImporterRoot<'_>>,
    package_index: &HashMap<ResolutionNodeId, usize>,
    packages: &[ResolvedPackage],
    consumer_idx: usize,
    peer_name: &str,
    target_canonical: &str,
    range: &NpmRange,
    overridden: bool,
    info: Option<&CachedPackageInfo>,
) -> Option<(String, ResolutionNodeId)> {
    if overridden || consumer_idx == root_idx {
        return None;
    }
    super::peer_scope::find_nearest_compatible_ancestor(
        scratch,
        root_idx + 1,
        root_idx,
        consumer_idx,
        |u, visit| {
            if let Some(parents) = parents_by_idx.get(u) {
                for &p in parents {
                    visit(p);
                }
            }
        },
        |anc| {
            if anc == root_idx {
                let root = importer_roots.get(peer_name)?;
                if root.package != target_canonical {
                    return None;
                }
                let pkg = &packages[root.index];
                let matches = info.map_or_else(
                    || range.satisfies(&pkg.version),
                    |info| info.range_satisfies(range, &pkg.version),
                );
                return matches.then_some((root.index, &pkg.version));
            }
            let target_id = packages[anc].dependency_targets.get(peer_name)?;
            let &child_idx = package_index.get(target_id)?;
            if !subset.contains(child_idx) {
                return None;
            }
            let child = &packages[child_idx];
            if child.package.canonical_name() != target_canonical
                || child
                    .platform
                    .as_ref()
                    .is_some_and(|platform| !crate::provider::is_platform_compatible(platform))
            {
                return None;
            }
            let matches = info.map_or_else(
                || range.satisfies(&child.version),
                |info| info.range_satisfies(range, &child.version),
            );
            matches.then_some((child_idx, &child.version))
        },
    )
    .map(|(idx, ver)| (ver.to_string(), packages[idx].resolution_id))
}

fn existing_subset_provider_satisfying_all_required(
    subset: &PackageSubset,
    packages_by_canonical: &HashMap<String, Vec<usize>>,
    packages: &[ResolvedPackage],
    canonical: &str,
    group: &[usize],
    edges: &[EvaluatedPeerEdge],
    info: Option<&CachedPackageInfo>,
) -> Option<(NpmVersion, ResolutionNodeId)> {
    let candidates = packages_by_canonical.get(canonical)?;
    for &index in candidates {
        let package = &packages[index];
        if !subset.contains(index)
            || package
                .platform
                .as_ref()
                .is_some_and(|platform| !crate::provider::is_platform_compatible(platform))
        {
            continue;
        }
        let satisfies_all = group.iter().all(|&edge_idx| {
            let edge = &edges[edge_idx];
            edge.optional
                || info.map_or_else(
                    || edge.range.satisfies(&package.version),
                    |info| info.range_satisfies(&edge.range, &package.version),
                )
        });
        if satisfies_all {
            return Some((package.version.clone(), package.resolution_id));
        }
    }
    None
}

fn build_union_provided_peers(
    subset: &PackageSubset,
    packages: &[ResolvedPackage],
    importer_roots: &HashMap<&str, ImporterRoot<'_>>,
    ambient_providers: &HashMap<String, (NpmVersion, ResolutionNodeId)>,
    peer_target_canonicals: &HashSet<&str>,
) -> HashMap<String, (String, NpmVersion)> {
    let mut single_version: HashMap<String, Option<NpmVersion>> = HashMap::new();
    for &idx in &subset.included_indices {
        let pkg = &packages[idx];
        if pkg
            .platform
            .as_ref()
            .is_some_and(|p| !crate::provider::is_platform_compatible(p))
        {
            continue;
        }
        let can = pkg.package.as_canonical_cow();
        if !peer_target_canonicals.contains(can.as_ref()) {
            continue;
        }
        let name = can.into_owned();
        match single_version.get_mut(&name) {
            None => {
                single_version.insert(name, Some(pkg.version.clone()));
            }
            Some(slot) => {
                if slot.as_ref().is_some_and(|v| v != &pkg.version) {
                    *slot = None;
                }
            }
        }
    }
    let mut provided = HashMap::with_capacity(
        importer_roots.len() + ambient_providers.len() + single_version.len().min(32),
    );
    for (name, ver) in single_version {
        if let Some(ver) = ver {
            provided.insert(name.clone(), (name, ver));
        }
    }
    for (name, (ver, _)) in ambient_providers {
        provided.insert(name.clone(), (name.clone(), ver.clone()));
    }
    for (&local, root) in importer_roots {
        provided.insert(
            local.to_string(),
            (
                root.package.to_string(),
                packages[root.index].version.clone(),
            ),
        );
    }
    provided
}

fn apply_projected_peer_override(
    consumer: &ResolvedPackage,
    target: &str,
    range: NpmRange,
    overrides: &OverrideSet,
    policy: &ResolverPolicy,
    cache: &HashMap<CanonicalKey, Arc<CachedPackageInfo>>,
    importer_index: usize,
) -> Result<Option<(NpmRange, bool)>, ResolveError> {
    if !overrides.may_match_package(target) {
        return Ok(Some((range, false)));
    }
    let canonical = CanonicalKey::from_dep_name(target);
    let Some(info) = cache.get(&canonical) else {
        tracing::debug!(
            importer_index,
            peer = target,
            reason = "peer-override-metadata-missing",
            "workspace union importer requires isolated resolution"
        );
        return Ok(None);
    };
    let natural = match find_best_version_with_policy(&canonical, info, &range, policy) {
        VersionPick::Picked(version) => Some(version),
        _ => None,
    };
    let parent = consumer.package.canonical_name();
    let Some(entry) = overrides
        .find_match_with_parent_version(
            target,
            natural.as_ref(),
            Some(&parent),
            Some(&consumer.version),
        )
        .cloned()
    else {
        return Ok(Some((range, false)));
    };
    if entry.target.is_local_version() {
        tracing::debug!(
            importer_index,
            peer = target,
            reason = "local-override-peer",
            "workspace union importer requires isolated resolution"
        );
        return Ok(None);
    }
    let forced = match select_override_target(&canonical, info, &entry.target, policy) {
        Ok(forced) => forced,
        Err(rejection) => {
            tracing::warn!(
                "override {} could not select target {} for peer {}: {}",
                entry.raw_key,
                entry.target.raw(),
                target,
                rejection,
            );
            return Ok(Some((range, false)));
        }
    };
    let forced_range = NpmRange::parse(&forced.to_string()).map_err(|error| {
        ResolveError::Internal(format!(
            "override produced invalid peer version range '{forced}' for {target}: {error}"
        ))
    })?;
    if let Some(hit) = OverrideHit::changed_selection(
        &entry,
        target.to_string(),
        natural.as_ref(),
        &forced,
        Some(&parent),
    ) {
        overrides.record_hit(hit.with_parent_version(Some(&consumer.version)));
    }
    Ok(Some((forced_range, true)))
}

fn newest_included_provider(
    subset: &PackageSubset,
    packages_by_canonical: &HashMap<String, Vec<usize>>,
    packages: &[ResolvedPackage],
    canonical: &str,
    range: &NpmRange,
    info: Option<&CachedPackageInfo>,
) -> Option<(String, ResolutionNodeId)> {
    let candidates = packages_by_canonical.get(canonical)?;
    for &index in candidates {
        let package = &packages[index];
        if !subset.contains(index)
            || package
                .platform
                .as_ref()
                .is_some_and(|platform| !crate::provider::is_platform_compatible(platform))
        {
            continue;
        }
        let matches = info.map_or_else(
            || range.satisfies(&package.version),
            |info| info.range_satisfies(range, &package.version),
        );
        if matches {
            return Some((package.version.to_string(), package.resolution_id));
        }
    }
    None
}

/// Which versions a tier accepts, and the consumers they must satisfy.
type PeerTier<'f, 'r> = (
    &'f dyn Fn(&crate::NpmVersion) -> bool,
    &'f [&'r PeerRequirement],
);

enum UnionPeerCandidate<'a> {
    Selected {
        version: String,
        unsatisfied: Vec<&'a PeerRequirement>,
    },
    /// The union holds only some of the package's versions, such as the one
    /// another importer pinned, and the choice may depend on the rest.
    NeedsHistory,
    Unavailable,
}

/// The version an importer's missing peer is installed at, for every
/// consumer of the group that is still unbound, optional ones included, in
/// the order the importer's own resolution tries them:
///
/// 1. A version whose own peers accept what the importer declares, for every
///    consumer, then for the required ones; then any version, likewise. pnpm
///    and Bun would add a second copy or a mismatched one otherwise.
/// 2. Within each, a version the workspace already uses: one an importer
///    declares, then one any importer resolved, ranked by how many of the
///    workspace's specs accept it, then `latest`, then the newest; and only
///    then the registry's, `latest` first.
/// 3. The version satisfying the most required consumers.
///
/// Partial metadata that can't settle a choice asks for the whole history,
/// unless it can't be fetched.
#[allow(clippy::too_many_arguments)]
fn select_union_peer_candidate<'a>(
    canonical: &str,
    requirements: &[&'a PeerRequirement],
    workspace_candidates: [Option<&Vec<usize>>; 2],
    packages: &[ResolvedPackage],
    info: &CachedPackageInfo,
    history_obtainable: bool,
    overrides: &OverrideSet,
    policy: &ResolverPolicy,
    provided_peers: &HashMap<String, (String, NpmVersion)>,
    workspace_specs: Option<&WorkspaceSpecs>,
) -> UnionPeerCandidate<'a> {
    let canonical_key = CanonicalKey::from_dep_name(canonical);
    let required = requirements
        .iter()
        .copied()
        .filter(|requirement| !requirement.3)
        .collect::<Vec<_>>();
    let usable_for = |version: &crate::NpmVersion, relax_age: bool| {
        if info.is_version_refused(version) {
            return false;
        }
        let allowed = if relax_age {
            crate::provider::version_allowed_by_policy_non_strict_fallback(
                &canonical_key,
                info,
                version,
                policy,
            )
        } else {
            version_allowed_by_policy(&canonical_key, info, version, policy)
        };
        allowed
            && (!info.has_platform_metadata()
                || info.platform_is_compatible_for(version).unwrap_or(true))
    };
    let satisfies = |reqs: &[&PeerRequirement], version: &crate::NpmVersion| {
        reqs.iter()
            .all(|requirement| info.range_satisfies(&requirement.2, version))
    };
    let verdicts = super::peer::PeerRangeVerdicts::default();
    let compatible = |version: &crate::NpmVersion| {
        super::peer::peers_accept_provided(
            info,
            version,
            |name| {
                provided_peers
                    .get(name)
                    .map(|(pkg, ver)| (pkg.as_str(), ver))
            },
            &verdicts,
        )
    };
    let any = |_: &crate::NpmVersion| true;
    let mut tiers: Vec<PeerTier<'_, '_>> = Vec::with_capacity(4);
    tiers.push((&compatible, requirements));
    if required.len() < requirements.len() {
        tiers.push((&compatible, &required));
    }
    tiers.push((&any, requirements));
    if required.len() < requirements.len() {
        tiers.push((&any, &required));
    }

    let workspace_ranges = workspace_specs
        .and_then(|specs| specs.ranges(&canonical_key))
        .unwrap_or_default();
    let partial = !info.versions_complete && history_obtainable;
    // Partial metadata may lack `latest`, which only the whole history names.
    let latest_unknown = partial && info.latest_version.is_none();
    let rank = |version: &crate::NpmVersion| {
        (
            workspace_ranges
                .iter()
                .filter(|range| info.range_satisfies(range, version))
                .count(),
            info.latest_version.as_ref() == Some(version),
        )
    };
    // `Err` when two versions tie on the specs and only `latest`, which the
    // partial metadata lacks, would decide.
    let workspace_pick = |accept: &dyn Fn(&crate::NpmVersion) -> bool,
                          reqs: &[&PeerRequirement],
                          relax_age: bool|
     -> Result<Option<&crate::NpmVersion>, ()> {
        for candidates in workspace_candidates.iter().flatten() {
            let mut best: Option<(&crate::NpmVersion, (usize, bool))> = None;
            let mut tied = false;
            for version in candidates.iter().map(|&index| &packages[index].version) {
                if best.is_some_and(|(chosen, _)| chosen == version)
                    || !satisfies(reqs, version)
                    || !usable_for(version, relax_age)
                    || !accept(version)
                {
                    continue;
                }
                let version_rank = rank(version);
                match best {
                    Some((chosen, chosen_rank))
                        if (version_rank, version) <= (chosen_rank, chosen) =>
                    {
                        tied |= version_rank.0 == chosen_rank.0;
                    }
                    Some((_, chosen_rank)) => {
                        tied = version_rank.0 == chosen_rank.0;
                        best = Some((version, version_rank));
                    }
                    None => best = Some((version, version_rank)),
                }
            }
            if let Some((version, _)) = best {
                return if tied && latest_unknown {
                    Err(())
                } else {
                    Ok(Some(version))
                };
            }
        }
        Ok(None)
    };
    let preferred_locked = policy.preferred_versions_for(&canonical_key);
    let preferred_latest_for = |reqs: &[&PeerRequirement]| {
        info.latest_version.as_ref().filter(|latest| {
            !info.is_version_refused(latest)
                && reqs
                    .iter()
                    .any(|requirement| info.range_satisfies(&requirement.2, latest))
        })
    };
    let preserve_deprecated_latest_for =
        |reqs: &[&PeerRequirement]| reqs.iter().any(|requirement| requirement.2.is_latest_tag());
    // Versions known from partial metadata can be chosen only where nothing
    // the history holds could rank above them or change what's allowed.
    let policy_allows_partial = !policy.trust_policy_applies_to_package(&canonical_key)
        && !policy.time_cutoff_applies_to_package(&canonical_key)
        && (overrides.is_empty() || !overrides.may_match_package(canonical));
    let known_versions_settle = !partial || (preferred_locked.is_none() && policy_allows_partial);
    let selected = |version: &crate::NpmVersion| UnionPeerCandidate::Selected {
        version: version.to_string(),
        unsatisfied: Vec::new(),
    };
    let age_passes: &[bool] = if policy.release_age_strict() {
        &[false]
    } else {
        &[false, true]
    };
    for &relax_age in age_passes {
        for &(accept, reqs) in &tiers {
            let Ok(workspace_version) = workspace_pick(accept, reqs, relax_age) else {
                return UnionPeerCandidate::NeedsHistory;
            };
            if let Some(version) = workspace_version {
                return selected(version);
            }
            let preferred_settles_tier = partial
                && policy_allows_partial
                && preferred_locked.is_some_and(|list| {
                    list.iter()
                        .find(|version| satisfies(reqs, version) && accept(version))
                        .is_some_and(|top| info.contains_version(top) && usable_for(top, relax_age))
                });
            let preferred_latest = preferred_latest_for(reqs);
            let preserve_deprecated_latest = preserve_deprecated_latest_for(reqs);
            let registry_version = find_union_registry_version(
                info,
                preferred_locked,
                preferred_latest,
                preserve_deprecated_latest,
                |version| {
                    satisfies(reqs, version) && usable_for(version, relax_age) && accept(version)
                },
            );
            if partial
                && ((!known_versions_settle && !preferred_settles_tier)
                    || registry_version.is_none())
            {
                return UnionPeerCandidate::NeedsHistory;
            }
            if let Some(version) = registry_version {
                return selected(version);
            }
        }
    }
    let required_preferred_latest = preferred_latest_for(&required);
    let required_preserve_deprecated_latest = preserve_deprecated_latest_for(&required);
    for &relax_age in age_passes {
        let mut best = None::<(&crate::NpmVersion, usize)>;
        let _ = for_each_union_registry_version(
            info,
            preferred_locked,
            required_preferred_latest,
            required_preserve_deprecated_latest,
            |candidate| {
                if !usable_for(candidate, relax_age) {
                    return std::ops::ControlFlow::<()>::Continue(());
                }
                let hits = required
                    .iter()
                    .filter(|requirement| info.range_satisfies(&requirement.2, candidate))
                    .count();
                if hits == 0 {
                    return std::ops::ControlFlow::Continue(());
                }
                if best.as_ref().is_none_or(|(_, best_hits)| hits > *best_hits) {
                    best = Some((candidate, hits));
                }
                std::ops::ControlFlow::Continue(())
            },
        );
        if let Some((version, _)) = best {
            return UnionPeerCandidate::Selected {
                version: version.to_string(),
                unsatisfied: required
                    .iter()
                    .copied()
                    .filter(|requirement| !info.range_satisfies(&requirement.2, version))
                    .collect(),
            };
        }
    }
    UnionPeerCandidate::Unavailable
}

fn find_union_registry_version<'a>(
    info: &'a CachedPackageInfo,
    preferred_locked: Option<&'a [crate::NpmVersion]>,
    preferred_latest: Option<&'a crate::NpmVersion>,
    preserve_deprecated_latest: bool,
    mut pred: impl FnMut(&crate::NpmVersion) -> bool,
) -> Option<&'a crate::NpmVersion> {
    match for_each_union_registry_version(
        info,
        preferred_locked,
        preferred_latest,
        preserve_deprecated_latest,
        |candidate| {
            if pred(candidate) {
                std::ops::ControlFlow::Break(candidate)
            } else {
                std::ops::ControlFlow::Continue(())
            }
        },
    ) {
        std::ops::ControlFlow::Break(found) => Some(found),
        std::ops::ControlFlow::Continue(()) => None,
    }
}

fn for_each_union_registry_version<'a, B>(
    info: &'a CachedPackageInfo,
    preferred_locked: Option<&'a [crate::NpmVersion]>,
    preferred_latest: Option<&'a crate::NpmVersion>,
    preserve_deprecated_latest: bool,
    mut visit: impl FnMut(&'a crate::NpmVersion) -> std::ops::ControlFlow<B>,
) -> std::ops::ControlFlow<B> {
    if let Some(preferred) = preferred_locked {
        for candidate in preferred {
            if info.contains_version(candidate) {
                visit(candidate)?;
            }
        }
    }
    let already_preferred = |candidate: &crate::NpmVersion| {
        preferred_locked.is_some_and(|list| list.contains(candidate))
    };
    if !info.has_deprecated_versions() {
        if let Some(latest) = preferred_latest
            && !already_preferred(latest)
        {
            visit(latest)?;
        }
        for candidate in info.versions.iter() {
            if preferred_latest != Some(candidate) && !already_preferred(candidate) {
                visit(candidate)?;
            }
        }
        return std::ops::ControlFlow::Continue(());
    }
    let is_demoted_deprecated = |candidate: &crate::NpmVersion| {
        info.is_version_deprecated(candidate)
            && !(preserve_deprecated_latest && preferred_latest == Some(candidate))
    };
    // Non-deprecated versions first, deprecated versions as fallback.
    for pass_deprecated in [false, true] {
        if let Some(latest) = preferred_latest
            && !already_preferred(latest)
            && is_demoted_deprecated(latest) == pass_deprecated
        {
            visit(latest)?;
        }
        for candidate in info.versions.iter() {
            if preferred_latest != Some(candidate)
                && !already_preferred(candidate)
                && is_demoted_deprecated(candidate) == pass_deprecated
            {
                visit(candidate)?;
            }
        }
    }
    std::ops::ControlFlow::Continue(())
}

fn normalize_peer_bindings(
    bindings: &mut HashMap<usize, Vec<(lpm_common::PeerEdge, ResolutionNodeId)>>,
) {
    for values in bindings.values_mut() {
        values.sort_by(|left, right| left.0.local_name.cmp(&right.0.local_name));
        values.dedup();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::CachedDistInfo;

    #[test]
    fn a_union_resolution_error_names_the_members_own_dependency() {
        let slots = vec![
            None,
            Some(vec![RootSlot {
                synthetic: "lpm-workspace-root-1-0".to_string(),
                local: "core-dep".to_string(),
                target: "core-dep".to_string(),
                optional: false,
                alias: false,
                declared: true,
            }]),
        ];
        let error = ResolveError::Resolution(Box::new(lpm_common::ResolutionErrorContext {
            package: "core-dep".to_string(),
            requested: "1.0.0".to_string(),
            dependency: "lpm-workspace-root-1-0".to_string(),
            required_by: None,
            kind: lpm_common::ResolutionFailureKind::FetchFailed,
            reason: "was not found".to_string(),
            available_versions: None,
            newest_version: None,
            derivation: None,
        }));

        let ResolveError::Resolution(context) = naming_member_dependencies(error, &slots) else {
            panic!("the error keeps its kind");
        };
        assert_eq!(context.dependency, "core-dep");
    }

    #[test]
    fn a_root_dependency_that_does_not_parse_is_named_without_its_url_secrets() {
        let roots = [RootDependencies::required(HashMap::from([(
            "widget".to_string(),
            "github:lpm-test-user:lpm-test-secret@example.invalid/x".to_string(),
        )]))];

        let Err(ResolveError::Internal(message)) = union_root_dependencies(&roots) else {
            panic!("an unparseable root dependency must fail");
        };
        assert!(message.contains("\"widget\" ('…')"), "{message}");
        for secret in ["lpm-test-user", "lpm-test-secret"] {
            assert!(!message.contains(secret), "{message}");
        }
    }

    type DependencyFixture<'a> = (&'a str, &'a str);
    type PackageFixture<'a> = (
        &'a str,
        &'a [DependencyFixture<'a>],
        &'a [DependencyFixture<'a>],
    );

    fn manifest(
        (version, dependencies, peers): &PackageFixture<'_>,
    ) -> crate::provider::ManifestVersion {
        crate::provider::ManifestVersion {
            version: crate::NpmVersion::parse(version).unwrap(),
            dependencies: dependencies
                .iter()
                .map(|(name, range)| crate::provider::ManifestDependency {
                    name: (*name).to_owned(),
                    range: (*range).to_owned(),
                    alias: None,
                    optional: false,
                    bundled: false,
                })
                .collect(),
            peer_dependencies: peers
                .iter()
                .map(|(name, range)| crate::provider::ManifestPeerDependency {
                    name: (*name).to_owned(),
                    range: (*range).to_owned(),
                    alias: None,
                    optional: false,
                })
                .collect(),
            node_engine: None,
            platform: None,
            dist: CachedDistInfo::default(),
        }
    }

    fn cached_package(versions: &[PackageFixture<'_>]) -> Arc<CachedPackageInfo> {
        let manifests = versions.iter().map(manifest).collect::<Vec<_>>();
        let latest_version = manifests.first().map(|manifest| manifest.version.clone());
        Arc::new(CachedPackageInfo::from_manifest_versions(
            None,
            true,
            true,
            HashSet::new(),
            HashSet::new(),
            true,
            latest_version,
            manifests,
        ))
    }

    fn cached_package_with_publish_time(name: &str, published_at: &str) -> Arc<CachedPackageInfo> {
        let mut info = cached_package(&[("1.0.0", &[], &[])]);
        assert!(
            Arc::make_mut(&mut info).update_manifest_version("1.0.0", |manifest| {
                manifest.dist.published_at = Some(published_at.to_string());
                manifest.dist.published_at_unix = crate::policy::parse_npm_time_unix(published_at);
            }),
            "{name} fixture should contain 1.0.0"
        );
        info
    }

    async fn resolve_roots_with_policies(
        roots: Vec<RootDependencies>,
        cache_entries: Vec<(&str, Arc<CachedPackageInfo>)>,
        policies: Vec<ResolverPolicy>,
    ) -> WorkspaceResolveOutcome {
        resolve_roots_with_policies_and_overrides(
            roots,
            cache_entries,
            policies,
            OverrideSet::empty(),
        )
        .await
    }

    async fn resolve_roots_with_policies_and_overrides(
        roots: Vec<RootDependencies>,
        cache_entries: Vec<(&str, Arc<CachedPackageInfo>)>,
        policies: Vec<ResolverPolicy>,
        overrides: OverrideSet,
    ) -> WorkspaceResolveOutcome {
        resolve_roots_with_client(
            RegistryClient::new().with_cache_dir(None),
            roots,
            cache_entries,
            policies,
            overrides,
        )
        .await
    }

    async fn resolve_roots_with_client(
        client: RegistryClient,
        roots: Vec<RootDependencies>,
        cache_entries: Vec<(&str, Arc<CachedPackageInfo>)>,
        policies: Vec<ResolverPolicy>,
        overrides: OverrideSet,
    ) -> WorkspaceResolveOutcome {
        let cache: SharedCache = Arc::new(dashmap::DashMap::new());
        for (name, info) in cache_entries {
            cache.insert(CanonicalKey::from_dep_name(name), info);
        }
        resolve_greedy_fused_workspace_with_cache_options_and_policy(
            Arc::new(client),
            roots,
            overrides,
            RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
            8,
            cache,
            true,
            true,
            policies,
            None,
            None,
        )
        .await
        .unwrap()
    }

    async fn resolve_roots(
        roots: Vec<RootDependencies>,
        cache_entries: Vec<(&str, Arc<CachedPackageInfo>)>,
    ) -> Vec<ResolveResult> {
        let policies = vec![ResolverPolicy::default(); roots.len()];
        let outcome = resolve_roots_with_policies(roots, cache_entries, policies).await;
        match outcome {
            WorkspaceResolveOutcome::Projected { results, .. } => results
                .into_iter()
                .map(|result| result.expect("fixture projection should remain union-compatible"))
                .collect(),
            WorkspaceResolveOutcome::RequiresIsolatedResolution => {
                panic!("fixture should support union projection")
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_resolution_projects_only_each_importers_dependency_closure() {
        let roots = vec![
            RootDependencies::required(HashMap::from([
                ("shared".to_string(), "^1.0.0".to_string()),
                ("web-only".to_string(), "^2.0.0".to_string()),
            ])),
            RootDependencies::required(HashMap::from([(
                "shared".to_string(),
                "^1.0.0".to_string(),
            )])),
        ];
        let results = resolve_roots(
            roots,
            vec![
                ("shared", cached_package(&[("1.0.0", &[], &[])])),
                ("web-only", cached_package(&[("2.0.0", &[], &[])])),
            ],
        )
        .await;

        let package_names = results
            .iter()
            .map(|result| {
                result
                    .packages
                    .iter()
                    .map(|package| package.package.canonical_name())
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            package_names,
            vec![
                vec!["shared".to_string(), "web-only".to_string()],
                vec!["shared".to_string()],
            ]
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_projection_shares_metadata_cache_allocation_across_importers() {
        let results = resolve_roots(
            vec![
                RootDependencies::required(HashMap::from([(
                    "shared".to_string(),
                    "^1.0.0".to_string(),
                )])),
                RootDependencies::required(HashMap::from([(
                    "shared".to_string(),
                    "^1.0.0".to_string(),
                )])),
            ],
            vec![("shared", cached_package(&[("1.0.0", &[], &[])]))],
        )
        .await;

        let canonical = CanonicalKey::from_dep_name("shared");
        let first = results[0]
            .cache
            .get(&canonical)
            .expect("first projection retains shared metadata");
        let second = results[1]
            .cache
            .get(&canonical)
            .expect("second projection retains shared metadata");
        assert!(
            Arc::ptr_eq(&results[0].cache, &results[1].cache),
            "workspace projections must share the cache map instead of cloning every entry per importer"
        );
        assert!(Arc::ptr_eq(first, second));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_resolution_preserves_conflicting_root_versions_per_importer() {
        let roots = vec![
            RootDependencies::required(HashMap::from([(
                "shared".to_string(),
                "^1.0.0".to_string(),
            )])),
            RootDependencies::required(HashMap::from([(
                "shared".to_string(),
                "^2.0.0".to_string(),
            )])),
        ];
        let results = resolve_roots(
            roots,
            vec![(
                "shared",
                cached_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]),
            )],
        )
        .await;

        let versions = results
            .iter()
            .map(|result| result.packages[0].version.to_string())
            .collect::<Vec<_>>();
        assert_eq!(versions, vec!["1.0.0", "2.0.0"]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_resolution_auto_installs_missing_peer_only_in_its_importer() {
        let roots = vec![
            RootDependencies::required(HashMap::from([
                ("consumer".to_string(), "1.0.0".to_string()),
                ("runtime".to_string(), "1.0.0".to_string()),
            ])),
            RootDependencies::required(HashMap::from([(
                "consumer".to_string(),
                "1.0.0".to_string(),
            )])),
        ];
        let results = resolve_roots(
            roots,
            vec![
                (
                    "consumer",
                    cached_package(&[("1.0.0", &[], &[("runtime", "^1.0.0")])]),
                ),
                (
                    "runtime",
                    cached_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]),
                ),
            ],
        )
        .await;

        assert!(results[0].ambient_peer_installs.is_empty());
        assert_eq!(results[1].ambient_peer_installs, vec!["runtime"]);
        let ambient_root = results[1]
            .root_resolutions
            .get("runtime")
            .expect("ambient peer must retain an exact root resolution");
        assert_eq!(ambient_root.package, "runtime");
        assert_eq!(ambient_root.version, "1.0.0");
        assert!(results[1].packages.iter().any(|package| {
            package.resolution_id == ambient_root.target
                && package.package.canonical_name() == "runtime"
        }));
        assert!(
            results[1]
                .packages
                .iter()
                .any(|package| package.package.canonical_name() == "runtime"
                    && package.version.to_string() == "1.0.0")
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_resolution_keeps_peer_projection_when_overrides_target_an_unrelated_package() {
        let roots = vec![
            RootDependencies::required(HashMap::from([
                ("consumer".to_string(), "1.0.0".to_string()),
                ("runtime".to_string(), "1.0.0".to_string()),
            ])),
            RootDependencies::required(HashMap::from([(
                "consumer".to_string(),
                "1.0.0".to_string(),
            )])),
        ];
        let policies = vec![ResolverPolicy::default(); roots.len()];
        let overrides = OverrideSet::parse(
            &HashMap::new(),
            &HashMap::from([("unrelated".to_string(), "1.0.0".to_string())]),
            &HashMap::new(),
        )
        .expect("unrelated override should parse");
        let outcome = resolve_roots_with_policies_and_overrides(
            roots,
            vec![
                (
                    "consumer",
                    cached_package(&[("1.0.0", &[], &[("runtime", "^1.0.0")])]),
                ),
                ("runtime", cached_package(&[("1.0.0", &[], &[])])),
            ],
            policies,
            overrides,
        )
        .await;

        let WorkspaceResolveOutcome::Projected { results, .. } = outcome else {
            panic!("unrelated overrides should not disable the union traversal")
        };
        assert!(results.iter().all(Option::is_some));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_resolution_applies_peer_overrides_inside_each_projection() {
        let roots = vec![
            RootDependencies::required(HashMap::from([
                ("consumer".to_string(), "1.0.0".to_string()),
                ("runtime".to_string(), "1.0.0".to_string()),
            ])),
            RootDependencies::required(HashMap::from([(
                "consumer".to_string(),
                "1.0.0".to_string(),
            )])),
        ];
        let policies = vec![ResolverPolicy::default(); roots.len()];
        let overrides = OverrideSet::parse(
            &HashMap::new(),
            &HashMap::from([("runtime".to_string(), "1.0.0".to_string())]),
            &HashMap::new(),
        )
        .expect("peer override should parse");
        let outcome = resolve_roots_with_policies_and_overrides(
            roots,
            vec![
                (
                    "consumer",
                    cached_package(&[("1.0.0", &[], &[("runtime", "*")])]),
                ),
                (
                    "runtime",
                    cached_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]),
                ),
            ],
            policies,
            overrides,
        )
        .await;

        let WorkspaceResolveOutcome::Projected { results, .. } = outcome else {
            panic!("peer overrides should stay inside the union traversal")
        };
        for result in results {
            let result = result.expect("peer override should preserve the projection");
            let consumer = result
                .packages
                .iter()
                .find(|package| package.package.canonical_name() == "consumer")
                .expect("projection should contain consumer");
            assert_eq!(
                consumer.peers.as_ref(),
                &[lpm_common::PeerEdge::registry(
                    "runtime", "runtime", "1.0.0"
                )]
            );
            assert!(result.applied_overrides.iter().any(|hit| {
                hit.package == "runtime"
                    && hit.from_version.as_deref() == Some("2.0.0")
                    && hit.to_version == "1.0.0"
            }));
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_resolution_rescues_missing_peer_ranges_inside_each_projection() {
        let roots = vec![
            RootDependencies::required(HashMap::from([
                ("consumer".to_string(), "1.0.0".to_string()),
                ("runtime".to_string(), "1.0.0".to_string()),
            ])),
            RootDependencies::required(HashMap::from([(
                "consumer".to_string(),
                "1.0.0".to_string(),
            )])),
        ];
        let policies = vec![ResolverPolicy::default(); roots.len()];
        let overrides = OverrideSet::parse(
            &HashMap::new(),
            &HashMap::from([("runtime".to_string(), "1.0.0".to_string())]),
            &HashMap::new(),
        )
        .expect("peer override should parse");
        let outcome = resolve_roots_with_policies_and_overrides(
            roots,
            vec![
                (
                    "consumer",
                    cached_package(&[("1.0.0", &[], &[("runtime", "^99")])]),
                ),
                (
                    "runtime",
                    cached_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]),
                ),
            ],
            policies,
            overrides,
        )
        .await;

        let WorkspaceResolveOutcome::Projected { results, .. } = outcome else {
            panic!("peer overrides should stay inside the union traversal")
        };
        for result in results {
            let result = result.expect("peer override should preserve the projection");
            let consumer = result
                .packages
                .iter()
                .find(|package| package.package.canonical_name() == "consumer")
                .expect("projection should contain consumer");
            assert_eq!(
                consumer.peers.as_ref(),
                &[lpm_common::PeerEdge::registry(
                    "runtime", "runtime", "1.0.0"
                )]
            );
            assert!(result.applied_overrides.iter().any(|hit| {
                hit.package == "runtime" && hit.from_version.is_none() && hit.to_version == "1.0.0"
            }));
        }
    }

    /// Importer 0 declares `runtime@1.0.0`; importer 1's `low` and `high`
    /// peer on `runtime` at `<1.8.0` and `>=1.5.0`. The union binds each to
    /// a version of its own, but no version the workspace holds satisfies
    /// both, so importer 1 needs `runtime@1.7.0`, which only an expansion pass
    /// adds.
    fn split_peer_roots(importer_zero: &[(&str, &str)]) -> Vec<RootDependencies> {
        vec![
            RootDependencies::required(
                importer_zero
                    .iter()
                    .map(|(name, range)| ((*name).to_owned(), (*range).to_owned()))
                    .collect(),
            ),
            RootDependencies::required(HashMap::from([
                ("low".to_string(), "1.0.0".to_string()),
                ("high".to_string(), "1.0.0".to_string()),
            ])),
        ]
    }

    fn split_peer_consumers(target: &'static str) -> Vec<(&'static str, Arc<CachedPackageInfo>)> {
        vec![
            (
                "low",
                cached_package(&[("1.0.0", &[], &[(target, "<1.8.0")])]),
            ),
            (
                "high",
                cached_package(&[("1.0.0", &[], &[(target, ">=1.5.0")])]),
            ),
        ]
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_resolution_expands_for_an_importers_unresolved_ambient_peer() {
        let mut cache = split_peer_consumers("runtime");
        cache.push((
            "runtime",
            cached_package(&[
                ("1.9.0", &[], &[]),
                ("1.7.0", &[], &[]),
                ("1.0.0", &[], &[]),
            ]),
        ));
        let policies = vec![ResolverPolicy::default(); 2];
        let outcome =
            resolve_roots_with_policies(split_peer_roots(&[("runtime", "1.0.0")]), cache, policies)
                .await;

        let WorkspaceResolveOutcome::Projected { results, .. } = outcome else {
            panic!("the ambient peer should expand the union traversal")
        };
        assert!(results[0].is_some());
        let second = results[1]
            .as_ref()
            .expect("the importer should project after union expansion");
        assert_eq!(second.ambient_peer_installs, vec!["runtime"]);
        assert!(second.packages.iter().any(|package| {
            package.package.canonical_name() == "runtime" && package.version.to_string() == "1.7.0"
        }));
        let timing = results[0]
            .as_ref()
            .expect("the first importer carries the union's timing")
            .stage_timing
            .workspace_union;
        assert_eq!(timing.ambient_peer_expansion_pass_count, 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_ambient_peer_reuses_the_version_another_importer_declares() {
        let roots = vec![
            RootDependencies::required(HashMap::from([
                ("consumer".to_string(), "1.0.0".to_string()),
                ("runtime".to_string(), "1.0.0".to_string()),
            ])),
            RootDependencies::required(HashMap::from([(
                "consumer".to_string(),
                "1.0.0".to_string(),
            )])),
        ];
        let results = resolve_roots(
            roots,
            vec![
                (
                    "consumer",
                    cached_package(&[("1.0.0", &[], &[("runtime", "*")])]),
                ),
                (
                    "runtime",
                    cached_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]),
                ),
            ],
        )
        .await;

        let runtime_versions = results
            .iter()
            .map(|result| {
                result
                    .packages
                    .iter()
                    .filter(|package| package.package.canonical_name() == "runtime")
                    .map(|package| package.version.to_string())
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            runtime_versions,
            vec![vec!["1.0.0"], vec!["1.0.0"]],
            "the missing peer is the version importer 0 declares, not latest"
        );
        assert_eq!(results[1].ambient_peer_installs, vec!["runtime"]);
        assert_eq!(
            results[0]
                .stage_timing
                .workspace_union
                .ambient_peer_expansion_pass_count,
            0,
            "no expansion pass: the version is already in the union"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_projection_installs_the_newest_peer_that_works_with_the_importers_roots() {
        let roots = vec![
            RootDependencies::required(HashMap::from([
                ("consumer".to_string(), "1.0.0".to_string()),
                ("runtime".to_string(), "1.0.0".to_string()),
            ])),
            RootDependencies::required(HashMap::from([("other".to_string(), "1.0.0".to_string())])),
        ];
        let results = resolve_roots(
            roots,
            vec![
                (
                    "consumer",
                    cached_package(&[("1.0.0", &[], &[("dom", "*")])]),
                ),
                (
                    "dom",
                    cached_package(&[
                        ("2.0.0", &[], &[("runtime", "^2.0.0")]),
                        ("1.0.0", &[], &[("runtime", "^1.0.0")]),
                    ]),
                ),
                (
                    "runtime",
                    cached_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]),
                ),
                ("other", cached_package(&[("1.0.0", &[], &[])])),
            ],
        )
        .await;

        let versions = |name: &str| {
            results[0]
                .packages
                .iter()
                .filter(|package| package.package.canonical_name() == name)
                .map(|package| package.version.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(versions("dom"), vec!["1.0.0"]);
        assert_eq!(versions("runtime"), vec!["1.0.0"]);
        assert!(results[0].peer_conflicts.is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_projection_binds_a_missing_peer_to_the_importers_own_root_out_of_range() {
        let roots = vec![
            RootDependencies::required(HashMap::from([
                ("consumer".to_string(), "1.0.0".to_string()),
                ("runtime".to_string(), "1.0.0".to_string()),
            ])),
            RootDependencies::required(HashMap::from([("other".to_string(), "1.0.0".to_string())])),
        ];
        let results = resolve_roots(
            roots,
            vec![
                (
                    "consumer",
                    cached_package(&[("1.0.0", &[], &[("runtime", "^2.0.0")])]),
                ),
                (
                    "runtime",
                    cached_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]),
                ),
                ("other", cached_package(&[("1.0.0", &[], &[])])),
            ],
        )
        .await;

        let first = &results[0];
        let runtime = first
            .packages
            .iter()
            .filter(|package| package.package.canonical_name() == "runtime")
            .collect::<Vec<_>>();
        assert_eq!(
            runtime.len(),
            1,
            "no second runtime for the consumer's peer"
        );
        assert_eq!(runtime[0].version.to_string(), "1.0.0");
        let consumer = first
            .packages
            .iter()
            .find(|package| package.package.canonical_name() == "consumer")
            .unwrap();
        assert_eq!(
            consumer.peer_targets.get("runtime"),
            Some(&runtime[0].resolution_id)
        );
        assert!(first.ambient_peer_installs.is_empty());
        assert!(
            first.peer_conflicts.is_empty(),
            "the unmet-peer check reports the mismatch; a conflict report would repeat it and isolate the install"
        );
    }

    fn package_with(
        versions: &[PackageFixture<'_>],
        edit: impl Fn(&mut crate::provider::ManifestVersion),
    ) -> Arc<CachedPackageInfo> {
        let mut info = cached_package(versions);
        for (version, _, _) in versions {
            assert!(Arc::make_mut(&mut info).update_manifest_version(version, &edit));
        }
        info
    }

    fn package_versions(result: &ResolveResult, name: &str) -> Vec<String> {
        result
            .packages
            .iter()
            .filter(|package| package.package.canonical_name() == name)
            .map(|package| package.version.to_string())
            .collect()
    }

    fn peer_target_version(result: &ResolveResult, consumer: &str, peer: &str) -> Option<String> {
        let consumer = result
            .packages
            .iter()
            .find(|package| package.package.canonical_name() == consumer)?;
        let target = consumer.peer_targets.get(peer)?;
        result
            .packages
            .iter()
            .find(|package| package.resolution_id == *target)
            .map(|package| package.version.to_string())
    }

    fn other_importer() -> RootDependencies {
        RootDependencies::required(HashMap::from([("other".to_string(), "1.0.0".to_string())]))
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_projection_binds_an_optional_peer_outside_the_importers_root_range_to_installed_root()
     {
        let roots = vec![
            RootDependencies::required(HashMap::from([
                ("consumer".to_string(), "1.0.0".to_string()),
                ("runtime".to_string(), "1.0.0".to_string()),
            ])),
            other_importer(),
        ];
        let results = resolve_roots(
            roots,
            vec![
                (
                    "consumer",
                    package_with(&[("1.0.0", &[], &[("runtime", "^2.0.0")])], |manifest| {
                        manifest.peer_dependencies[0].optional = true;
                    }),
                ),
                (
                    "runtime",
                    cached_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]),
                ),
                ("other", cached_package(&[("1.0.0", &[], &[])])),
            ],
        )
        .await;

        assert_eq!(
            peer_target_version(&results[0], "consumer", "runtime").as_deref(),
            Some("1.0.0"),
            "an optional peer outside range still binds to the installed root copy without synthesizing a second copy"
        );
        assert_eq!(package_versions(&results[0], "runtime"), vec!["1.0.0"]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_projection_records_whether_a_peer_edge_is_optional() {
        let importer = || {
            RootDependencies::required(HashMap::from([
                ("consumer".to_string(), "1.0.0".to_string()),
                ("runtime".to_string(), "1.0.0".to_string()),
                ("host".to_string(), "1.0.0".to_string()),
            ]))
        };
        let results = resolve_roots(
            vec![importer(), importer()],
            vec![
                (
                    "consumer",
                    package_with(
                        &[("1.0.0", &[], &[("host", "*"), ("runtime", "*")])],
                        |manifest| {
                            for peer in &mut manifest.peer_dependencies {
                                peer.optional = peer.name == "runtime";
                            }
                        },
                    ),
                ),
                ("runtime", cached_package(&[("1.0.0", &[], &[])])),
                ("host", cached_package(&[("1.0.0", &[], &[])])),
            ],
        )
        .await;

        for result in &results {
            let consumer = result
                .packages
                .iter()
                .find(|package| package.package.canonical_name() == "consumer")
                .unwrap();
            assert_eq!(
                consumer
                    .peers
                    .iter()
                    .map(|peer| (peer.local_name.as_str(), peer.optional))
                    .collect::<Vec<_>>(),
                vec![("host", false), ("runtime", true)]
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_projection_omits_override_hits_for_uninstalled_optional_peers() {
        let overrides = OverrideSet::parse(
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([("typescript".to_string(), "^5.0.0".to_string())]),
        )
        .unwrap();
        let outcome = resolve_roots_with_policies_and_overrides(
            vec![
                RootDependencies::required(HashMap::from([(
                    "consumer".to_string(),
                    "1.0.0".to_string(),
                )])),
                RootDependencies::required(HashMap::from([(
                    "typescript".to_string(),
                    "^5.0.0".to_string(),
                )])),
            ],
            vec![
                (
                    "consumer",
                    package_with(&[("1.0.0", &[], &[("typescript", "^4.0.0")])], |manifest| {
                        for peer in &mut manifest.peer_dependencies {
                            peer.optional = true;
                        }
                    }),
                ),
                ("typescript", cached_package(&[("5.5.0", &[], &[])])),
            ],
            vec![ResolverPolicy::default(), ResolverPolicy::default()],
            overrides,
        )
        .await;

        let WorkspaceResolveOutcome::Projected { results, .. } = outcome else {
            panic!("expected projected workspace outcome");
        };
        let consumer_result = results[0]
            .as_ref()
            .expect("consumer should project cleanly");
        assert!(
            consumer_result
                .packages
                .iter()
                .all(|pkg| pkg.package.canonical_name() != "typescript"),
            "consumer should not install optional peer typescript"
        );
        assert!(
            consumer_result
                .applied_overrides
                .iter()
                .all(|hit| hit.package != "typescript"),
            "consumer applied_overrides must not report uninstalled optional peer typescript: {:?}",
            consumer_result.applied_overrides
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_projection_keeps_a_root_binding_when_a_later_peer_adds_another_version() {
        let roots = vec![
            RootDependencies::required(HashMap::from([
                ("rx".to_string(), "1.0.0".to_string()),
                ("plugin".to_string(), "1.0.0".to_string()),
                ("helper-host".to_string(), "1.0.0".to_string()),
            ])),
            other_importer(),
        ];
        let results = resolve_roots(
            roots,
            vec![
                (
                    "plugin",
                    cached_package(&[("1.0.0", &[], &[("rx", "^2.0.0")])]),
                ),
                (
                    "helper-host",
                    cached_package(&[("1.0.0", &[], &[("helper", "*")])]),
                ),
                (
                    "helper",
                    cached_package(&[("1.0.0", &[("rx", "1.5.0")], &[])]),
                ),
                (
                    "rx",
                    cached_package(&[
                        ("2.0.0", &[], &[]),
                        ("1.5.0", &[], &[]),
                        ("1.0.0", &[], &[]),
                    ]),
                ),
                ("other", cached_package(&[("1.0.0", &[], &[])])),
            ],
        )
        .await;

        assert_eq!(
            peer_target_version(&results[0], "plugin", "rx"),
            Some("1.0.0".to_string()),
            "the importer's own rx stays the plugin's peer once the helper brings rx@1.5.0"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_projection_leaves_a_scoped_peer_override_to_the_override() {
        let roots = vec![
            RootDependencies::required(HashMap::from([
                ("consumer".to_string(), "1.0.0".to_string()),
                ("runtime".to_string(), "1.0.0".to_string()),
            ])),
            other_importer(),
        ];
        let overrides = OverrideSet::parse(
            &HashMap::from([("consumer>runtime".to_string(), "2.0.0".to_string())]),
            &HashMap::new(),
            &HashMap::new(),
        )
        .expect("scoped peer override should parse");
        let outcome = resolve_roots_with_policies_and_overrides(
            roots,
            vec![
                (
                    "consumer",
                    cached_package(&[("1.0.0", &[], &[("runtime", "*")])]),
                ),
                (
                    "runtime",
                    cached_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]),
                ),
                ("other", cached_package(&[("1.0.0", &[], &[])])),
            ],
            vec![ResolverPolicy::default(); 2],
            overrides,
        )
        .await;

        let WorkspaceResolveOutcome::Projected { results, .. } = outcome else {
            panic!("the override should stay inside the union traversal")
        };
        let first = results[0].as_ref().expect("importer 0 projects");
        assert_eq!(
            peer_target_version(first, "consumer", "runtime"),
            Some("2.0.0".to_string())
        );
        assert!(first.peer_conflicts.is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_projection_never_binds_a_peer_to_an_optional_root_the_platform_skips() {
        let roots = vec![
            RootDependencies::with_optional_names(
                HashMap::from([
                    ("plugin".to_string(), "1.0.0".to_string()),
                    ("native".to_string(), "1.0.0".to_string()),
                ]),
                HashSet::from(["native".to_string()]),
            ),
            other_importer(),
        ];
        let mut native = cached_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]);
        assert!(
            Arc::make_mut(&mut native).update_manifest_version("1.0.0", |manifest| {
                manifest.platform = Some(crate::provider::PlatformMeta {
                    os: [
                        "darwin", "linux", "win32", "freebsd", "openbsd", "netbsd", "aix", "sunos",
                        "android",
                    ]
                    .iter()
                    .map(|os| format!("!{os}"))
                    .collect(),
                    cpu: vec![],
                    libc: vec![],
                });
            })
        );
        let results = resolve_roots(
            roots,
            vec![
                (
                    "plugin",
                    cached_package(&[("1.0.0", &[], &[("native", "^2.0.0")])]),
                ),
                ("native", native),
                ("other", cached_package(&[("1.0.0", &[], &[])])),
            ],
        )
        .await;

        assert_eq!(
            peer_target_version(&results[0], "plugin", "native"),
            Some("2.0.0".to_string()),
            "the optional root the host skips provides nothing, so the peer is installed"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_projection_binds_an_aliased_peer_to_the_importers_alias_of_the_same_package() {
        let roots = vec![
            RootDependencies::required(HashMap::from([
                ("plugin".to_string(), "1.0.0".to_string()),
                ("my-rx".to_string(), "npm:rx@1.0.0".to_string()),
            ])),
            other_importer(),
        ];
        let results = resolve_roots(
            roots,
            vec![
                (
                    "plugin",
                    package_with(&[("1.0.0", &[], &[("my-rx", "^2.0.0")])], |manifest| {
                        manifest.peer_dependencies[0].alias = Some("rx".to_string());
                    }),
                ),
                (
                    "rx",
                    cached_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]),
                ),
                ("other", cached_package(&[("1.0.0", &[], &[])])),
            ],
        )
        .await;

        assert_eq!(
            peer_target_version(&results[0], "plugin", "my-rx"),
            Some("1.0.0".to_string())
        );
        assert_eq!(package_versions(&results[0], "rx"), vec!["1.0.0"]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_ambient_peer_skips_a_version_an_importer_declares_only_through_an_alias() {
        let roots = vec![
            RootDependencies::required(HashMap::from([
                ("old-runtime".to_string(), "npm:runtime@1.0.0".to_string()),
                ("bundle".to_string(), "1.0.0".to_string()),
            ])),
            RootDependencies::required(HashMap::from([(
                "consumer".to_string(),
                "1.0.0".to_string(),
            )])),
        ];
        let results = resolve_roots(
            roots,
            vec![
                (
                    "bundle",
                    cached_package(&[("1.0.0", &[("runtime", "1.5.0")], &[])]),
                ),
                (
                    "consumer",
                    cached_package(&[("1.0.0", &[], &[("runtime", "*")])]),
                ),
                (
                    "runtime",
                    cached_package(&[
                        ("2.0.0", &[], &[]),
                        ("1.5.0", &[], &[]),
                        ("1.0.0", &[], &[]),
                    ]),
                ),
            ],
        )
        .await;

        assert_eq!(
            package_versions(&results[1], "runtime"),
            vec!["1.5.0"],
            "an alias declares no version of the package, as for a member's own install"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_installs_a_peer_that_works_with_the_version_every_importer_declares() {
        let importer = || {
            RootDependencies::required(HashMap::from([
                ("react".to_string(), "1.0.0".to_string()),
                ("consumer".to_string(), "1.0.0".to_string()),
            ]))
        };
        let results = resolve_roots(
            vec![importer(), importer()],
            vec![
                (
                    "consumer",
                    cached_package(&[("1.0.0", &[], &[("dom", "*")])]),
                ),
                (
                    "dom",
                    cached_package(&[
                        ("2.0.0", &[], &[("react", "^2.0.0")]),
                        ("1.0.0", &[], &[("react", "^1.0.0")]),
                    ]),
                ),
                (
                    "react",
                    cached_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]),
                ),
            ],
        )
        .await;

        for result in &results {
            assert_eq!(package_versions(result, "dom"), vec!["1.0.0"]);
            assert_eq!(package_versions(result, "react"), vec!["1.0.0"]);
        }
        assert_eq!(
            results[0]
                .stage_timing
                .workspace_union
                .ambient_peer_expansion_pass_count,
            0,
            "the union installs the dom every importer can use, so nothing expands"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_installs_the_peer_for_an_importer_that_doesnt_declare_the_shared_copy() {
        let results = resolve_roots(
            vec![
                RootDependencies::required(HashMap::from([
                    ("rx".to_string(), "2.0.0".to_string()),
                    ("plugin".to_string(), "1.0.0".to_string()),
                ])),
                RootDependencies::required(HashMap::from([(
                    "plugin".to_string(),
                    "1.0.0".to_string(),
                )])),
            ],
            vec![
                (
                    "plugin",
                    cached_package(&[("1.0.0", &[], &[("rx", "^1.0.0")])]),
                ),
                (
                    "rx",
                    cached_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]),
                ),
            ],
        )
        .await;

        assert_eq!(
            peer_target_version(&results[0], "plugin", "rx"),
            Some("2.0.0".to_string()),
            "importer 0 shares its own rx"
        );
        assert_eq!(package_versions(&results[0], "rx"), vec!["2.0.0"]);
        assert_eq!(
            peer_target_version(&results[1], "plugin", "rx"),
            Some("1.0.0".to_string()),
            "importer 1 declares no rx, so its plugin gets one that fits"
        );
        assert_eq!(results[1].ambient_peer_installs, vec!["rx"]);
        assert_eq!(
            results[0]
                .stage_timing
                .workspace_union
                .ambient_peer_expansion_pass_count,
            0,
            "the union installs the rx importer 1 needs, so nothing expands"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_lets_no_importer_choose_a_peer_for_an_importer_it_doesnt_reach() {
        let importer_b = || {
            RootDependencies::required(HashMap::from([("lib".to_string(), "1.0.0".to_string())]))
        };
        let cache = || {
            vec![
                ("lib", cached_package(&[("1.0.0", &[], &[("dom", "*")])])),
                (
                    "dom",
                    cached_package(&[
                        ("2.0.0", &[], &[("react", "^2.0.0")]),
                        ("1.0.0", &[], &[("react", "^1.0.0")]),
                    ]),
                ),
                (
                    "react",
                    cached_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]),
                ),
                ("other", cached_package(&[("1.0.0", &[], &[])])),
            ]
        };
        let union = resolve_roots(
            vec![
                RootDependencies::required(HashMap::from([(
                    "react".to_string(),
                    "1.0.0".to_string(),
                )])),
                importer_b(),
            ],
            cache(),
        )
        .await;
        let alone = resolve_roots(vec![importer_b(), other_importer()], cache()).await;

        let versions = |result: &ResolveResult| {
            (
                package_versions(result, "dom"),
                package_versions(result, "react"),
            )
        };
        assert_eq!(
            versions(&union[1]),
            versions(&alone[0]),
            "importer 0's react never reaches importer 1, so it can't choose importer 1's dom"
        );
        assert_eq!(package_versions(&union[1], "dom"), vec!["2.0.0"]);
    }

    /// A registry serving `dom`'s whole history: each `(version, react)`
    /// peers on `react` at that range. `latest` names the dist-tag.
    async fn npm_registry_with_dom_versions(
        latest: &str,
        versions: &[(&str, &str)],
    ) -> wiremock::MockServer {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let documents = versions
            .iter()
            .map(|(version, react)| {
                (
                    (*version).to_string(),
                    serde_json::json!({
                        "name": "dom",
                        "version": version,
                        "dist": {
                            "tarball": format!("https://example.invalid/dom-{version}.tgz"),
                            "integrity": format!("sha512-dom-{version}")
                        },
                        "peerDependencies": { "react": react }
                    }),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        Mock::given(method("GET"))
            .and(path("/dom"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "dom",
                "dist-tags": { "latest": latest },
                "versions": documents
            })))
            .mount(&server)
            .await;
        server
    }

    fn dom_partial(versions: &[PackageFixture<'_>], covered: &[&str]) -> Arc<CachedPackageInfo> {
        Arc::new(CachedPackageInfo::from_manifest_versions(
            None,
            true,
            false,
            covered.iter().map(|range| (*range).to_owned()).collect(),
            HashSet::new(),
            true,
            None,
            versions.iter().map(manifest).collect(),
        ))
    }

    fn react_and_dom_consumer_roots(
        consumer_range: &str,
    ) -> (Vec<RootDependencies>, Arc<CachedPackageInfo>) {
        (
            vec![
                RootDependencies::required(HashMap::from([
                    ("react".to_string(), "1.0.0".to_string()),
                    ("consumer".to_string(), "1.0.0".to_string()),
                ])),
                RootDependencies::required(HashMap::from([
                    ("react".to_string(), "2.0.0".to_string()),
                    ("dom".to_string(), consumer_range.to_string()),
                ])),
            ],
            cached_package(&[("1.0.0", &[], &[("dom", consumer_range)])]),
        )
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_ambient_peer_works_with_the_importers_roots_when_a_range_is_only_partly_known() {
        let server =
            npm_registry_with_dom_versions("2.1.0", &[("2.1.0", "^2.0.0"), ("2.0.0", "^1.0.0")])
                .await;
        let (roots, consumer) = react_and_dom_consumer_roots("^2.0.0");
        let outcome = resolve_roots_with_client(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
            roots,
            vec![
                ("consumer", consumer),
                (
                    "dom",
                    dom_partial(&[("2.1.0", &[], &[("react", "^2.0.0")])], &["^2.0.0"]),
                ),
                (
                    "react",
                    cached_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]),
                ),
            ],
            vec![ResolverPolicy::default(); 2],
            OverrideSet::empty(),
        )
        .await;

        let WorkspaceResolveOutcome::Projected { results, .. } = outcome else {
            panic!("the ambient peer should stay inside the union traversal")
        };
        let first = results[0].as_ref().expect("importer 0 projects");
        assert_eq!(
            package_versions(first, "dom"),
            vec!["2.0.0"],
            "the history holds a dom that works with the importer's react"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_projects_from_the_versions_it_knows_when_a_peers_history_cant_be_fetched() {
        let server = wiremock::MockServer::start().await;
        let (roots, consumer) = react_and_dom_consumer_roots("^2.0.0");
        let outcome = resolve_roots_with_client(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
            roots,
            vec![
                ("consumer", consumer),
                (
                    "dom",
                    dom_partial(&[("2.1.0", &[], &[("react", "^2.0.0")])], &["^2.0.0"]),
                ),
                (
                    "react",
                    cached_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]),
                ),
            ],
            vec![ResolverPolicy::default(); 2],
            OverrideSet::empty(),
        )
        .await;

        let WorkspaceResolveOutcome::Projected { results, timing } = outcome else {
            panic!("the importer should still project")
        };
        assert_eq!(timing.isolated_importer_count, 0);
        let first = results[0].as_ref().expect("importer 0 projects");
        assert_eq!(package_versions(first, "dom"), vec!["2.1.0"]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_projection_never_reuses_a_provider_the_platform_skips() {
        let mut native = cached_package(&[("1.1.0", &[], &[]), ("1.0.0", &[], &[])]);
        assert!(
            Arc::make_mut(&mut native).update_manifest_version("1.0.0", |manifest| {
                manifest.platform = Some(crate::provider::PlatformMeta {
                    os: [
                        "darwin", "linux", "win32", "freebsd", "openbsd", "netbsd", "aix", "sunos",
                        "android",
                    ]
                    .iter()
                    .map(|os| format!("!{os}"))
                    .collect(),
                    cpu: vec![],
                    libc: vec![],
                });
            })
        );
        let results = resolve_roots(
            vec![
                RootDependencies::required(HashMap::from([
                    ("host".to_string(), "1.0.0".to_string()),
                    ("plugin".to_string(), "1.0.0".to_string()),
                ])),
                other_importer(),
            ],
            vec![
                (
                    "host",
                    package_with(&[("1.0.0", &[("native", "1.0.0")], &[])], |manifest| {
                        manifest.dependencies[0].optional = true;
                    }),
                ),
                (
                    "plugin",
                    cached_package(&[("1.0.0", &[], &[("native", "^1.0.0")])]),
                ),
                ("native", native),
                ("other", cached_package(&[("1.0.0", &[], &[])])),
            ],
        )
        .await;

        assert_eq!(
            peer_target_version(&results[0], "plugin", "native"),
            Some("1.1.0".to_string()),
            "the host's optional native@1.0.0 doesn't run here, so the plugin gets one that does"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_ambient_peer_works_with_an_alias_the_importer_declares() {
        let dom = package_with(
            &[
                ("2.0.0", &[], &[("my-rx", "^2.0.0")]),
                ("1.0.0", &[], &[("my-rx", "^1.0.0")]),
            ],
            |manifest| manifest.peer_dependencies[0].alias = Some("rx".to_string()),
        );
        let results = resolve_roots(
            vec![
                RootDependencies::required(HashMap::from([
                    ("my-rx".to_string(), "npm:rx@1.0.0".to_string()),
                    ("consumer".to_string(), "1.0.0".to_string()),
                ])),
                other_importer(),
            ],
            vec![
                (
                    "consumer",
                    cached_package(&[("1.0.0", &[], &[("dom", "*")])]),
                ),
                ("dom", dom),
                (
                    "rx",
                    cached_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]),
                ),
                ("other", cached_package(&[("1.0.0", &[], &[])])),
            ],
        )
        .await;

        assert_eq!(package_versions(&results[0], "dom"), vec!["1.0.0"]);
        assert_eq!(package_versions(&results[0], "rx"), vec!["1.0.0"]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_ambient_peer_counts_an_optional_consumers_range_like_an_importers_own_resolution()
     {
        let results = resolve_roots(
            vec![
                RootDependencies::required(HashMap::from([
                    ("required-host".to_string(), "1.0.0".to_string()),
                    ("optional-host".to_string(), "1.0.0".to_string()),
                ])),
                RootDependencies::required(HashMap::from([(
                    "dom".to_string(),
                    "^1.0.0".to_string(),
                )])),
                RootDependencies::required(HashMap::from([(
                    "dom".to_string(),
                    "2.0.0".to_string(),
                )])),
            ],
            vec![
                (
                    "required-host",
                    cached_package(&[("1.0.0", &[], &[("dom", "*")])]),
                ),
                (
                    "optional-host",
                    package_with(&[("1.0.0", &[], &[("dom", "^2.0.0")])], |manifest| {
                        manifest.peer_dependencies[0].optional = true;
                    }),
                ),
                (
                    "dom",
                    cached_package(&[("1.0.0", &[], &[]), ("2.0.0", &[], &[])]),
                ),
            ],
        )
        .await;

        for consumer in ["required-host", "optional-host"] {
            assert_eq!(
                peer_target_version(&results[0], consumer, "dom"),
                Some("2.0.0".to_string()),
                "{consumer}: 2.0.0 serves both consumers, as in the importer's own resolution"
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_ambient_peer_breaks_a_tie_with_latest_when_only_pinned_versions_are_known() {
        let server =
            npm_registry_with_dom_versions("1.0.0", &[("2.0.0", "*"), ("1.0.0", "*")]).await;
        let roots = vec![
            RootDependencies::required(HashMap::from([("dom".to_string(), "1.0.0".to_string())])),
            RootDependencies::required(HashMap::from([("dom".to_string(), "2.0.0".to_string())])),
            RootDependencies::required(HashMap::from([(
                "consumer".to_string(),
                "1.0.0".to_string(),
            )])),
        ];
        let outcome = resolve_roots_with_client(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
            roots,
            vec![
                (
                    "consumer",
                    cached_package(&[("1.0.0", &[], &[("dom", "*")])]),
                ),
                (
                    "dom",
                    dom_partial(
                        &[("2.0.0", &[], &[]), ("1.0.0", &[], &[])],
                        &["2.0.0", "=2.0.0", "1.0.0", "=1.0.0"],
                    ),
                ),
            ],
            vec![ResolverPolicy::default(); 3],
            OverrideSet::empty(),
        )
        .await;

        let WorkspaceResolveOutcome::Projected { results, .. } = outcome else {
            panic!("the importers should project")
        };
        let consumer = results[2].as_ref().expect("importer 2 projects");
        assert_eq!(
            package_versions(consumer, "dom"),
            vec!["1.0.0"],
            "both importers' versions fit; `latest`, which only the whole history names, decides"
        );
    }

    async fn npm_registry_with_dom_history() -> wiremock::MockServer {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let version = |version: &str, react: &str| {
            serde_json::json!({
                "name": "dom",
                "version": version,
                "dist": {
                    "tarball": format!("https://example.invalid/dom-{version}.tgz"),
                    "integrity": format!("sha512-dom-{version}")
                },
                "peerDependencies": { "react": react }
            })
        };
        Mock::given(method("GET"))
            .and(path("/dom"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "dom",
                "dist-tags": { "latest": "2.0.0" },
                "versions": {
                    "1.0.0": version("1.0.0", "^1.0.0"),
                    "2.0.0": version("2.0.0", "^2.0.0")
                }
            })))
            .mount(&server)
            .await;
        server
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_ambient_peer_works_with_the_importers_roots_when_only_latest_is_known() {
        let server = npm_registry_with_dom_history().await;
        let mut preferred_dom = partial_package(&[("2.0.0", &[], &[("react", "^2.0.0")])]);
        {
            let info = Arc::make_mut(&mut preferred_dom);
            let latest = crate::NpmVersion::parse("2.0.0").unwrap();
            info.latest_version = Some(latest.clone());
            info.preferred_latest = Some(latest);
        }
        let roots = vec![
            RootDependencies::required(HashMap::from([
                ("react".to_string(), "1.0.0".to_string()),
                ("consumer".to_string(), "1.0.0".to_string()),
            ])),
            RootDependencies::required(HashMap::from([("dom".to_string(), "^2.0.0".to_string())])),
        ];
        let outcome = resolve_roots_with_client(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
            roots,
            vec![
                (
                    "consumer",
                    cached_package(&[("1.0.0", &[], &[("dom", "*")])]),
                ),
                ("dom", preferred_dom),
                (
                    "react",
                    cached_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]),
                ),
            ],
            vec![ResolverPolicy::default(); 2],
            OverrideSet::empty(),
        )
        .await;

        let WorkspaceResolveOutcome::Projected { results, timing } = outcome else {
            panic!("the ambient peer should stay inside the union traversal")
        };
        let first = results[0].as_ref().expect("importer 0 projects");
        assert_eq!(
            package_versions(first, "dom"),
            vec!["1.0.0"],
            "dom@1.0.0 works with the importer's react, though only latest was known"
        );
        assert_eq!(package_versions(first, "react"), vec!["1.0.0"]);
        assert_eq!(timing.isolated_importer_count, 0);
    }

    fn partial_package(versions: &[PackageFixture<'_>]) -> Arc<CachedPackageInfo> {
        let covered_ranges = versions
            .iter()
            .flat_map(|(version, _, _)| [(*version).to_owned(), format!("={version}")])
            .collect();
        Arc::new(CachedPackageInfo::from_manifest_versions(
            None,
            true,
            false,
            covered_ranges,
            HashSet::new(),
            true,
            None,
            versions.iter().map(manifest).collect(),
        ))
    }

    async fn npm_registry_with_runtime_history() -> wiremock::MockServer {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let version = |version: &str| {
            serde_json::json!({
                "name": "runtime",
                "version": version,
                "dist": {
                    "tarball": format!("https://example.invalid/runtime-{version}.tgz"),
                    "integrity": format!("sha512-runtime-{version}")
                },
                "dependencies": {}
            })
        };
        Mock::given(method("GET"))
            .and(path("/runtime"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "runtime",
                "dist-tags": { "latest": "2.0.0" },
                "versions": {
                    "1.0.0": version("1.0.0"),
                    "1.7.0": version("1.7.0"),
                    "2.0.0": version("2.0.0")
                }
            })))
            .mount(&server)
            .await;
        server
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_ambient_peer_is_chosen_from_the_whole_history_when_no_workspace_version_satisfies_it()
     {
        let server = npm_registry_with_runtime_history().await;
        let mut roots = split_peer_roots(&[("runtime", "1.0.0")]);
        roots.insert(
            1,
            RootDependencies::required(HashMap::from([(
                "runtime".to_string(),
                "2.0.0".to_string(),
            )])),
        );
        let mut cache = split_peer_consumers("runtime");
        cache.push((
            "runtime",
            partial_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]),
        ));
        let outcome = resolve_roots_with_client(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
            roots,
            cache,
            vec![ResolverPolicy::default(); 3],
            OverrideSet::empty(),
        )
        .await;

        let WorkspaceResolveOutcome::Projected { results, .. } = outcome else {
            panic!("the ambient peer should stay inside the union traversal")
        };
        let runtime_versions = results
            .iter()
            .map(|result| {
                let result = result.as_ref().expect("each importer should project");
                result
                    .packages
                    .iter()
                    .filter(|package| package.package.canonical_name() == "runtime")
                    .map(|package| package.version.to_string())
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            runtime_versions,
            vec![vec!["1.0.0"], vec!["2.0.0"], vec!["1.7.0"]],
            "1.7.0 is known only once the whole history is fetched"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_ambient_peer_reuses_preferred_latest_without_stalling() {
        let server = npm_registry_with_runtime_history().await;
        let mut preferred_runtime = partial_package(&[("2.0.0", &[], &[])]);
        {
            let info = Arc::make_mut(&mut preferred_runtime);
            let latest = crate::NpmVersion::parse("2.0.0").unwrap();
            info.latest_version = Some(latest.clone());
            info.preferred_latest = Some(latest);
        }

        let roots = vec![
            RootDependencies::required(HashMap::from([(
                "runtime".to_string(),
                "^2.0.0".to_string(),
            )])),
            RootDependencies::required(HashMap::from([(
                "consumer".to_string(),
                "1.0.0".to_string(),
            )])),
        ];
        let policies = vec![ResolverPolicy::default(); roots.len()];
        let outcome = resolve_roots_with_client(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
            roots,
            vec![
                (
                    "consumer",
                    cached_package(&[("1.0.0", &[], &[("runtime", ">=1.0.0")])]),
                ),
                ("runtime", preferred_runtime),
            ],
            policies,
            OverrideSet::empty(),
        )
        .await;

        let WorkspaceResolveOutcome::Projected { results, timing } = outcome else {
            panic!("ambient peer satisfied by preferred latest should stay in the union")
        };
        assert_eq!(timing.ambient_peer_stalled_isolated_count, 0);
        assert_eq!(timing.isolated_importer_count, 0);
        assert_eq!(timing.projected_importer_count, 2);
        assert_eq!(timing.ambient_peer_expansion_pass_count, 0);
        let consumer_result = results[1]
            .as_ref()
            .expect("consumer importer should project without stalling");
        assert!(consumer_result.packages.iter().any(|package| {
            package.package.canonical_name() == "runtime" && package.version.to_string() == "2.0.0"
        }));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_resolution_latest_peer_never_selects_above_the_dist_tag() {
        let roots = vec![
            RootDependencies::required(HashMap::from([
                ("consumer".to_string(), "1.0.0".to_string()),
                ("runtime".to_string(), "3.1.0".to_string()),
            ])),
            RootDependencies::required(HashMap::from([(
                "consumer".to_string(),
                "1.0.0".to_string(),
            )])),
        ];
        let mut runtime = cached_package(&[
            ("4.0.0", &[], &[]),
            ("3.1.0", &[], &[]),
            ("3.0.0", &[], &[]),
        ]);
        Arc::make_mut(&mut runtime).latest_version =
            Some(crate::NpmVersion::parse("3.1.0").unwrap());

        let results = resolve_roots(
            roots,
            vec![
                (
                    "consumer",
                    cached_package(&[("1.0.0", &[], &[("runtime", "latest")])]),
                ),
                ("runtime", runtime),
            ],
        )
        .await;

        assert!(results[1].packages.iter().any(|package| {
            package.package.canonical_name() == "runtime" && package.version.to_string() == "3.1.0"
        }));
        assert!(!results[1].packages.iter().any(|package| {
            package.package.canonical_name() == "runtime" && package.version.to_string() == "4.0.0"
        }));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_projection_latest_peer_does_not_bind_an_included_version_above_the_dist_tag() {
        let roots = vec![
            RootDependencies::required(HashMap::from([(
                "runtime".to_string(),
                "4.0.0".to_string(),
            )])),
            RootDependencies::required(HashMap::from([(
                "runtime".to_string(),
                "3.1.0".to_string(),
            )])),
            RootDependencies::required(HashMap::from([
                ("consumer".to_string(), "1.0.0".to_string()),
                ("carrier".to_string(), "1.0.0".to_string()),
            ])),
        ];
        let mut runtime = cached_package(&[
            ("4.0.0", &[], &[]),
            ("3.1.0", &[], &[]),
            ("3.0.0", &[], &[]),
        ]);
        Arc::make_mut(&mut runtime).latest_version =
            Some(crate::NpmVersion::parse("3.1.0").unwrap());

        let results = resolve_roots(
            roots,
            vec![
                (
                    "consumer",
                    cached_package(&[("1.0.0", &[], &[("runtime", "latest")])]),
                ),
                (
                    "carrier",
                    cached_package(&[("1.0.0", &[("runtime", "4.0.0")], &[])]),
                ),
                ("runtime", runtime),
            ],
        )
        .await;

        let consumer = &results[2];
        assert!(consumer.packages.iter().any(|package| {
            package.package.canonical_name() == "runtime" && package.version.to_string() == "3.1.0"
        }));
        let peer_consumer = consumer
            .packages
            .iter()
            .find(|package| package.package.canonical_name() == "consumer")
            .expect("consumer must be projected");
        assert_eq!(
            peer_consumer.peers.as_ref(),
            &[lpm_common::PeerEdge::registry(
                "runtime", "runtime", "3.1.0"
            )]
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_resolution_projects_the_peers_of_an_ambient_peer_an_expansion_added() {
        // The importers declare different `base` versions, so the union can't
        // tell which `host` works with them; importer 1 needs `host@2.0.0`,
        // which only a second expansion pass adds.
        let mut cache = split_peer_consumers("runtime");
        cache.extend([
            (
                "runtime",
                cached_package(&[
                    ("1.9.0", &[], &[]),
                    ("1.7.0", &[], &[("host", ">=2.0.0")]),
                    ("1.0.0", &[], &[]),
                ]),
            ),
            (
                "host",
                cached_package(&[
                    ("3.0.0", &[], &[("base", "^2.0.0")]),
                    ("2.0.0", &[], &[("base", "^1.0.0")]),
                    ("1.0.0", &[], &[]),
                ]),
            ),
            (
                "base",
                cached_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]),
            ),
        ]);
        let mut roots =
            split_peer_roots(&[("runtime", "1.0.0"), ("host", "1.0.0"), ("base", "2.0.0")]);
        roots[1]
            .dependencies
            .insert("base".to_string(), "1.0.0".to_string());
        let results = resolve_roots(roots, cache).await;

        assert_eq!(
            results[1].ambient_peer_installs,
            vec!["host".to_string(), "runtime".to_string()]
        );
        assert_eq!(package_versions(&results[1], "runtime"), vec!["1.7.0"]);
        assert_eq!(package_versions(&results[1], "host"), vec!["2.0.0"]);
        assert_eq!(
            results[0]
                .stage_timing
                .workspace_union
                .ambient_peer_expansion_pass_count,
            2
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_resolution_isolates_only_importer_with_non_registry_root() {
        let roots = vec![
            RootDependencies::required(HashMap::from([(
                "local".to_string(),
                "file:../local".to_string(),
            )])),
            RootDependencies::required(HashMap::from([(
                "shared".to_string(),
                "1.0.0".to_string(),
            )])),
            RootDependencies::required(HashMap::from([(
                "shared".to_string(),
                "1.0.0".to_string(),
            )])),
        ];
        let outcome = resolve_roots_with_policies(
            roots,
            vec![("shared", cached_package(&[("1.0.0", &[], &[])]))],
            vec![ResolverPolicy::default(); 3],
        )
        .await;

        let WorkspaceResolveOutcome::Projected { results, .. } = outcome else {
            panic!("one non-registry root must not disable compatible sibling importers")
        };
        assert!(results[0].is_none());
        let timing = results[1]
            .as_ref()
            .expect("eligible importer should be projected")
            .stage_timing
            .workspace_union;
        assert!(results[2].is_some());
        assert_eq!(timing.importer_count, 3);
        assert_eq!(timing.eligible_importer_count, 2);
        assert_eq!(timing.projected_importer_count, 2);
        assert_eq!(timing.isolated_importer_count, 1);
        assert_eq!(timing.root_specifier_isolated_count, 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_resolution_falls_back_importer_when_ambient_peer_expansion_exceeds_cap() {
        // Each `peer-*@1.7.0` the importer gains brings a peer on the next
        // link at `>=1.5.0` and, through its `gate`, one at `<1.8.0`, so every
        // link needs its own expansion pass.
        let chain = ["peer-a", "peer-b", "peer-c", "peer-d", "peer-e"];
        let gates = ["gate-a", "gate-b", "gate-c", "gate-d"];
        let mut cache = split_peer_consumers("peer-a");
        for (index, link) in chain.iter().enumerate() {
            let info = match (gates.get(index), chain.get(index + 1)) {
                (Some(gate), Some(next)) => {
                    cache.push((gate, cached_package(&[("1.0.0", &[], &[(next, "<1.8.0")])])));
                    cached_package(&[
                        ("1.9.0", &[(gate, "1.0.0")], &[(next, ">=1.5.0")]),
                        ("1.7.0", &[(gate, "1.0.0")], &[(next, ">=1.5.0")]),
                        ("1.0.0", &[], &[]),
                    ])
                }
                _ => cached_package(&[
                    ("1.9.0", &[], &[]),
                    ("1.7.0", &[], &[]),
                    ("1.0.0", &[], &[]),
                ]),
            };
            cache.push((link, info));
        }
        let declared = chain.map(|link| (link, "1.0.0"));
        let outcome = resolve_roots_with_policies(
            split_peer_roots(&declared),
            cache,
            vec![ResolverPolicy::default(); 2],
        )
        .await;

        let WorkspaceResolveOutcome::Projected { results, .. } = outcome else {
            panic!("the union should preserve projections that converged before the cap")
        };
        let timing = results[0]
            .as_ref()
            .expect("converged importer should remain projected")
            .stage_timing
            .workspace_union;
        assert!(results[1].is_none());
        assert_eq!(timing.ambient_peer_expansion_pass_count, 4);
        assert!(timing.ambient_peer_expansion_capped);
        assert_eq!(timing.ambient_peer_cap_isolated_count, 1);
        assert_eq!(timing.isolated_importer_count, 1);
    }

    #[test]
    fn workspace_projection_retains_timing_when_every_importer_is_isolated() {
        let outcome = WorkspaceProjectionPass {
            projected: vec![None, None],
            final_union_cache: None,
            missing_ambient_peers: Vec::new(),
            missing_peer_histories: Vec::new(),
            union_stage_timing: Default::default(),
            eligible_importer_count: 2,
            release_age_policy_isolated_count: 0,
            projection_isolated_count: 0,
            ambient_peer_pending_importer_count: 2,
        }
        .into_outcome(4, 0, true, 2, 0);

        let WorkspaceResolveOutcome::Projected { results, timing } = outcome else {
            panic!("isolated projections should preserve the union outcome")
        };
        assert!(results.iter().all(Option::is_none));
        assert_eq!(timing.ambient_peer_expansion_pass_count, 4);
        assert!(timing.ambient_peer_expansion_capped);
        assert_eq!(timing.ambient_peer_cap_isolated_count, 2);
        assert_eq!(timing.isolated_importer_count, 2);
    }

    #[test]
    fn union_policy_loads_release_times_only_for_direct_dependencies_of_members_in_the_union() {
        let roots = vec![
            RootDependencies::required(HashMap::from([(
                "first-direct".to_string(),
                "^1.0.0".to_string(),
            )])),
            RootDependencies::required(HashMap::from([(
                "second-direct".to_string(),
                "^1.0.0".to_string(),
            )])),
            RootDependencies::required(HashMap::from([
                ("isolated-direct".to_string(), "^1.0.0".to_string()),
                ("local".to_string(), "file:../local".to_string()),
            ])),
        ];
        let policies: Vec<_> = ["first-direct", "second-direct", "isolated-direct"]
            .into_iter()
            .map(|direct| {
                ResolverPolicy::with_cutoff_unix_and_release_age_packages(
                    86_400,
                    1_735_776_000,
                    Default::default(),
                    [CanonicalKey::from_dep_name(direct)],
                )
            })
            .collect();
        let UnionRoots { slots, .. } =
            union_root_dependencies(&roots).expect("fixture roots parse");
        assert!(
            slots[2].is_none(),
            "a file: dependency leaves its member out"
        );

        let union = union_policy(&policies[0], &policies, &slots);

        for name in ["first-direct", "second-direct"] {
            assert!(
                union.release_times_needed_for_package(&CanonicalKey::from_dep_name(name)),
                "{name}"
            );
        }
        assert!(
            !union
                .release_times_needed_for_package(&CanonicalKey::from_dep_name("isolated-direct"))
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_resolution_falls_back_only_the_importer_with_a_too_new_direct_root() {
        const CUTOFF_UNIX: i64 = 1_735_776_000;
        let roots = vec![
            RootDependencies::required(HashMap::from([(
                "recent".to_string(),
                "1.0.0".to_string(),
            )])),
            RootDependencies::required(HashMap::from([(
                "stable".to_string(),
                "1.0.0".to_string(),
            )])),
        ];
        let policies = vec![
            ResolverPolicy::with_cutoff_unix_and_release_age_packages(
                86_400,
                CUTOFF_UNIX,
                Default::default(),
                [CanonicalKey::from_dep_name("recent")],
            ),
            ResolverPolicy::with_cutoff_unix_and_release_age_packages(
                86_400,
                CUTOFF_UNIX,
                Default::default(),
                [CanonicalKey::from_dep_name("stable")],
            ),
        ];
        let outcome = resolve_roots_with_policies(
            roots,
            vec![
                (
                    "recent",
                    cached_package_with_publish_time("recent", "2025-01-03T00:00:00.000Z"),
                ),
                (
                    "stable",
                    cached_package_with_publish_time("stable", "2020-01-01T00:00:00.000Z"),
                ),
            ],
            policies,
        )
        .await;

        let WorkspaceResolveOutcome::Projected { results, .. } = outcome else {
            panic!("direct-scoped release-age policies should share the union traversal")
        };
        assert!(results[0].is_none());
        assert!(results[1].is_some());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_projection_records_an_automatic_peer_under_a_name_another_package_resolved() {
        let roots = vec![
            RootDependencies::required(HashMap::from([
                ("plugin".to_string(), "1.0.0".to_string()),
                ("rx".to_string(), "1.0.0".to_string()),
            ]))
            .with_undeclared_names(HashSet::from(["rx".to_string()])),
            RootDependencies::required(HashMap::from([("rx".to_string(), "1.0.0".to_string())])),
        ];
        let outcome = resolve_roots_with_policies(
            roots,
            vec![
                (
                    "plugin",
                    cached_package(&[("1.0.0", &[], &[("rx", "^2.0.0")])]),
                ),
                (
                    "rx",
                    cached_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]),
                ),
            ],
            vec![ResolverPolicy::default(); 2],
        )
        .await;

        let WorkspaceResolveOutcome::Projected { results, .. } = outcome else {
            panic!("workspace union should project importers")
        };
        let importer = results[0]
            .as_ref()
            .expect("the plugin's importer should be projected");
        assert_eq!(importer.ambient_peer_installs, ["rx".to_string()]);
        let rx_versions = importer
            .packages
            .iter()
            .filter(|package| package.package.canonical_name() == "rx")
            .map(|package| package.version.to_string())
            .collect::<HashSet<_>>();
        assert_eq!(
            rx_versions,
            HashSet::from(["1.0.0".to_string(), "2.0.0".to_string()]),
            "the undeclared root keeps its copy beside the plugin's automatic peer"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_projection_keeps_declared_root_when_ambient_peer_synthesizes_newer_same_name() {
        let roots = vec![
            RootDependencies::required(HashMap::from([
                ("react".to_string(), "19.1.4".to_string()),
                ("ui".to_string(), "1.0.0".to_string()),
            ])),
            RootDependencies::required(HashMap::from([(
                "react".to_string(),
                "19.1.4".to_string(),
            )])),
        ];
        let outcome = resolve_roots_with_policies(
            roots,
            vec![
                (
                    "ui",
                    cached_package(&[("1.0.0", &[], &[("react-dom", "^19.0.0")])]),
                ),
                (
                    "react-dom",
                    cached_package(&[("19.3.1", &[], &[("react", "^19.3.1")])]),
                ),
                (
                    "react",
                    cached_package(&[("19.3.1", &[], &[]), ("19.1.4", &[], &[])]),
                ),
            ],
            vec![ResolverPolicy::default(); 2],
        )
        .await;

        let WorkspaceResolveOutcome::Projected { results, .. } = outcome else {
            panic!("workspace union should project importers")
        };
        let ui_result = results[0]
            .as_ref()
            .expect("ui importer should be projected");
        let root_react = ui_result
            .root_resolutions
            .get("react")
            .expect("declared react root must remain present");
        assert_eq!(
            root_react.version, "19.1.4",
            "ambient peer synthesis must not overwrite manifest-declared root_resolutions"
        );
        assert!(
            !ui_result
                .ambient_peer_installs
                .iter()
                .any(|name| name == "react"),
            "manifest-declared root must not be recorded as an ambient peer install"
        );

        let mut reachable = HashSet::new();
        let mut queue: std::collections::VecDeque<_> = ui_result
            .root_resolutions
            .values()
            .map(|res| res.target)
            .collect();
        let by_id: HashMap<_, _> = ui_result
            .packages
            .iter()
            .map(|pkg| (pkg.resolution_id, pkg))
            .collect();
        while let Some(id) = queue.pop_front() {
            if !reachable.insert(id) {
                continue;
            }
            if let Some(pkg) = by_id.get(&id) {
                queue.extend(pkg.dependency_targets.values().copied());
                queue.extend(pkg.peer_targets.values().copied());
            }
        }
        for pkg in &ui_result.packages {
            assert!(
                reachable.contains(&pkg.resolution_id),
                "projected package {}@{} must be reachable from exact roots",
                pkg.package,
                pkg.version
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_projection_retains_converged_importer_and_shares_final_cache_after_ambient_expansion()
     {
        let mut cache = split_peer_consumers("runtime");
        cache.push((
            "runtime",
            cached_package(&[
                ("1.9.0", &[], &[]),
                ("1.7.0", &[], &[]),
                ("1.0.0", &[], &[]),
            ]),
        ));
        let results = resolve_roots(split_peer_roots(&[("runtime", "1.0.0")]), cache).await;

        assert!(
            Arc::ptr_eq(&results[0].cache, &results[1].cache),
            "retained converged importers must share the final union cache Arc"
        );
        assert!(results[0].ambient_peer_installs.is_empty());
        assert_eq!(results[1].ambient_peer_installs, vec!["runtime"]);
        assert!(results[0].packages.iter().any(|p| {
            p.package.canonical_name() == "runtime" && p.version.to_string() == "1.0.0"
        }));
        assert!(results[1].packages.iter().any(|p| {
            p.package.canonical_name() == "runtime" && p.version.to_string() == "1.7.0"
        }));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ambient_peer_expansion_reprojects_earlier_importer_when_new_root_changes_shared_edge()
    {
        let mut cache = split_peer_consumers("runtime");
        cache.extend([
            (
                "app",
                cached_package(&[("1.0.0", &[("runtime", "^1")], &[])]),
            ),
            (
                "runtime",
                cached_package(&[
                    ("1.9.0", &[], &[]),
                    ("1.7.0", &[], &[]),
                    ("1.0.0", &[], &[]),
                ]),
            ),
        ]);
        let results = resolve_roots(
            split_peer_roots(&[("runtime", "1.0.0"), ("app", "1.0.0")]),
            cache,
        )
        .await;

        let importer_a = &results[0];
        let app_pkg = importer_a
            .packages
            .iter()
            .find(|pkg| pkg.package.canonical_name() == "app")
            .expect("importer A includes app");
        let app_runtime_id = app_pkg
            .dependency_targets
            .get("runtime")
            .expect("app has runtime edge");
        let app_runtime_pkg = importer_a
            .packages
            .iter()
            .find(|pkg| pkg.resolution_id == *app_runtime_id)
            .expect("runtime target present in importer A packages");
        // After pass 1 adds runtime@1.7.0 as an ambient peer root for importer B,
        // app's edge in the final union selects 1.7.0; importer A must be re-projected
        // from the final union rather than keeping its stale pass-0 edge to 1.0.0.
        assert_eq!(app_runtime_pkg.version.to_string(), "1.7.0");
    }

    #[test]
    fn find_union_registry_version_preserves_explicit_latest_and_short_circuits_on_first_match() {
        let meta: lpm_registry::PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "peer-pkg",
            "dist-tags": { "latest": "3.0.0" },
            "versions": {
                "1.0.0": { "name": "peer-pkg", "version": "1.0.0", "dependencies": {} },
                "2.0.0": { "name": "peer-pkg", "version": "2.0.0", "dependencies": {} },
                "3.0.0": {
                    "name": "peer-pkg",
                    "version": "3.0.0",
                    "deprecated": "use replacement",
                    "dependencies": {}
                }
            }
        }))
        .unwrap();
        let info = crate::provider::parse_owned_metadata_to_cache_info(meta);
        let latest = info.latest_version.as_ref();

        let mut range_evals = 0usize;
        let range_pick = find_union_registry_version(&info, None, latest, false, |_| {
            range_evals += 1;
            true
        });
        assert_eq!(
            range_pick.map(ToString::to_string).as_deref(),
            Some("2.0.0")
        );
        assert_eq!(
            range_evals, 1,
            "find_union_registry_version must short-circuit on the first matching candidate"
        );

        let mut latest_evals = 0usize;
        let latest_pick = find_union_registry_version(&info, None, latest, true, |_| {
            latest_evals += 1;
            true
        });
        assert_eq!(
            latest_pick.map(ToString::to_string).as_deref(),
            Some("3.0.0")
        );
        assert_eq!(
            latest_evals, 1,
            "explicit latest dist-tag must pick deprecated latest on the very first check"
        );
    }

    #[test]
    fn union_peer_selection_recomputes_preserve_deprecated_latest_per_tier_and_skips_refused_versions()
     {
        let meta: lpm_registry::PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "peer-pkg",
            "dist-tags": { "latest": "3.0.0" },
            "versions": {
                "1.0.0": { "name": "peer-pkg", "version": "1.0.0", "dependencies": {} },
                "2.0.0": { "name": "peer-pkg", "version": "2.0.0", "dependencies": {} },
                "3.0.0": {
                    "name": "peer-pkg",
                    "version": "3.0.0",
                    "deprecated": "use replacement",
                    "dependencies": {}
                }
            }
        }))
        .unwrap();
        let mut info = crate::provider::parse_owned_metadata_to_cache_info(meta);

        // An optional "^4.0.0" constraint has no matching version, so selection
        // drops to the required-only "*" tier. That tier must not inherit
        // preserve_deprecated_latest from the dropped optional "latest"
        // constraint, so active 2.0.0 beats deprecated 3.0.0.
        let req_required = (
            0usize,
            "peer-pkg".to_string(),
            NpmRange::parse_registry_spec("*").unwrap(),
            false,
        );
        let req_opt_latest = (
            1usize,
            "peer-pkg".to_string(),
            NpmRange::parse_registry_spec("latest").unwrap(),
            true,
        );
        let req_opt_unmatched = (
            2usize,
            "peer-pkg".to_string(),
            NpmRange::parse_registry_spec("^4.0.0").unwrap(),
            true,
        );
        let requirements = [&req_required, &req_opt_latest, &req_opt_unmatched];
        let overrides = OverrideSet::empty();
        let policy = ResolverPolicy::default();
        let importer_roots = HashMap::new();

        let pick = select_union_peer_candidate(
            "peer-pkg",
            &requirements,
            [None, None],
            &[],
            &info,
            false,
            &overrides,
            &policy,
            &importer_roots,
            None,
        );
        match pick {
            UnionPeerCandidate::Selected {
                version,
                unsatisfied,
            } => {
                assert_eq!(version, "2.0.0");
                assert!(unsatisfied.is_empty());
            }
            _ => panic!("expected active 2.0.0 from required-only tier"),
        }

        // Marking 2.0.0 firewall-refused must skip 2.0.0 and pick active 1.0.0.
        info.record_refused_exact_version(
            crate::NpmVersion::new(2, 0, 0),
            crate::RegistryFetchFailure::FirewallBlocked(Box::new(
                lpm_common::NpmFirewallBlockedErrorContext::registry(
                    lpm_common::NpmFirewallBlockedPackage {
                        name: "peer-pkg".to_string(),
                        version: Some("2.0.0".to_string()),
                        verdict: "malicious".to_string(),
                        reason: "blocked".to_string(),
                        decision_id: None,
                        match_source: None,
                        policy_group: None,
                        summary: None,
                        report_url: None,
                        block_class: None,
                        bypassable: false,
                    },
                ),
            )),
        );
        let pick_after_refusal = select_union_peer_candidate(
            "peer-pkg",
            &requirements,
            [None, None],
            &[],
            &info,
            false,
            &overrides,
            &policy,
            &importer_roots,
            None,
        );
        match pick_after_refusal {
            UnionPeerCandidate::Selected {
                version,
                unsatisfied,
            } => {
                assert_eq!(version, "1.0.0");
                assert!(unsatisfied.is_empty());
            }
            _ => panic!("expected active 1.0.0 after 2.0.0 is firewall-refused"),
        }
    }

    #[test]
    fn select_union_peer_candidate_non_strict_prefers_mature_before_falling_back_to_immature() {
        let mut versions = Vec::new();
        for (ver, published_at, published_at_unix) in [
            ("2.0.0", "2026-12-26T00:00:00.000Z", 1_798_243_200),
            ("1.1.0", "2026-12-26T00:00:00.000Z", 1_798_243_200),
            ("1.0.0", "2025-01-01T00:00:00.000Z", 1_735_689_600),
        ] {
            versions.push(crate::ManifestVersion {
                version: crate::NpmVersion::parse(ver).unwrap(),
                dependencies: Vec::new(),
                peer_dependencies: Vec::new(),
                node_engine: None,
                platform: None,
                dist: crate::CachedDistInfo {
                    published_at: Some(published_at.to_string()),
                    published_at_unix: Some(published_at_unix),
                    ..Default::default()
                },
            });
        }
        let info = CachedPackageInfo::from_manifest_versions(
            None,
            true,
            true,
            HashSet::new(),
            HashSet::new(),
            true,
            Some(crate::NpmVersion::parse("2.0.0").unwrap()),
            versions,
        );
        let cutoff_unix = 1_760_000_000;
        let strict_policy =
            ResolverPolicy::with_cutoff_unix(86_400, cutoff_unix, Default::default());
        let non_strict_policy = strict_policy.clone().with_release_age_strict(false);
        let overrides = OverrideSet::empty();
        let importer_roots = HashMap::new();

        // When both mature 1.0.0 and immature 1.1.0 satisfy ^1.0.0, non-strict must pick 1.0.0.
        let req_v1 = (
            0usize,
            "peer-pkg".to_string(),
            NpmRange::parse("^1.0.0").unwrap(),
            false,
        );
        let picked_v1 = select_union_peer_candidate(
            "peer-pkg",
            &[&req_v1],
            [None, None],
            &[],
            &info,
            false,
            &overrides,
            &non_strict_policy,
            &importer_roots,
            None,
        );
        match picked_v1 {
            UnionPeerCandidate::Selected { version, .. } => assert_eq!(
                version, "1.0.0",
                "non-strict union peer selection must prefer mature 1.0.0 over immature 1.1.0"
            ),
            _ => panic!("expected mature 1.0.0"),
        }

        // When only immature 2.0.0 satisfies ^2.0.0, non-strict falls back while strict rejects.
        let req_v2 = (
            0usize,
            "peer-pkg".to_string(),
            NpmRange::parse("^2.0.0").unwrap(),
            false,
        );
        let picked_v2 = select_union_peer_candidate(
            "peer-pkg",
            &[&req_v2],
            [None, None],
            &[],
            &info,
            false,
            &overrides,
            &non_strict_policy,
            &importer_roots,
            None,
        );
        match picked_v2 {
            UnionPeerCandidate::Selected { version, .. } => assert_eq!(version, "2.0.0"),
            _ => panic!("expected non-strict fallback to 2.0.0"),
        }
        let strict_v2 = select_union_peer_candidate(
            "peer-pkg",
            &[&req_v2],
            [None, None],
            &[],
            &info,
            false,
            &overrides,
            &strict_policy,
            &importer_roots,
            None,
        );
        assert!(matches!(strict_v2, UnionPeerCandidate::Unavailable));
    }

    #[test]
    fn workspace_union_projection_excludes_scoped_local_override_nodes_from_unrelated_peer_importers()
     {
        use crate::{NpmVersion, ResolverPackage};

        // Union contains:
        // - debug@4.0.0 -> ms@2.1.98 (scoped local override node)
        // - peer-consumer@1.0.0 (peers on ms@^2.0.0)
        // - ms@2.1.3 (registry node)
        let debug_id = ResolutionNodeId::new(1);
        let local_ms_id = ResolutionNodeId::new(2);
        let peer_consumer_id = ResolutionNodeId::new(3);
        let reg_ms_id = ResolutionNodeId::new(4);

        let packages = vec![
            ResolvedPackage::from_parts(
                debug_id,
                ResolverPackage::npm("debug"),
                NpmVersion::parse("4.0.0").unwrap(),
                vec![("ms".to_string(), "2.1.98".to_string())],
                HashMap::from([("ms".to_string(), local_ms_id)]),
                HashSet::new(),
                HashMap::new(),
                Vec::new(),
                HashMap::new(),
                None,
                None,
                None,
                None,
                false,
            ),
            ResolvedPackage::from_parts(
                local_ms_id,
                ResolverPackage::npm("ms"),
                NpmVersion::parse("2.1.98").unwrap(),
                Vec::new(),
                HashMap::new(),
                HashSet::new(),
                HashMap::new(),
                Vec::new(),
                HashMap::new(),
                None,
                None,
                None,
                None,
                false,
            ),
            ResolvedPackage::from_parts(
                peer_consumer_id,
                ResolverPackage::npm("peer-consumer"),
                NpmVersion::parse("1.0.0").unwrap(),
                Vec::new(),
                HashMap::new(),
                HashSet::new(),
                HashMap::new(),
                Vec::new(),
                HashMap::new(),
                None,
                None,
                None,
                None,
                false,
            ),
            ResolvedPackage::from_parts(
                reg_ms_id,
                ResolverPackage::npm("ms"),
                NpmVersion::parse("2.1.3").unwrap(),
                Vec::new(),
                HashMap::new(),
                HashSet::new(),
                HashMap::new(),
                Vec::new(),
                HashMap::new(),
                None,
                None,
                None,
                None,
                false,
            ),
        ];

        let cache = Arc::new(HashMap::from([
            (
                CanonicalKey::npm("debug"),
                cached_package(&[("4.0.0", &[("ms", "^2.0.0")], &[])]),
            ),
            (
                CanonicalKey::npm("peer-consumer"),
                cached_package(&[("1.0.0", &[], &[("ms", "^2.0.0")])]),
            ),
            (
                CanonicalKey::npm("ms"),
                cached_package(&[("2.1.3", &[], &[])]),
            ),
        ]));

        let union = ResolveResult {
            packages,
            cache,
            applied_overrides: Vec::new(),
            override_warnings: Vec::new(),
            platform_skipped: 0,
            root_aliases: HashMap::from([
                ("slot-0-debug".to_string(), "debug".to_string()),
                (
                    "slot-1-peer-consumer".to_string(),
                    "peer-consumer".to_string(),
                ),
            ]),
            root_resolutions: HashMap::from([
                (
                    "slot-0-debug".to_string(),
                    RootResolution {
                        target: debug_id,
                        package: "debug".to_string(),
                        version: "4.0.0".to_string(),
                    },
                ),
                (
                    "slot-1-peer-consumer".to_string(),
                    RootResolution {
                        target: peer_consumer_id,
                        package: "peer-consumer".to_string(),
                        version: "1.0.0".to_string(),
                    },
                ),
            ]),
            local_override_nodes: HashSet::from([local_ms_id]),
            ambient_peer_installs: Vec::new(),
            removed_peers: HashSet::new(),
            peer_conflicts: Vec::new(),
            stage_timing: Default::default(),
        };

        let slots = vec![
            Some(vec![RootSlot {
                synthetic: "slot-0-debug".to_string(),
                local: "debug".to_string(),
                target: "debug".to_string(),
                optional: false,
                alias: false,
                declared: true,
            }]),
            Some(vec![RootSlot {
                synthetic: "slot-1-peer-consumer".to_string(),
                local: "peer-consumer".to_string(),
                target: "peer-consumer".to_string(),
                optional: false,
                alias: false,
                declared: true,
            }]),
        ];
        let indexes = UnionIndexes::new(&union, &slots);
        assert!(
            !indexes
                .artifact_index
                .contains_key(&("ms".to_string(), "2.1.98".to_string())),
            "scoped local_override_node must not appear in union artifact_index"
        );
        let mut parsed_peers_cache: Vec<Option<Vec<ParsedUnionPeer>>> =
            std::iter::repeat_with(|| None)
                .take(union.packages.len())
                .collect();
        let histories = PeerHistories::default();
        let policy = ResolverPolicy::default();
        let overrides = OverrideSet::empty();
        let context = ImporterProjectionContext {
            union: &union,
            package_index: &indexes.package_index,
            artifact_index: &indexes.artifact_index,
            packages_by_canonical: &indexes.packages_by_canonical,
            declared_by_canonical: &indexes.declared_by_canonical,
            union_sorted: indexes.union_sorted,
            overrides: &overrides,
            auto_install_peers: true,
            policy: &policy,
            workspace_specs: None,
            histories: &histories,
            importer_index: 1,
            root_package: None,
            own_peers: None,
        };
        let mut last_peer_bindings: Vec<SharedPeerBindingSlot> = vec![None; union.packages.len()];
        let projected = project_importer(
            slots[1].as_deref().unwrap(),
            &context,
            &mut parsed_peers_cache,
            &mut last_peer_bindings,
        )
        .expect("projection succeeds");
        let ImporterProjection::Projected(result) = projected else {
            panic!("expected projected importer result");
        };
        let consumer = result
            .packages
            .iter()
            .find(|p| p.package.canonical_name() == "peer-consumer")
            .unwrap();
        assert_eq!(
            consumer.peer_targets.get("ms").copied(),
            Some(reg_ms_id),
            "unrelated workspace importer must bind peer ms to registry 2.1.3, not scoped local override 2.1.98"
        );
        assert!(
            result.local_override_nodes.is_empty(),
            "unrelated importer projection must not contain scoped local_override_nodes"
        );
    }

    #[test]
    fn reconcile_union_versions_collapses_metro_mutual_pin_cycle_onto_exact_pin() {
        // Reproduces create-t3-turbo:
        // - @expo/metro exact-pins metro@0.83.3 and metro-config@0.83.3
        // - react-native asks for metro@^0.83.1 and metro-config@^0.83.1 (initially 0.83.8)
        // - metro@0.83.8 and metro-config@0.83.8 mutually exact-pin each other!
        let expo_id = ResolutionNodeId::new(1);
        let rn_id = ResolutionNodeId::new(2);
        let metro_3 = ResolutionNodeId::new(3);
        let config_3 = ResolutionNodeId::new(4);
        let metro_8 = ResolutionNodeId::new(5);
        let config_8 = ResolutionNodeId::new(6);

        let make_pkg = |id, name, ver, deps: &[(&str, &str, ResolutionNodeId)]| {
            ResolvedPackage::from_parts(
                id,
                ResolverPackage::npm(name),
                NpmVersion::parse(ver).unwrap(),
                deps.iter()
                    .map(|(k, v, _)| ((*k).to_string(), (*v).to_string()))
                    .collect(),
                deps.iter()
                    .map(|(k, _, tid)| ((*k).to_string(), *tid))
                    .collect(),
                HashSet::new(),
                HashMap::new(),
                Vec::new(),
                HashMap::new(),
                None,
                None,
                None,
                None,
                false,
            )
        };

        let packages = vec![
            make_pkg(
                expo_id,
                "@expo/metro",
                "54.2.0",
                &[
                    ("metro", "0.83.3", metro_3),
                    ("metro-config", "0.83.3", config_3),
                ],
            ),
            make_pkg(
                rn_id,
                "react-native",
                "0.81.6",
                &[
                    ("metro", "0.83.8", metro_8),
                    ("metro-config", "0.83.8", config_8),
                ],
            ),
            make_pkg(
                metro_3,
                "metro",
                "0.83.3",
                &[("metro-config", "0.83.3", config_3)],
            ),
            make_pkg(
                config_3,
                "metro-config",
                "0.83.3",
                &[("metro", "0.83.3", metro_3)],
            ),
            make_pkg(
                metro_8,
                "metro",
                "0.83.8",
                &[("metro-config", "0.83.8", config_8)],
            ),
            make_pkg(
                config_8,
                "metro-config",
                "0.83.8",
                &[("metro", "0.83.8", metro_8)],
            ),
        ];

        let cache = Arc::new(HashMap::from([
            (
                CanonicalKey::npm("@expo/metro"),
                cached_package(&[(
                    "54.2.0",
                    &[("metro", "0.83.3"), ("metro-config", "0.83.3")],
                    &[],
                )]),
            ),
            (
                CanonicalKey::npm("react-native"),
                cached_package(&[(
                    "0.81.6",
                    &[("metro", "^0.83.1"), ("metro-config", "^0.83.1")],
                    &[],
                )]),
            ),
            (
                CanonicalKey::npm("metro"),
                cached_package(&[
                    ("0.83.3", &[("metro-config", "0.83.3")], &[]),
                    ("0.83.8", &[("metro-config", "0.83.8")], &[]),
                ]),
            ),
            (
                CanonicalKey::npm("metro-config"),
                cached_package(&[
                    ("0.83.3", &[("metro", "0.83.3")], &[]),
                    ("0.83.8", &[("metro", "0.83.8")], &[]),
                ]),
            ),
        ]));

        let mut union = ResolveResult {
            packages,
            cache,
            applied_overrides: Vec::new(),
            override_warnings: Vec::new(),
            platform_skipped: 0,
            root_aliases: HashMap::new(),
            root_resolutions: HashMap::from([
                (
                    "slot-0-expo".to_string(),
                    RootResolution {
                        target: expo_id,
                        package: "@expo/metro".to_string(),
                        version: "54.2.0".to_string(),
                    },
                ),
                (
                    "slot-1-rn".to_string(),
                    RootResolution {
                        target: rn_id,
                        package: "react-native".to_string(),
                        version: "0.81.6".to_string(),
                    },
                ),
            ]),
            local_override_nodes: HashSet::new(),
            ambient_peer_installs: Vec::new(),
            removed_peers: HashSet::new(),
            peer_conflicts: Vec::new(),
            stage_timing: Default::default(),
        };

        let root_deps = RootDependencies {
            dependencies: HashMap::from([
                ("slot-0-expo".to_string(), "54.2.0".to_string()),
                ("slot-1-rn".to_string(), "0.81.6".to_string()),
            ]),
            ..Default::default()
        };

        reconcile_union_versions(
            &mut union,
            &root_deps,
            &OverrideSet::empty(),
            &ResolverPolicy::default(),
        );

        let metro_versions: Vec<String> = union
            .packages
            .iter()
            .filter(|p| p.package.canonical_name() == "metro")
            .map(|p| p.version.to_string())
            .collect();
        let config_versions: Vec<String> = union
            .packages
            .iter()
            .filter(|p| p.package.canonical_name() == "metro-config")
            .map(|p| p.version.to_string())
            .collect();
        assert_eq!(metro_versions, vec!["0.83.3"]);
        assert_eq!(config_versions, vec!["0.83.3"]);
        let rn = union
            .packages
            .iter()
            .find(|p| p.package.canonical_name() == "react-native")
            .unwrap();
        assert_eq!(rn.dependency_targets.get("metro").copied(), Some(metro_3));
        assert_eq!(
            rn.dependency_targets.get("metro-config").copied(),
            Some(config_3)
        );
    }

    #[test]
    fn reconcile_union_versions_respects_deprecated_pin_and_locked_preferred_version() {
        let pin_id = ResolutionNodeId::new(1);
        let fresh_id = ResolutionNodeId::new(2);
        let old_dep_id = ResolutionNodeId::new(3);
        let new_dep_id = ResolutionNodeId::new(4);

        let make_pkg = |id, name, ver, deps: &[(&str, &str, ResolutionNodeId)]| {
            ResolvedPackage::from_parts(
                id,
                ResolverPackage::npm(name),
                NpmVersion::parse(ver).unwrap(),
                deps.iter()
                    .map(|(k, v, _)| ((*k).to_string(), (*v).to_string()))
                    .collect(),
                deps.iter()
                    .map(|(k, _, tid)| ((*k).to_string(), *tid))
                    .collect(),
                HashSet::new(),
                HashMap::new(),
                Vec::new(),
                HashMap::new(),
                None,
                None,
                None,
                None,
                false,
            )
        };

        // Case 1: deprecated exact pin must NOT pull a fresh flexible edge onto it (#19).
        let raw_dep_meta: lpm_registry::PackageMetadata =
            serde_json::from_value(serde_json::json!({
                "name": "lib",
                "dist-tags": { "latest": "1.2.0" },
                "versions": {
                    "1.0.0": { "name": "lib", "version": "1.0.0", "deprecated": "old" },
                    "1.2.0": { "name": "lib", "version": "1.2.0" }
                }
            }))
            .unwrap();
        let dep_info = Arc::new(crate::provider::parse_owned_full_metadata_to_cache_info(
            raw_dep_meta,
        ));
        let packages = vec![
            make_pkg(pin_id, "pinner", "1.0.0", &[("lib", "1.0.0", old_dep_id)]),
            make_pkg(fresh_id, "fresh", "1.0.0", &[("lib", "1.2.0", new_dep_id)]),
            make_pkg(old_dep_id, "lib", "1.0.0", &[]),
            make_pkg(new_dep_id, "lib", "1.2.0", &[]),
        ];
        let cache = Arc::new(HashMap::from([
            (
                CanonicalKey::npm("pinner"),
                cached_package(&[("1.0.0", &[("lib", "1.0.0")], &[])]),
            ),
            (
                CanonicalKey::npm("fresh"),
                cached_package(&[("1.0.0", &[("lib", "^1.0.0")], &[])]),
            ),
            (CanonicalKey::npm("lib"), dep_info),
        ]));
        let mut union = ResolveResult {
            packages,
            cache,
            applied_overrides: Vec::new(),
            override_warnings: Vec::new(),
            platform_skipped: 0,
            root_aliases: HashMap::new(),
            root_resolutions: HashMap::from([
                (
                    "slot-0-pinner".to_string(),
                    RootResolution {
                        target: pin_id,
                        package: "pinner".to_string(),
                        version: "1.0.0".to_string(),
                    },
                ),
                (
                    "slot-1-fresh".to_string(),
                    RootResolution {
                        target: fresh_id,
                        package: "fresh".to_string(),
                        version: "1.0.0".to_string(),
                    },
                ),
            ]),
            local_override_nodes: HashSet::new(),
            ambient_peer_installs: Vec::new(),
            removed_peers: HashSet::new(),
            peer_conflicts: Vec::new(),
            stage_timing: Default::default(),
        };
        let root_deps = RootDependencies {
            dependencies: HashMap::from([
                ("slot-0-pinner".to_string(), "1.0.0".to_string()),
                ("slot-1-fresh".to_string(), "1.0.0".to_string()),
            ]),
            ..Default::default()
        };
        reconcile_union_versions(
            &mut union,
            &root_deps,
            &OverrideSet::empty(),
            &ResolverPolicy::default(),
        );
        let fresh = union
            .packages
            .iter()
            .find(|p| p.package.canonical_name() == "fresh")
            .unwrap();
        assert_eq!(
            fresh.dependency_targets.get("lib").copied(),
            Some(new_dep_id),
            "fresh flexible edge must not be redirected onto a deprecated exact pin"
        );
    }

    #[test]
    fn project_importer_shares_arc_resolved_package_core_and_empty_peers() {
        let shared_id = ResolutionNodeId::new(1);
        let union = ResolveResult {
            packages: vec![ResolvedPackage::from_parts(
                shared_id,
                ResolverPackage::npm("shared-lib"),
                NpmVersion::parse("1.0.0").unwrap(),
                Vec::new(),
                HashMap::new(),
                HashSet::new(),
                HashMap::new(),
                Vec::new(),
                HashMap::new(),
                Some("https://registry.invalid/shared-lib-1.0.0.tgz".to_string()),
                Some("sha512-abc".to_string()),
                None,
                None,
                false,
            )],
            cache: Arc::new(HashMap::from([(
                CanonicalKey::npm("shared-lib"),
                cached_package(&[("1.0.0", &[], &[])]),
            )])),
            applied_overrides: Vec::new(),
            override_warnings: Vec::new(),
            platform_skipped: 0,
            root_aliases: HashMap::new(),
            root_resolutions: HashMap::from([
                (
                    "slot-0-shared".to_string(),
                    RootResolution {
                        target: shared_id,
                        package: "shared-lib".to_string(),
                        version: "1.0.0".to_string(),
                    },
                ),
                (
                    "slot-1-shared".to_string(),
                    RootResolution {
                        target: shared_id,
                        package: "shared-lib".to_string(),
                        version: "1.0.0".to_string(),
                    },
                ),
            ]),
            local_override_nodes: HashSet::new(),
            ambient_peer_installs: Vec::new(),
            removed_peers: HashSet::new(),
            peer_conflicts: Vec::new(),
            stage_timing: Default::default(),
        };
        let slots = vec![
            Some(vec![RootSlot {
                synthetic: "slot-0-shared".to_string(),
                local: "shared-lib".to_string(),
                target: "shared-lib".to_string(),
                optional: false,
                alias: false,
                declared: true,
            }]),
            Some(vec![RootSlot {
                synthetic: "slot-1-shared".to_string(),
                local: "shared-lib".to_string(),
                target: "shared-lib".to_string(),
                optional: true,
                alias: false,
                declared: true,
            }]),
        ];
        let indexes = UnionIndexes::new(&union, &slots);
        let mut parsed_peers_cache: Vec<Option<Vec<ParsedUnionPeer>>> =
            std::iter::repeat_with(|| None).take(1).collect();
        let mut last_peer_bindings: Vec<SharedPeerBindingSlot> = vec![None; 1];
        let histories = PeerHistories::default();
        let policy = ResolverPolicy::default();
        let overrides = OverrideSet::empty();

        let project = |importer_index: usize,
                       parsed_peers_cache: &mut Vec<Option<Vec<ParsedUnionPeer>>>,
                       last_peer_bindings: &mut Vec<SharedPeerBindingSlot>| {
            let ctx = ImporterProjectionContext {
                union: &union,
                package_index: &indexes.package_index,
                artifact_index: &indexes.artifact_index,
                packages_by_canonical: &indexes.packages_by_canonical,
                declared_by_canonical: &indexes.declared_by_canonical,
                union_sorted: indexes.union_sorted,
                overrides: &overrides,
                auto_install_peers: true,
                policy: &policy,
                workspace_specs: None,
                histories: &histories,
                importer_index,
                root_package: None,
                own_peers: None,
            };
            match project_importer(
                slots[importer_index].as_deref().unwrap(),
                &ctx,
                parsed_peers_cache,
                last_peer_bindings,
            )
            .unwrap()
            {
                ImporterProjection::Projected(res) => res,
                _ => panic!("expected projected"),
            }
        };

        let res_a = project(0, &mut parsed_peers_cache, &mut last_peer_bindings);
        let res_b = project(1, &mut parsed_peers_cache, &mut last_peer_bindings);
        assert!(Arc::ptr_eq(
            &res_a.packages[0].shared,
            &res_b.packages[0].shared
        ));
        assert!(Arc::ptr_eq(
            &res_a.packages[0].peers,
            &res_b.packages[0].peers
        ));
        assert!(Arc::ptr_eq(
            &res_a.packages[0].peer_targets,
            &res_b.packages[0].peer_targets
        ));
        assert!(!res_a.packages[0].optional);
        assert!(res_b.packages[0].optional);
    }

    #[test]
    fn reconcile_union_versions_preserves_optional_only_peer_providers_and_locked_versions() {
        let make_pkg = |id: ResolutionNodeId,
                        name: &str,
                        ver: &str,
                        deps: &[(&str, &str, ResolutionNodeId)],
                        optional: bool| {
            ResolvedPackage::from_parts(
                id,
                ResolverPackage::npm(name),
                NpmVersion::parse(ver).unwrap(),
                deps.iter()
                    .map(|(k, v, _)| ((*k).to_string(), (*v).to_string()))
                    .collect(),
                deps.iter()
                    .map(|(k, _, tid)| ((*k).to_string(), *tid))
                    .collect(),
                HashSet::new(),
                HashMap::new(),
                Vec::new(),
                HashMap::new(),
                None,
                None,
                None,
                None,
                optional,
            )
        };

        // 1. Optional-only exact pin must NOT be promoted to replace a required flexible node.
        let opt_pin_id = ResolutionNodeId::new(1);
        let req_new_id = ResolutionNodeId::new(2);
        let mut union_opt = ResolveResult {
            packages: vec![
                make_pkg(opt_pin_id, "lib", "1.0.0", &[], true),
                make_pkg(req_new_id, "lib", "1.9.0", &[], false),
            ],
            cache: Arc::new(HashMap::from([(
                CanonicalKey::npm("lib"),
                cached_package(&[("1.0.0", &[], &[]), ("1.9.0", &[], &[])]),
            )])),
            applied_overrides: Vec::new(),
            override_warnings: Vec::new(),
            platform_skipped: 0,
            root_aliases: HashMap::new(),
            root_resolutions: HashMap::from([
                (
                    "slot-opt".to_string(),
                    RootResolution {
                        target: opt_pin_id,
                        package: "lib".to_string(),
                        version: "1.0.0".to_string(),
                    },
                ),
                (
                    "slot-req".to_string(),
                    RootResolution {
                        target: req_new_id,
                        package: "lib".to_string(),
                        version: "1.9.0".to_string(),
                    },
                ),
            ]),
            local_override_nodes: HashSet::new(),
            ambient_peer_installs: Vec::new(),
            removed_peers: HashSet::new(),
            peer_conflicts: Vec::new(),
            stage_timing: Default::default(),
        };
        let root_deps_opt = RootDependencies {
            dependencies: HashMap::from([
                ("slot-opt".to_string(), "1.0.0".to_string()),
                ("slot-req".to_string(), "^1.0.0".to_string()),
            ]),
            optional_names: HashSet::from(["slot-opt".to_string()]),
            ..Default::default()
        };
        reconcile_union_versions(
            &mut union_opt,
            &root_deps_opt,
            &OverrideSet::empty(),
            &ResolverPolicy::default(),
        );
        assert_eq!(
            union_opt.root_resolutions["slot-req"].target, req_new_id,
            "optional-only exact pin must never replace a required flexible target"
        );

        // 2. Package family referenced as a peer provider must NOT be downgraded.
        let rt_old = ResolutionNodeId::new(10);
        let rt_new = ResolutionNodeId::new(11);
        let plugin_id = ResolutionNodeId::new(12);
        let mut union_peer = ResolveResult {
            packages: vec![
                make_pkg(rt_old, "runtime", "1.0.0", &[], false),
                make_pkg(rt_new, "runtime", "1.9.0", &[], false),
                make_pkg(plugin_id, "plugin", "1.0.0", &[], false),
            ],
            cache: Arc::new(HashMap::from([
                (
                    CanonicalKey::npm("runtime"),
                    cached_package(&[("1.0.0", &[], &[]), ("1.9.0", &[], &[])]),
                ),
                (
                    CanonicalKey::npm("plugin"),
                    cached_package(&[("1.0.0", &[], &[("runtime", "^1.5.0")])]),
                ),
            ])),
            applied_overrides: Vec::new(),
            override_warnings: Vec::new(),
            platform_skipped: 0,
            root_aliases: HashMap::new(),
            root_resolutions: HashMap::from([
                (
                    "slot-pin".to_string(),
                    RootResolution {
                        target: rt_old,
                        package: "runtime".to_string(),
                        version: "1.0.0".to_string(),
                    },
                ),
                (
                    "slot-flex".to_string(),
                    RootResolution {
                        target: rt_new,
                        package: "runtime".to_string(),
                        version: "1.9.0".to_string(),
                    },
                ),
                (
                    "slot-plugin".to_string(),
                    RootResolution {
                        target: plugin_id,
                        package: "plugin".to_string(),
                        version: "1.0.0".to_string(),
                    },
                ),
            ]),
            local_override_nodes: HashSet::new(),
            ambient_peer_installs: Vec::new(),
            removed_peers: HashSet::new(),
            peer_conflicts: Vec::new(),
            stage_timing: Default::default(),
        };
        let root_deps_peer = RootDependencies {
            dependencies: HashMap::from([
                ("slot-pin".to_string(), "1.0.0".to_string()),
                ("slot-flex".to_string(), "^1.0.0".to_string()),
                ("slot-plugin".to_string(), "1.0.0".to_string()),
            ]),
            ..Default::default()
        };
        reconcile_union_versions(
            &mut union_peer,
            &root_deps_peer,
            &OverrideSet::empty(),
            &ResolverPolicy::default(),
        );
        assert_eq!(
            union_peer.root_resolutions["slot-flex"].target, rt_new,
            "peer-provider family must not be downgraded out of incoming peer ranges"
        );

        // 3. Lockfile-preferred version must NOT be downgraded.
        let mut union_locked = ResolveResult {
            packages: vec![
                make_pkg(rt_old, "lib", "1.0.0", &[], false),
                make_pkg(rt_new, "lib", "1.9.0", &[], false),
            ],
            cache: Arc::new(HashMap::from([(
                CanonicalKey::npm("lib"),
                cached_package(&[("1.0.0", &[], &[]), ("1.9.0", &[], &[])]),
            )])),
            applied_overrides: Vec::new(),
            override_warnings: Vec::new(),
            platform_skipped: 0,
            root_aliases: HashMap::new(),
            root_resolutions: HashMap::from([
                (
                    "slot-pin".to_string(),
                    RootResolution {
                        target: rt_old,
                        package: "lib".to_string(),
                        version: "1.0.0".to_string(),
                    },
                ),
                (
                    "slot-flex".to_string(),
                    RootResolution {
                        target: rt_new,
                        package: "lib".to_string(),
                        version: "1.9.0".to_string(),
                    },
                ),
            ]),
            local_override_nodes: HashSet::new(),
            ambient_peer_installs: Vec::new(),
            removed_peers: HashSet::new(),
            peer_conflicts: Vec::new(),
            stage_timing: Default::default(),
        };
        let root_deps_locked = RootDependencies {
            dependencies: HashMap::from([
                ("slot-pin".to_string(), "1.0.0".to_string()),
                ("slot-flex".to_string(), "^1.0.0".to_string()),
            ]),
            ..Default::default()
        };
        let locked_policy = ResolverPolicy::default().with_preferred_versions(Arc::new(
            crate::PreferredVersionSet::new(ahash::AHashMap::from([(
                CanonicalKey::npm("lib"),
                vec![NpmVersion::parse("1.9.0").unwrap()],
            )])),
        ));
        reconcile_union_versions(
            &mut union_locked,
            &root_deps_locked,
            &OverrideSet::empty(),
            &locked_policy,
        );
        assert_eq!(
            union_locked.root_resolutions["slot-flex"].target, rt_new,
            "lockfile-preferred version must not be overwritten by reconciliation"
        );

        // 4. Ancestor of a peer provider must NOT be rewritten if rewriting would prune the provider.
        let wrap_old = ResolutionNodeId::new(20);
        let wrap_new = ResolutionNodeId::new(21);
        let rt_v2 = ResolutionNodeId::new(22);
        let plugin_v2 = ResolutionNodeId::new(23);
        let mut union_anc = ResolveResult {
            packages: vec![
                make_pkg(wrap_old, "wrapper", "1.0.0", &[], false),
                make_pkg(
                    wrap_new,
                    "wrapper",
                    "1.9.0",
                    &[("runtime", "2.0.0", rt_v2)],
                    false,
                ),
                make_pkg(rt_v2, "runtime", "2.0.0", &[], false),
                make_pkg(plugin_v2, "plugin", "1.0.0", &[], false),
            ],
            cache: Arc::new(HashMap::from([
                (
                    CanonicalKey::npm("wrapper"),
                    cached_package(&[("1.0.0", &[], &[]), ("1.9.0", &[("runtime", "2.0.0")], &[])]),
                ),
                (
                    CanonicalKey::npm("runtime"),
                    cached_package(&[("2.0.0", &[], &[])]),
                ),
                (
                    CanonicalKey::npm("plugin"),
                    cached_package(&[("1.0.0", &[], &[("runtime", "^2.0.0")])]),
                ),
            ])),
            applied_overrides: Vec::new(),
            override_warnings: Vec::new(),
            platform_skipped: 0,
            root_aliases: HashMap::new(),
            root_resolutions: HashMap::from([
                (
                    "slot-pin".to_string(),
                    RootResolution {
                        target: wrap_old,
                        package: "wrapper".to_string(),
                        version: "1.0.0".to_string(),
                    },
                ),
                (
                    "slot-flex".to_string(),
                    RootResolution {
                        target: wrap_new,
                        package: "wrapper".to_string(),
                        version: "1.9.0".to_string(),
                    },
                ),
                (
                    "slot-plugin".to_string(),
                    RootResolution {
                        target: plugin_v2,
                        package: "plugin".to_string(),
                        version: "1.0.0".to_string(),
                    },
                ),
            ]),
            local_override_nodes: HashSet::new(),
            ambient_peer_installs: Vec::new(),
            removed_peers: HashSet::new(),
            peer_conflicts: Vec::new(),
            stage_timing: Default::default(),
        };
        let root_deps_anc = RootDependencies {
            dependencies: HashMap::from([
                ("slot-pin".to_string(), "1.0.0".to_string()),
                ("slot-flex".to_string(), "^1.0.0".to_string()),
                ("slot-plugin".to_string(), "1.0.0".to_string()),
            ]),
            ..Default::default()
        };
        reconcile_union_versions(
            &mut union_anc,
            &root_deps_anc,
            &OverrideSet::empty(),
            &ResolverPolicy::default(),
        );
        assert_eq!(
            union_anc.root_resolutions["slot-flex"].target, wrap_new,
            "ancestor providing a peer provider must not be rewritten"
        );

        // 5. External (injected workspace member) peer provider must NOT be downgraded.
        let mut union_ext = ResolveResult {
            packages: vec![
                make_pkg(rt_old, "runtime", "1.0.0", &[], false),
                make_pkg(rt_new, "runtime", "1.9.0", &[], false),
            ],
            cache: Arc::new(HashMap::from([(
                CanonicalKey::npm("runtime"),
                cached_package(&[("1.0.0", &[], &[]), ("1.9.0", &[], &[])]),
            )])),
            applied_overrides: Vec::new(),
            override_warnings: Vec::new(),
            platform_skipped: 0,
            root_aliases: HashMap::new(),
            root_resolutions: HashMap::from([
                (
                    "slot-pin".to_string(),
                    RootResolution {
                        target: rt_old,
                        package: "runtime".to_string(),
                        version: "1.0.0".to_string(),
                    },
                ),
                (
                    "slot-flex".to_string(),
                    RootResolution {
                        target: rt_new,
                        package: "runtime".to_string(),
                        version: "1.9.0".to_string(),
                    },
                ),
            ]),
            local_override_nodes: HashSet::new(),
            ambient_peer_installs: Vec::new(),
            removed_peers: HashSet::new(),
            peer_conflicts: Vec::new(),
            stage_timing: Default::default(),
        };
        let root_deps_ext = RootDependencies {
            dependencies: HashMap::from([
                ("slot-pin".to_string(), "1.0.0".to_string()),
                ("slot-flex".to_string(), "^1.0.0".to_string()),
            ]),
            external_peer_providers: HashSet::from(["runtime".to_string()]),
            ..Default::default()
        };
        reconcile_union_versions(
            &mut union_ext,
            &root_deps_ext,
            &OverrideSet::empty(),
            &ResolverPolicy::default(),
        );
        assert_eq!(
            union_ext.root_resolutions["slot-flex"].target, rt_new,
            "external/injected workspace member peer provider must not be downgraded"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn union_projection_binds_peer_to_project_and_nearest_ancestor_and_rebinds_optional_and_rejects_incompatible_alias()
     {
        // Importer 0: declares react@18.3.1, hooks (peer react >=18), widget (dep react@19.1.0)
        // Importer 1: declares react@19.1.0, bundle (dep react@18.3.1, hooks)
        // Importer 2: declares ts-jest (peer jest ^30, optional peer jest-util ^30)
        // Importer 3: declares ts-estree (peer typescript >=4 <6.1, optional aliased peer @typescript/native: npm:typescript@>=7.1 <7.2)
        let roots = vec![
            RootDependencies::required(HashMap::from([
                ("react".to_string(), "^18.0.0".to_string()),
                ("hooks".to_string(), "1.0.0".to_string()),
                ("widget".to_string(), "1.0.0".to_string()),
            ])),
            RootDependencies::required(HashMap::from([
                ("react".to_string(), "^19.0.0".to_string()),
                ("bundle".to_string(), "1.0.0".to_string()),
            ])),
            RootDependencies::required(HashMap::from([(
                "ts-jest".to_string(),
                "29.4.16".to_string(),
            )])),
            RootDependencies::required(HashMap::from([(
                "ts-estree".to_string(),
                "8.79.0".to_string(),
            )])),
        ];
        let results = resolve_roots(
            roots,
            vec![
                (
                    "react",
                    cached_package(&[("19.1.0", &[], &[]), ("18.3.1", &[], &[])]),
                ),
                (
                    "hooks",
                    cached_package(&[("1.0.0", &[], &[("react", ">=18")])]),
                ),
                (
                    "widget",
                    cached_package(&[("1.0.0", &[("react", "^19.0.0")], &[])]),
                ),
                (
                    "bundle",
                    cached_package(&[("1.0.0", &[("react", "^18.0.0"), ("hooks", "1.0.0")], &[])]),
                ),
                (
                    "ts-jest",
                    package_with(
                        &[(
                            "29.4.16",
                            &[],
                            &[("jest", "^30.0.0"), ("jest-util", "^30.0.0")],
                        )],
                        |manifest| {
                            manifest.peer_dependencies[1].optional = true;
                        },
                    ),
                ),
                (
                    "jest",
                    cached_package(&[("30.5.2", &[("jest-util", "^30.5.1")], &[])]),
                ),
                ("jest-util", cached_package(&[("30.5.1", &[], &[])])),
                (
                    "ts-estree",
                    package_with(
                        &[("8.79.0", &[], &[("typescript", ">=4.8.4 <6.1.0")])],
                        |manifest| {
                            manifest.peer_dependencies.push(
                                crate::provider::ManifestPeerDependency {
                                    name: "@typescript/native".to_string(),
                                    range: ">=7.1.2 <7.2.0".to_string(),
                                    alias: Some("typescript".to_string()),
                                    optional: true,
                                },
                            );
                        },
                    ),
                ),
                ("typescript", cached_package(&[("6.0.3", &[], &[])])),
            ],
        )
        .await;

        assert_eq!(
            peer_target_version(&results[0], "hooks", "react").as_deref(),
            Some("18.3.1"),
            "workspace importer's hooks must bind to importer's react@18.3.1, not widget's react@19.1.0"
        );
        assert_eq!(
            peer_target_version(&results[1], "hooks", "react").as_deref(),
            Some("18.3.1"),
            "workspace importer's bundle->hooks must bind to nearest ancestor bundle's react@18.3.1, not root's react@19.1.0"
        );
        assert_eq!(
            peer_target_version(&results[2], "ts-jest", "jest-util").as_deref(),
            Some("30.5.1"),
            "workspace importer's optional peer jest-util must re-bind when jest enters on a later pass"
        );
        assert_eq!(
            peer_target_version(&results[3], "ts-estree", "typescript").as_deref(),
            Some("6.0.3")
        );
        assert_eq!(
            peer_target_version(&results[3], "ts-estree", "@typescript/native"),
            None,
            "workspace importer must NOT bind aliased optional peer @typescript/native to incompatible typescript@6.0.3"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn project_importer_filters_override_warnings_to_importers_resolving_the_target_package()
    {
        let roots = vec![
            RootDependencies::required(HashMap::from([("ms".to_string(), "^1.0.0".to_string())])),
            RootDependencies::required(HashMap::from([(
                "chalk".to_string(),
                "^1.0.0".to_string(),
            )])),
        ];
        let policies = vec![ResolverPolicy::default(); roots.len()];
        let overrides = OverrideSet::parse(
            &HashMap::new(),
            &HashMap::from([("ms@^1".to_string(), "99.0.0".to_string())]),
            &HashMap::new(),
        )
        .expect("override should parse");
        let outcome = resolve_roots_with_policies_and_overrides(
            roots,
            vec![
                ("ms", cached_package(&[("1.0.0", &[], &[])])),
                ("chalk", cached_package(&[("1.0.0", &[], &[])])),
            ],
            policies,
            overrides,
        )
        .await;

        let WorkspaceResolveOutcome::Projected { results, .. } = outcome else {
            panic!("independent members should project from union")
        };
        let first = results[0].as_ref().expect("first member projected");
        let other = results[1].as_ref().expect("other member projected");
        assert_eq!(
            first.override_warnings.len(),
            1,
            "member resolving `ms` must receive the unapplied override warning"
        );
        assert_eq!(first.override_warnings[0].package, "ms");
        assert!(
            other.override_warnings.is_empty(),
            "independent member must not receive `ms` override warnings: {:?}",
            other.override_warnings
        );

        // When member A requests `ms@^1` and member B requests `ms@^2`, a failed
        // ranged override `ms@^1 -> 99.0.0` must warn ONLY member A.
        let ranged_roots = vec![
            RootDependencies::required(HashMap::from([("ms".to_string(), "^1.0.0".to_string())])),
            RootDependencies::required(HashMap::from([("ms".to_string(), "^2.0.0".to_string())])),
        ];
        let ranged_policies = vec![ResolverPolicy::default(); ranged_roots.len()];
        let ranged_overrides = OverrideSet::parse(
            &HashMap::new(),
            &HashMap::from([("ms@^1".to_string(), "99.0.0".to_string())]),
            &HashMap::new(),
        )
        .expect("ranged override should parse");
        let ranged_outcome = resolve_roots_with_policies_and_overrides(
            ranged_roots,
            vec![(
                "ms",
                cached_package(&[("2.0.0", &[], &[]), ("1.0.0", &[], &[])]),
            )],
            ranged_policies,
            ranged_overrides,
        )
        .await;
        let WorkspaceResolveOutcome::Projected {
            results: ranged_results,
            ..
        } = ranged_outcome
        else {
            panic!("distinct major versions should project from union")
        };
        let member_v1 = ranged_results[0].as_ref().expect("v1 member projected");
        let member_v2 = ranged_results[1].as_ref().expect("v2 member projected");
        assert_eq!(
            member_v1.override_warnings.len(),
            1,
            "member requesting ms@^1 must receive the failed ms@^1 override warning"
        );
        assert_eq!(member_v1.override_warnings[0].raw_key, "ms@^1");
        assert!(
            member_v2.override_warnings.is_empty(),
            "member requesting ms@^2 must not receive ms@^1 override warning: {:?}",
            member_v2.override_warnings
        );
    }

    #[tokio::test]
    async fn multi_parent_unapplied_override_aggregates_into_single_warning_with_both_parents() {
        let dup_roots = vec![
            RootDependencies::required(HashMap::from([
                ("debug".to_string(), "^1.0.0".to_string()),
                ("send".to_string(), "^1.0.0".to_string()),
            ])),
            RootDependencies::required(HashMap::from([(
                "chalk".to_string(),
                "^1.0.0".to_string(),
            )])),
        ];
        let dup_overrides = OverrideSet::parse(
            &HashMap::new(),
            &HashMap::from([("ms".to_string(), "99.0.0".to_string())]),
            &HashMap::new(),
        )
        .expect("ms override should parse");
        let dup_outcome = resolve_roots_with_policies_and_overrides(
            dup_roots,
            vec![
                (
                    "debug",
                    cached_package(&[("1.0.0", &[("ms", "^1.0.0")], &[])]),
                ),
                (
                    "send",
                    cached_package(&[("1.0.0", &[("ms", "^1.0.0")], &[])]),
                ),
                ("ms", cached_package(&[("1.0.0", &[], &[])])),
                ("chalk", cached_package(&[("1.0.0", &[], &[])])),
            ],
            vec![ResolverPolicy::default(), ResolverPolicy::default()],
            dup_overrides,
        )
        .await;
        let WorkspaceResolveOutcome::Projected {
            results: dup_results,
            ..
        } = dup_outcome
        else {
            panic!("importers should project cleanly")
        };
        let multi_parent = dup_results[0]
            .as_ref()
            .expect("multi-parent importer projected");
        let unrelated = dup_results[1]
            .as_ref()
            .expect("unrelated importer projected");
        assert_eq!(
            multi_parent.override_warnings.len(),
            1,
            "two parents hitting the same unapplied override must emit exactly 1 deduplicated warning: {:?}",
            multi_parent.override_warnings
        );
        assert_eq!(
            multi_parent.override_warnings[0]
                .parent_resolution_ids
                .len(),
            2,
            "merged warning should retain both parent provenance IDs"
        );
        assert!(
            unrelated.override_warnings.is_empty(),
            "unrelated importer must not receive warning from debug/send"
        );
    }

    #[tokio::test]
    async fn project_importer_trims_override_warning_provenance_to_each_importer() {
        let roots = vec![
            RootDependencies::required(HashMap::from([("ms".to_string(), "^1.0.0".to_string())])),
            RootDependencies::required(HashMap::from([("ms".to_string(), "^1.0.0".to_string())])),
            RootDependencies::required(HashMap::from([(
                "debug".to_string(),
                "^1.0.0".to_string(),
            )])),
            RootDependencies::required(HashMap::from([("send".to_string(), "^1.0.0".to_string())])),
        ];
        let overrides = OverrideSet::parse(
            &HashMap::new(),
            &HashMap::from([("ms".to_string(), "99.0.0".to_string())]),
            &HashMap::new(),
        )
        .expect("ms override should parse");
        let outcome = resolve_roots_with_policies_and_overrides(
            roots,
            vec![
                (
                    "debug",
                    cached_package(&[("1.0.0", &[("ms", "^1.0.0")], &[])]),
                ),
                (
                    "send",
                    cached_package(&[("1.0.0", &[("ms", "^1.0.0")], &[])]),
                ),
                ("ms", cached_package(&[("1.0.0", &[], &[])])),
            ],
            vec![ResolverPolicy::default(); 4],
            overrides,
        )
        .await;
        let WorkspaceResolveOutcome::Projected { results, .. } = outcome else {
            panic!("importers should project cleanly")
        };

        let direct_a = results[0].as_ref().expect("direct_a projected");
        let direct_b = results[1].as_ref().expect("direct_b projected");
        let via_debug = results[2].as_ref().expect("via_debug projected");
        let via_send = results[3].as_ref().expect("via_send projected");

        assert_eq!(direct_a.override_warnings.len(), 1);
        assert_eq!(direct_b.override_warnings.len(), 1);
        assert_eq!(via_debug.override_warnings.len(), 1);
        assert_eq!(via_send.override_warnings.len(), 1);

        assert_eq!(
            direct_a.override_warnings[0].via_root_slots.len(),
            1,
            "direct importer A must retain only its own root slot: {:?}",
            direct_a.override_warnings[0].via_root_slots
        );
        assert!(
            direct_a.override_warnings[0]
                .parent_resolution_ids
                .is_empty(),
            "direct importer A must not retain transitive parent IDs from sibling importers: {:?}",
            direct_a.override_warnings[0].parent_resolution_ids
        );
        assert_eq!(
            direct_b.override_warnings[0].via_root_slots.len(),
            1,
            "direct importer B must retain only its own root slot: {:?}",
            direct_b.override_warnings[0].via_root_slots
        );
        assert_ne!(
            direct_a.override_warnings[0].via_root_slots,
            direct_b.override_warnings[0].via_root_slots,
            "each direct importer must retain its distinct synthetic root slot"
        );
        assert!(
            direct_b.override_warnings[0]
                .parent_resolution_ids
                .is_empty(),
            "direct importer B must not retain transitive parent IDs from sibling importers"
        );

        let debug_id = via_debug
            .packages
            .iter()
            .find(|pkg| pkg.package.canonical_name() == "debug")
            .expect("debug resolved in via_debug")
            .resolution_id;
        let send_id = via_send
            .packages
            .iter()
            .find(|pkg| pkg.package.canonical_name() == "send")
            .expect("send resolved in via_send")
            .resolution_id;

        assert!(
            via_debug.override_warnings[0].via_root_slots.is_empty(),
            "transitive importer via_debug must not retain other importers' root slots: {:?}",
            via_debug.override_warnings[0].via_root_slots
        );
        assert_eq!(
            via_debug.override_warnings[0].parent_resolution_ids,
            vec![debug_id],
            "via_debug must retain only debug's resolution ID"
        );
        assert!(
            via_send.override_warnings[0].via_root_slots.is_empty(),
            "transitive importer via_send must not retain other importers' root slots"
        );
        assert_eq!(
            via_send.override_warnings[0].parent_resolution_ids,
            vec![send_id],
            "via_send must retain only send's resolution ID"
        );
    }

    #[tokio::test]
    async fn project_importer_splits_conflicting_peer_contexts_in_place_matching_isolated_resolve()
    {
        // Importer 0 has two branches providing different versions of `react` (18 and 19)
        // to the same shared consumer `shared-ui@1.0.0` (which peers on `react@>=18`).
        // Importer 1 is an unrelated sibling so workspace union runs with >=2 importers.
        let roots = vec![
            RootDependencies::required(HashMap::from([
                ("branch-a".to_string(), "^1.0.0".to_string()),
                ("branch-b".to_string(), "^1.0.0".to_string()),
            ])),
            RootDependencies::required(HashMap::from([("leaf".to_string(), "^1.0.0".to_string())])),
        ];
        let cache_entries = vec![
            (
                "branch-a",
                cached_package(&[(
                    "1.0.0",
                    &[("react", "^18.0.0"), ("shared-ui", "^1.0.0")],
                    &[],
                )]),
            ),
            (
                "branch-b",
                cached_package(&[(
                    "1.0.0",
                    &[("react", "^19.0.0"), ("shared-ui", "^1.0.0")],
                    &[],
                )]),
            ),
            (
                "shared-ui",
                cached_package(&[("1.0.0", &[], &[("react", ">=18.0.0")])]),
            ),
            (
                "react",
                cached_package(&[("18.3.1", &[], &[]), ("19.1.0", &[], &[])]),
            ),
            ("leaf", cached_package(&[("1.0.0", &[], &[])])),
        ];
        let outcome = resolve_roots_with_policies_and_overrides(
            roots.clone(),
            cache_entries.clone(),
            vec![ResolverPolicy::default(); 2],
            OverrideSet::empty(),
        )
        .await;
        let WorkspaceResolveOutcome::Projected { results, .. } = outcome else {
            panic!("workspace union must project cleanly");
        };

        let projected = results[0].as_ref().expect(
            "importer with conflicting peer contexts must project in-place instead of ejecting",
        );
        let shared_ui_copies: Vec<&ResolvedPackage> = projected
            .packages
            .iter()
            .filter(|pkg| pkg.package.canonical_name() == "shared-ui")
            .collect();
        assert_eq!(
            shared_ui_copies.len(),
            2,
            "conflicting peer contexts must split shared-ui into two specialized copies"
        );
        let mut peer_versions: Vec<&str> = shared_ui_copies
            .iter()
            .map(|pkg| pkg.peers[0].target_version.as_str())
            .collect();
        peer_versions.sort_unstable();
        assert_eq!(peer_versions, vec!["18.3.1", "19.1.0"]);

        // Compare against isolated resolution of importer 0: peer bindings and conflicts must match.
        let isolated_cache: SharedCache = Arc::new(dashmap::DashMap::new());
        for (name, info) in cache_entries {
            isolated_cache.insert(CanonicalKey::from_dep_name(name), info);
        }
        let isolated = crate::greedy::fused::resolve_greedy_fused_attempt_roots(
            Arc::new(RegistryClient::new().with_cache_dir(None)),
            roots[0].clone(),
            OverrideSet::empty(),
            RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
            8,
            isolated_cache,
            true,
            true,
            ResolverPolicy::default(),
            None,
            None,
        )
        .await
        .expect("isolated resolve");
        type PeerTriple = (String, String, String);
        type PackagePeerSummary = (String, String, Vec<PeerTriple>);
        let summarize = |pkgs: &[ResolvedPackage]| -> Vec<PackagePeerSummary> {
            let mut out: Vec<PackagePeerSummary> = pkgs
                .iter()
                .map(|p| {
                    (
                        p.package.canonical_name(),
                        p.version.to_string(),
                        p.peers
                            .iter()
                            .map(|e| {
                                (
                                    e.local_name.clone(),
                                    e.target_name.clone(),
                                    e.target_version.clone(),
                                )
                            })
                            .collect(),
                    )
                })
                .collect();
            out.sort();
            out
        };
        assert_eq!(
            summarize(&projected.packages),
            summarize(&isolated.packages)
        );
        type ConflictTuple<'a> = (&'a str, &'a str, &'a [(String, String)]);
        fn conflict_tuples(reports: &[crate::PeerConflictReport]) -> Vec<ConflictTuple<'_>> {
            reports
                .iter()
                .map(|r| {
                    (
                        r.canonical.as_str(),
                        r.chosen_version.as_str(),
                        r.unsatisfied_consumers.as_slice(),
                    )
                })
                .collect()
        }
        assert_eq!(
            conflict_tuples(&projected.peer_conflicts),
            conflict_tuples(&isolated.peer_conflicts)
        );
    }

    #[tokio::test]
    async fn split_projected_importer_merges_and_sorts_peer_conflicts_deterministically_by_canonical()
     {
        // Build a 13-layer binary peer-context DAG (2^13 = 8192 > MAX_CLONES = 4096)
        // so `split_projected_importer_in_place` emits `<peer-context-clone-cap>`,
        // alongside two ambient peer conflicts (`zebra-peer` and `alpha-peer`) from
        // `project_peer_context`. Merged `peer_conflicts` must sort deterministically
        // by `canonical` (putting `<peer-context-clone-cap>` before `alpha-peer` and
        // `zebra-peer`), matching isolated resolution.
        const LAYERS: usize = 13;
        let mut cache_entries: Vec<(String, Arc<CachedPackageInfo>)> = Vec::new();

        for i in 0..LAYERS {
            let peer_name = format!("p{i}");
            let next_layer = format!("layer-{}", i + 1);
            let branch_a = format!("branch-{i}-a");
            let branch_b = format!("branch-{i}-b");
            let layer_name = format!("layer-{i}");

            cache_entries.push((
                peer_name.clone(),
                cached_package(&[("1.0.0", &[], &[]), ("2.0.0", &[], &[])]),
            ));
            cache_entries.push((
                branch_a.clone(),
                cached_package(&[(
                    "1.0.0",
                    &[
                        (peer_name.as_str(), "^1.0.0"),
                        (next_layer.as_str(), "1.0.0"),
                    ],
                    &[],
                )]),
            ));
            cache_entries.push((
                branch_b.clone(),
                cached_package(&[(
                    "1.0.0",
                    &[
                        (peer_name.as_str(), "^2.0.0"),
                        (next_layer.as_str(), "1.0.0"),
                    ],
                    &[],
                )]),
            ));
            cache_entries.push((
                layer_name,
                cached_package(&[(
                    "1.0.0",
                    &[(branch_a.as_str(), "1.0.0"), (branch_b.as_str(), "1.0.0")],
                    &[],
                )]),
            ));
        }

        let peer_names: Vec<String> = (0..LAYERS).map(|i| format!("p{i}")).collect();
        let leaf_peers: Vec<(&str, &str)> =
            peer_names.iter().map(|n| (n.as_str(), ">=1.0.0")).collect();
        cache_entries.push((
            format!("layer-{LAYERS}"),
            cached_package(&[("1.0.0", &[], &leaf_peers)]),
        ));

        // Conflicting ambient peer requirements (`zebra-peer` and `alpha-peer`).
        cache_entries.push((
            "zebra-peer".to_string(),
            cached_package(&[("1.0.0", &[], &[]), ("2.0.0", &[], &[])]),
        ));
        cache_entries.push((
            "alpha-peer".to_string(),
            cached_package(&[("1.0.0", &[], &[]), ("2.0.0", &[], &[])]),
        ));
        cache_entries.push((
            "need-zebra-1".to_string(),
            cached_package(&[("1.0.0", &[], &[("zebra-peer", "^1.0.0")])]),
        ));
        cache_entries.push((
            "need-zebra-2".to_string(),
            cached_package(&[("1.0.0", &[], &[("zebra-peer", "^2.0.0")])]),
        ));
        cache_entries.push((
            "need-alpha-1".to_string(),
            cached_package(&[("1.0.0", &[], &[("alpha-peer", "^1.0.0")])]),
        ));
        cache_entries.push((
            "need-alpha-2".to_string(),
            cached_package(&[("1.0.0", &[], &[("alpha-peer", "^2.0.0")])]),
        ));
        cache_entries.push((
            "sibling-leaf".to_string(),
            cached_package(&[("1.0.0", &[], &[])]),
        ));

        let roots = vec![
            RootDependencies::required(HashMap::from([
                ("layer-0".to_string(), "1.0.0".to_string()),
                ("need-zebra-1".to_string(), "1.0.0".to_string()),
                ("need-zebra-2".to_string(), "1.0.0".to_string()),
                ("need-alpha-1".to_string(), "1.0.0".to_string()),
                ("need-alpha-2".to_string(), "1.0.0".to_string()),
            ])),
            RootDependencies::required(HashMap::from([(
                "sibling-leaf".to_string(),
                "1.0.0".to_string(),
            )])),
        ];

        let borrowed_entries: Vec<(&str, Arc<CachedPackageInfo>)> = cache_entries
            .iter()
            .map(|(name, info)| (name.as_str(), Arc::clone(info)))
            .collect();
        let outcome = resolve_roots_with_policies_and_overrides(
            roots.clone(),
            borrowed_entries,
            vec![ResolverPolicy::default(); 2],
            OverrideSet::empty(),
        )
        .await;
        let WorkspaceResolveOutcome::Projected { results, .. } = outcome else {
            panic!("workspace union must project cleanly");
        };
        let projected = results[0]
            .as_ref()
            .expect("importer with split peer contexts and ambient conflicts must project");

        let projected_canonicals: Vec<&str> = projected
            .peer_conflicts
            .iter()
            .map(|c| c.canonical.as_str())
            .collect();
        assert_eq!(
            projected_canonicals,
            vec!["<peer-context-clone-cap>", "alpha-peer", "zebra-peer"],
            "merged SplitProjectedImporter + projection peer_conflicts must be sorted deterministically by canonical"
        );

        // Verify parity with isolated resolution.
        let isolated_cache: SharedCache = Arc::new(dashmap::DashMap::new());
        for (name, info) in cache_entries {
            isolated_cache.insert(CanonicalKey::from_dep_name(&name), info);
        }
        let isolated = crate::greedy::fused::resolve_greedy_fused_attempt_roots(
            Arc::new(RegistryClient::new().with_cache_dir(None)),
            roots[0].clone(),
            OverrideSet::empty(),
            RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
            8,
            isolated_cache,
            true,
            true,
            ResolverPolicy::default(),
            None,
            None,
        )
        .await
        .expect("isolated resolve");
        let isolated_canonicals: Vec<&str> = isolated
            .peer_conflicts
            .iter()
            .map(|c| c.canonical.as_str())
            .collect();
        assert_eq!(projected_canonicals, isolated_canonicals);
    }
}
