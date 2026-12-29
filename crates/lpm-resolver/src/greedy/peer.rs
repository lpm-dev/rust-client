use super::edge::mark_node_required_closure;
use super::peer_scope::{
    find_nearest_compatible_ancestor, hash_provided_peers, optional_requirement_accepts_version,
    should_bind_out_of_range_declared_root,
};
use super::prelude::*;
use super::state::ResolveState;
use super::types::{DepBehavior, Edge, NodeId, PeerConflictReport, PeerRequirement};
use super::version::{
    VersionPick, find_best_version_with_policy, find_best_version_with_policy_unprofiled,
};

// ── Eager peer auto-install drain ─────────────────────────────────
//
// Design:
//   - Peer requirements are collected during `enqueue_child_deps`
//     onto `state.peer_requirements`, NEVER as `task_queue` edges.
//   - After the main task_queue drains, a peer-drain pass runs:
//     1. Group requirements by `canonical`.
//     2. Bind each consumer to the newest matching version already
//        present in `state.resolved`.
//     3. If requirements remain AND `auto_install_peers` is on AND at least
//        one consumer is non-optional, look up the canonical's
//        manifest (arm-specific fetch closure), find the newest
//        version satisfying every consumer's range, and synthesize a
//        ROOT-SCOPED ambient `Edge` pinning that exact version.
//     4. If no version satisfies every remaining required range, pick
//        the version satisfying the most consumers and report the rest.
//        Hard-fail only when no published version satisfies any required
//        consumer.
//   - Caller pushes synthesized edges to `task_queue`, re-drains the
//     main loop, and re-runs the drain pass. Repeat until both
//     queues are empty (transitive peers from ambient installs may
//     spawn further requirements).
//
// **Architectural correction (vs. earlier draft).** Peers are
// deliberately NOT routed as `n.children` edges of the consumer.
// `ResolvedPackage.dependencies` and `ResolvedPackage.peers` are
// distinct fields; virtual-store graph-key derivation depends on
// the separation
// (`ResolvedPackage.dependencies` / `ResolvedPackage.peers`).
// Smuggling peers in as children would break peer-divergent link-
// entry isolation under the virtual store. Hence: ambient install at
// ROOT scope, satisfying the peer's canonical from the side without
// modifying the consumer's child list.

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct PeerResolutionCacheKey {
    canonical: CanonicalKey,
    sorted_parent_peers_hash: [u8; 32],
    provided_peers_hash: [u8; 32],
}

#[derive(Debug, Clone)]
pub(super) enum CachedPeerResolution {
    Synthesize { chosen: NpmVersion },
    BestEffortSynthesize { chosen: NpmVersion },
}

impl CachedPeerResolution {
    fn to_outcome(&self, state: &ResolveState, reqs: &[&PeerRequirement]) -> PeerDrainOutcome {
        match self {
            Self::Synthesize { chosen } => PeerDrainOutcome::Synthesize {
                chosen: chosen.clone(),
            },
            Self::BestEffortSynthesize { chosen } => PeerDrainOutcome::BestEffortSynthesize {
                chosen: chosen.clone(),
                unsatisfied: unsatisfied_required_consumers(state, reqs, chosen),
            },
        }
    }
}

/// Classification outcome for a single peer-canonical group during
/// the drain pass.
enum PeerDrainOutcome {
    /// All consumers in the group declared the peer as optional, OR
    /// `auto_install_peers` is off. Skip without synthesis;
    /// `check_unmet_peers` handles user-visible output.
    SkippedOptOut,
    /// At least one consumer is required and the group can be
    /// satisfied by version `chosen` from the canonical's manifest.
    /// Caller synthesizes a root-scoped ambient `Edge` with an
    /// exact-version range pinning `chosen`. `find_version_satisfying_all`
    /// applies the platform filter, so a returned version is always
    /// platform-compatible — the synthesis path never bumps
    /// `state.platform_skipped`.
    Synthesize { chosen: NpmVersion },
    /// Best-effort synthesis: required consumer ranges are
    /// pairwise-incompatible, so no single version satisfies every
    /// consumer. Caller still synthesizes a root-scoped ambient Edge
    /// at `chosen` (the version satisfying the most consumers, ties
    /// broken by newest), AND records a [`PeerConflictReport`] so the
    /// install pipeline can warn about the unsatisfied consumers.
    /// Mirrors npm v7+ / pnpm behavior — pick one peer at top level,
    /// warn the rest. The unreachable terminal case (no version
    /// satisfies ANY required consumer) keeps the hard
    /// [`ResolveError::PeerConflict`] surface.
    BestEffortSynthesize {
        chosen: NpmVersion,
        unsatisfied: Vec<(String, String)>, // (consumer_canonical, range)
    },
    /// No published version satisfies any unsatisfied required consumer range,
    /// but the canonical already has a resolved provider in the graph. Bind to
    /// the newest existing provider and record a [`PeerConflictReport`] rather
    /// than aborting the install.
    ReuseExistingUnsatisfied {
        chosen: NpmVersion,
        target: NodeId,
        unsatisfied: Vec<(String, String)>,
    },
    /// The top candidate version itself requires a peer that is still pending
    /// later in this pass. Defer once so that target peer resolves first.
    DeferToLaterInPass,
}

/// Walk `info.versions` newest-first, return the first version that
/// satisfies EVERY requirement's range AND is platform-compatible.
/// Mirrors `find_best_version`'s contract for a single range, but
/// generalized to N ranges that all must be satisfied simultaneously.
///
/// Returns `None` when no version threads every range; callers turn
/// that into a best-effort fallback via [`find_version_satisfying_most`]
/// (warn + synthesize the most-satisfying version) or a silent skip
/// (all consumers optional).
fn find_version_satisfying_all(
    canonical: &CanonicalKey,
    info: &CachedPackageInfo,
    reqs: &[&PeerRequirement],
    policy: &ResolverPolicy,
    accept: &dyn Fn(&NpmVersion) -> bool,
) -> Option<NpmVersion> {
    let passes: &[bool] = if policy.release_age_strict() {
        &[false]
    } else {
        &[false, true]
    };
    for &relax_age in passes {
        for v in peer_versions_by_policy_preference(canonical, info, reqs, policy) {
            let allowed = if relax_age {
                crate::provider::version_allowed_by_policy_non_strict_fallback(
                    canonical, info, v, policy,
                )
            } else {
                version_allowed_by_policy(canonical, info, v, policy)
            };
            // Every requirement's range must accept this version.
            if !reqs
                .iter()
                .all(|requirement| info.range_satisfies(&requirement.range, v))
                || !allowed
                || !accept(v)
            {
                continue;
            }
            let platform_ok =
                !info.has_platform_metadata() || info.platform_is_compatible_for(v).unwrap_or(true);
            if !platform_ok {
                continue;
            }
            return Some(v.clone());
        }
    }
    None
}

/// The versions the workspace's specs resolve to (`latest` where it fits a
/// spec, else the newest) that this host can install, best first: the one
/// most of the specs accept, then `latest`, then the newest. pnpm and Bun
/// install a peer at a version the workspace already uses.
fn ranked_workspace_picks(
    canonical: &CanonicalKey,
    info: &CachedPackageInfo,
    workspace_ranges: &[NpmRange],
    policy: &ResolverPolicy,
) -> Vec<NpmVersion> {
    let mut picks: Vec<(NpmVersion, (usize, bool))> = Vec::with_capacity(workspace_ranges.len());
    for range in workspace_ranges {
        let VersionPick::Picked(version) =
            find_best_version_with_policy_unprofiled(canonical, info, range, policy)
        else {
            continue;
        };
        if picks.iter().any(|(picked, _)| *picked == version)
            || (info.has_platform_metadata()
                && !info.platform_is_compatible_for(&version).unwrap_or(true))
        {
            continue;
        }
        let rank = (
            workspace_ranges
                .iter()
                .filter(|range| info.range_satisfies(range, &version))
                .count(),
            info.latest_version.as_ref() == Some(&version),
        );
        picks.push((version, rank));
    }
    picks.sort_by(|(left, left_rank), (right, right_rank)| {
        (right_rank, right).cmp(&(left_rank, left))
    });
    picks.into_iter().map(|(version, _)| version).collect()
}

fn find_version_satisfying_most<'a>(
    canonical: &CanonicalKey,
    info: &CachedPackageInfo,
    reqs: &'a [&'a PeerRequirement],
    policy: &ResolverPolicy,
) -> Option<(NpmVersion, Vec<usize>)> {
    let mut required_indices: Vec<usize> = Vec::with_capacity(reqs.len());
    let mut unique_ranges: Vec<(&NpmRange, usize)> = Vec::new();
    let mut range_index: AHashMap<(&str, Option<&str>), usize> = AHashMap::new();
    for (i, r) in reqs.iter().enumerate() {
        if r.optional {
            continue;
        }
        required_indices.push(i);
        let key = (r.range.raw(), r.range.dist_tag());
        if let Some(&slot) = range_index.get(&key) {
            unique_ranges[slot].1 += 1;
        } else {
            let slot = unique_ranges.len();
            range_index.insert(key, slot);
            unique_ranges.push((&r.range, 1));
        }
    }
    if required_indices.is_empty() {
        return None;
    }

    let has_platform = info.has_platform_metadata();
    let passes: &[bool] = if policy.release_age_strict() {
        &[false]
    } else {
        &[false, true]
    };
    let mut best: Option<(&NpmVersion, usize)> = None;
    for &relax_age in passes {
        for v in peer_versions_by_policy_preference(canonical, info, reqs, policy) {
            let allowed = if relax_age {
                crate::provider::version_allowed_by_policy_non_strict_fallback(
                    canonical, info, v, policy,
                )
            } else {
                version_allowed_by_policy(canonical, info, v, policy)
            };
            let platform_ok = !has_platform || info.platform_is_compatible_for(v).unwrap_or(true);
            if !platform_ok || !allowed {
                continue;
            }
            let mut hits = 0usize;
            for &(range, count) in &unique_ranges {
                if info.range_satisfies(range, v) {
                    hits += count;
                }
            }
            if hits == 0 {
                continue;
            }
            if best.is_none_or(|(_, prev_hits)| hits > prev_hits) {
                best = Some((v, hits));
            }
        }
        if best.is_some() {
            break;
        }
    }
    let (chosen, best_hits) = best?;
    let mut misses = Vec::with_capacity(required_indices.len().saturating_sub(best_hits));
    for &i in &required_indices {
        if !info.range_satisfies(&reqs[i].range, chosen) {
            misses.push(i);
        }
    }
    Some((chosen.clone(), misses))
}

fn peer_versions_by_policy_preference<'a>(
    canonical: &CanonicalKey,
    info: &'a CachedPackageInfo,
    reqs: &'a [&PeerRequirement],
    policy: &'a ResolverPolicy,
) -> impl Iterator<Item = &'a NpmVersion> {
    let preferred_latest = info.latest_version.as_ref().filter(|latest| {
        !info.is_version_refused(latest)
            && reqs
                .iter()
                .any(|requirement| info.range_satisfies(&requirement.range, latest))
    });
    let preserve_deprecated_latest = reqs
        .iter()
        .any(|requirement| requirement.range.is_latest_tag());
    let preferred = policy.preferred_versions_for(canonical);
    let prefer_non_deprecated = info.has_deprecated_versions();

    let preferred_iter = preferred
        .into_iter()
        .flatten()
        .filter(move |version| info.contains_version(version) && !info.is_version_refused(version));

    let base_candidates = move || {
        preferred_latest
            .into_iter()
            .filter(move |latest| !preferred.is_some_and(|list| list.contains(*latest)))
            .chain(info.versions.iter().filter(move |version| {
                preferred_latest != Some(*version)
                    && !info.is_version_refused(version)
                    && !preferred.is_some_and(|list| list.contains(*version))
            }))
    };

    let primary_candidates = base_candidates().filter(move |version| {
        !prefer_non_deprecated
            || !info.is_version_deprecated(version)
            || (preserve_deprecated_latest && preferred_latest == Some(*version))
    });
    let deprecated_fallback = prefer_non_deprecated
        .then(move || {
            base_candidates().filter(move |version| {
                info.is_version_deprecated(version)
                    && !(preserve_deprecated_latest && preferred_latest == Some(*version))
            })
        })
        .into_iter()
        .flatten();

    preferred_iter
        .chain(primary_candidates)
        .chain(deprecated_fallback)
}

pub(super) fn newest_existing_version_for_requirement(
    state: &ResolveState,
    canonical: &CanonicalKey,
    requirement: &PeerRequirement,
    info: Option<&CachedPackageInfo>,
) -> Option<(NpmVersion, NodeId)> {
    let nodes = state.resolved.get(canonical)?;
    let effective_info = if requirement.from_local_override {
        info.and_then(|i| i.local_override_info().or(Some(i)))
    } else {
        info
    };
    nodes
        .iter()
        .filter(|(version, target)| {
            state.local_override_nodes.contains(target) == requirement.from_local_override
                && state.nodes[*target as usize].self_platform_compatible
                && effective_info.map_or_else(
                    || requirement.range.satisfies(version),
                    |info| info.range_satisfies(&requirement.range, version),
                )
        })
        .max_by(|(left, _), (right, _)| left.cmp(right))
        .map(|(version, target)| (version.clone(), *target))
}

async fn apply_peer_overrides<F, Fut>(
    state: &mut ResolveState,
    canonical: &CanonicalKey,
    requirements: &mut Vec<PeerRequirement>,
    fetch_manifest: &mut F,
) -> Result<(), ResolveError>
where
    F: FnMut(CanonicalKey) -> Fut,
    Fut: std::future::Future<Output = Result<Arc<CachedPackageInfo>, ResolveError>>,
{
    if state.overrides.is_empty() {
        return Ok(());
    }

    let canonical_name = canonical.as_canonical_cow();
    if !state.overrides.may_match_package(&canonical_name) {
        return Ok(());
    }

    let info = match fetch_peer_manifest(state, canonical.clone(), fetch_manifest).await {
        Ok(info) => info,
        Err(ResolveError::PackageNotFound { .. }) if state.overrides.has_removals() => {
            let mut unresolved = Vec::new();
            for requirement in std::mem::take(requirements) {
                let parent_node = state.nodes.get(requirement.consumer as usize);
                let parent = parent_node.map(|node| node.canonical.as_canonical_cow());
                let parent_version = parent_node.map(|node| &node.version);
                if let Some(entry) = state.overrides.find_match_with_parent_version(
                    &canonical_name,
                    None,
                    parent.as_deref(),
                    parent_version,
                ) && entry.target.is_remove()
                {
                    let hit = OverrideHit::removed(
                        entry,
                        canonical_name.as_ref().to_owned(),
                        None,
                        parent.as_deref(),
                    )
                    .with_parent_version(parent_version);
                    state.overrides.record_hit(hit);
                    state.removed_peers.insert((
                        lpm_common::ResolutionNodeId::new(requirement.consumer),
                        requirement.peer_name.clone(),
                    ));
                    continue;
                }
                unresolved.push(requirement);
            }
            *requirements = unresolved;
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    let mut kept = Vec::with_capacity(requirements.len());
    for mut requirement in std::mem::take(requirements) {
        let natural = match find_best_version_with_policy(
            canonical,
            &info,
            &requirement.range,
            &state.policy,
        ) {
            VersionPick::Picked(version) => Some(version),
            _ => None,
        };
        let parent_node = state.nodes.get(requirement.consumer as usize);
        let parent = parent_node.map(|node| node.canonical.as_canonical_cow());
        let parent_version = parent_node.map(|node| &node.version);
        let Some(entry) = state.overrides.find_match_with_parent_version(
            &canonical_name,
            natural.as_ref(),
            parent.as_deref(),
            parent_version,
        ) else {
            kept.push(requirement);
            continue;
        };
        if entry.target.is_remove() {
            let hit = OverrideHit::removed(
                entry,
                canonical_name.as_ref().to_owned(),
                natural.as_ref(),
                parent.as_deref(),
            )
            .with_parent_version(parent_version);
            state.overrides.record_hit(hit);
            state.removed_peers.insert((
                lpm_common::ResolutionNodeId::new(requirement.consumer),
                requirement.peer_name.clone(),
            ));
            continue;
        }
        if let Some((alias_pkg, alias_target)) = entry.target.as_alias()
            && canonical_name.as_ref() != alias_pkg
            && let Ok(redirect_range) = alias_target.redirect_range()
        {
            const MAX_ALIAS_REDIRECT_HOPS: u8 = 8;
            let counts = state
                .alias_redirect_counts
                .get_or_insert_with(|| Box::new(AHashMap::new()));
            let hops = counts
                .entry((requirement.consumer, requirement.peer_name.clone()))
                .or_insert(0);
            *hops = hops.saturating_add(1);
            if *hops > MAX_ALIAS_REDIRECT_HOPS {
                return Err(ResolveError::VersionChoice {
                    package: canonical_name.as_ref().to_owned(),
                    detail: format!(
                        "cyclic alias override detected while redirecting peer '{}' to '{alias_pkg}' (via {})",
                        canonical_name.as_ref(),
                        entry.raw_key
                    ),
                });
            }
            let hit = OverrideHit::aliased(
                entry,
                canonical_name.as_ref().to_owned(),
                natural.as_ref(),
                parent.as_deref(),
            )
            .with_parent_version(parent_version);
            state.overrides.record_hit(hit);
            requirement.canonical = CanonicalKey::from_dep_name(alias_pkg);
            requirement.range = redirect_range;
            requirement.range_overridden = true;
            requirement.from_local_override = alias_target.is_local_version();
            state.peer_requirements.push(requirement);
            continue;
        }
        let forced = match select_override_target(canonical, &info, &entry.target, &state.policy) {
            Ok(forced) => forced,
            Err(crate::provider::OverrideTargetRejection::FirewallBlocked(failure)) => {
                if requirement.optional {
                    continue;
                }
                return Err(ResolveError::Registry {
                    package: canonical_name.into_owned(),
                    edge: None,
                    failure: *failure,
                });
            }
            Err(rejection) => {
                if entry.target.is_workspace_or_local_version() {
                    let kind = if entry.target.is_local_version() {
                        "local"
                    } else {
                        "workspace"
                    };
                    return Err(ResolveError::VersionChoice {
                        package: canonical_name.into_owned(),
                        detail: format!(
                            "{kind} override `{}` -> `{}` for peer could not select {kind} package: {}",
                            entry.raw_key,
                            entry.target.raw(),
                            rejection,
                        ),
                    });
                }
                tracing::warn!(
                    "override {} could not select target {} for peer {}: {}",
                    entry.raw_key,
                    entry.target.raw(),
                    canonical_name,
                    rejection,
                );
                kept.push(requirement);
                continue;
            }
        };
        requirement.range = NpmRange::exact(forced.clone());
        requirement.range_overridden = true;
        requirement.from_local_override = entry.target.is_local_version();
        if let Some(hit) = OverrideHit::changed_selection(
            entry,
            canonical_name.as_ref().to_owned(),
            natural.as_ref(),
            &forced,
            parent.as_deref(),
        ) {
            state
                .overrides
                .record_hit(hit.with_parent_version(parent_version));
        }
        kept.push(requirement);
    }
    *requirements = kept;
    Ok(())
}

fn record_peer_bindings_checked(
    state: &mut ResolveState,
    requirements: &[&PeerRequirement],
    chosen: &NpmVersion,
    from_local_override: bool,
    exact_target: Option<NodeId>,
    info: Option<&CachedPackageInfo>,
) {
    for requirement in requirements {
        if requirement.optional
            && !optional_requirement_accepts_version(&requirement.range, chosen, info)
        {
            state.deferred_optional_peers.push((*requirement).clone());
            continue;
        }
        if let Some(target) = exact_target {
            state.record_exact_peer_binding(
                requirement.consumer,
                requirement.peer_name.clone(),
                target,
            );
        } else {
            state.record_pending_peer_binding(
                requirement.consumer,
                requirement.peer_name.clone(),
                requirement.canonical.clone(),
                chosen.clone(),
                from_local_override,
            );
        }
    }
}

fn find_ancestor_provider_for_requirement(
    state: &mut ResolveState,
    declared: &AHashMap<String, DeclaredRoot>,
    requirement: &PeerRequirement,
    info: Option<&CachedPackageInfo>,
) -> Option<(NpmVersion, NodeId)> {
    if requirement.range_overridden || requirement.consumer == 0 {
        return None;
    }
    let effective_info = if requirement.from_local_override {
        info.and_then(|i| i.local_override_info().or(Some(i)))
    } else {
        info
    };
    let nodes = &state.nodes;
    let node_parents = &state.node_parents;
    let local_override_nodes = &state.local_override_nodes;
    let scratch = &mut state.ancestor_bfs_scratch;
    let node_count = nodes.len();
    find_nearest_compatible_ancestor(
        scratch,
        node_count,
        0,
        requirement.consumer as usize,
        |u, visit| {
            if let Some(parents) = node_parents.get(u) {
                for &p in parents {
                    visit(p as usize);
                }
            }
        },
        |anc| {
            if anc == 0 {
                let target = declared
                    .get(&requirement.peer_name)
                    .map(|root| root.node)
                    .or_else(|| {
                        state
                            .peer_bindings
                            .get(&0)
                            .and_then(|map| map.get(&requirement.peer_name).copied())
                    })?;
                let node = &nodes[target as usize];
                let matches = node.canonical == requirement.canonical
                    && local_override_nodes.contains(&target) == requirement.from_local_override
                    && node.self_platform_compatible
                    && effective_info.map_or_else(
                        || requirement.range.satisfies(&node.version),
                        |info| info.range_satisfies(&requirement.range, &node.version),
                    );
                return matches.then_some((target, &node.version));
            }
            let mut best: Option<(NodeId, &NpmVersion)> = None;
            for (local, target) in &nodes[anc].children {
                if local != &requirement.peer_name {
                    continue;
                }
                let node = &nodes[*target as usize];
                let matches = node.canonical == requirement.canonical
                    && local_override_nodes.contains(target) == requirement.from_local_override
                    && node.self_platform_compatible
                    && effective_info.map_or_else(
                        || requirement.range.satisfies(&node.version),
                        |info| info.range_satisfies(&requirement.range, &node.version),
                    );
                if matches
                    && best.is_none_or(|(best_id, best_ver)| {
                        (&node.version, std::cmp::Reverse(*target))
                            > (best_ver, std::cmp::Reverse(best_id))
                    })
                {
                    best = Some((*target, &node.version));
                }
            }
            best
        },
    )
    .map(|(target, version)| (version, target))
}

fn existing_version_satisfying_all_required(
    state: &ResolveState,
    canonical: &CanonicalKey,
    requirements: &[&PeerRequirement],
    from_local_override: bool,
    info: Option<&CachedPackageInfo>,
) -> Option<(NpmVersion, NodeId)> {
    let nodes = state.resolved.get(canonical)?;
    let effective_info = if from_local_override {
        info.and_then(|i| i.local_override_info().or(Some(i)))
    } else {
        info
    };
    nodes
        .iter()
        .filter(|(version, target)| {
            state.local_override_nodes.contains(target) == from_local_override
                && state.nodes[*target as usize].self_platform_compatible
                && requirements
                    .iter()
                    .filter(|r| !r.optional)
                    .all(|requirement| {
                        effective_info.map_or_else(
                            || requirement.range.satisfies(version),
                            |info| info.range_satisfies(&requirement.range, version),
                        )
                    })
        })
        .max_by(|(left, _), (right, _)| left.cmp(right))
        .map(|(version, target)| (version.clone(), *target))
}

type ProvidedPeersMap = AHashMap<String, (String, NpmVersion)>;

fn build_provided_peers(
    state: &ResolveState,
    declared: &AHashMap<String, DeclaredRoot>,
    peer_target_canonicals: &AHashSet<CanonicalKey>,
) -> ProvidedPeersMap {
    let mut provided: ProvidedPeersMap = AHashMap::with_capacity(
        declared.len() + state.ambient_peer_providers.len() + peer_target_canonicals.len(),
    );
    // In a workspace union run, packages from one importer must never steer
    // peer selection for another importer that does not reach them; only
    // union-wide agreed `declared` roots apply there.
    if state.union_declarations.is_none() {
        // Lowest precedence: single-version existing non-local-override nodes
        // that are referenced as peers somewhere in the graph.
        for canonical in peer_target_canonicals {
            let Some(entries) = state.resolved.get(canonical) else {
                continue;
            };
            let mut single: Option<&NpmVersion> = None;
            let mut multiple = false;
            for (version, id) in entries {
                if state.local_override_nodes.contains(id)
                    || !state.nodes[*id as usize].self_platform_compatible
                {
                    continue;
                }
                match single {
                    None => single = Some(version),
                    Some(prev) if prev != version => {
                        multiple = true;
                        break;
                    }
                    Some(_) => {}
                }
            }
            if !multiple && let Some(version) = single {
                let name = canonical.as_canonical_cow().into_owned();
                provided.insert(name.clone(), (name, version.clone()));
            }
        }
        // Medium precedence: established ambient peer providers.
        for ((canonical, from_local), (version, _)) in &state.ambient_peer_providers {
            if *from_local {
                continue;
            }
            let name = canonical.as_canonical_cow().into_owned();
            provided.insert(name.clone(), (name, version.clone()));
        }
    }
    // Highest precedence: project-declared roots (including aliases).
    for (local, root) in declared {
        provided.insert(local.clone(), (root.package.clone(), root.version.clone()));
    }
    provided
}

fn compute_provided_hash_excluding(provided: &ProvidedPeersMap, excluded: &str) -> [u8; 32] {
    hash_provided_peers(
        provided
            .iter()
            .filter(|(local, (pkg, _))| local.as_str() != excluded && pkg.as_str() != excluded)
            .map(|(local, (pkg, ver))| (local.as_str(), pkg.as_str(), ver)),
    )
}

#[cfg(test)]
pub(super) fn peer_resolution_cache_key(
    canonical: &CanonicalKey,
    reqs: &[&PeerRequirement],
) -> PeerResolutionCacheKey {
    peer_resolution_cache_key_with_provided(canonical, reqs, [0u8; 32])
}

pub(super) fn peer_resolution_cache_key_with_provided(
    canonical: &CanonicalKey,
    reqs: &[&PeerRequirement],
    provided_peers_hash: [u8; 32],
) -> PeerResolutionCacheKey {
    let mut parent_peers: Vec<(&str, &str, bool, bool)> = Vec::with_capacity(reqs.len());
    for req in reqs {
        parent_peers.push((
            req.peer_name.as_str(),
            req.range.raw(),
            req.optional,
            req.from_local_override,
        ));
    }
    parent_peers.sort_unstable();

    let mut hasher = Sha256::new();
    hasher.update(b"lpm-peer-resolution-cache-v1\0");
    for (peer_name, range, optional, from_local_override) in parent_peers {
        hasher.update(peer_name.as_bytes());
        hasher.update(b"\0");
        hasher.update(range.as_bytes());
        hasher.update(b"\0");
        hasher.update(if optional {
            b"optional\0"
        } else {
            b"required\0"
        });
        hasher.update(if from_local_override {
            b"local\0".as_slice()
        } else {
            b"reg\0".as_slice()
        });
    }
    let digest = hasher.finalize();
    let mut sorted_parent_peers_hash = [0u8; 32];
    sorted_parent_peers_hash.copy_from_slice(&digest);

    PeerResolutionCacheKey {
        canonical: canonical.clone(),
        sorted_parent_peers_hash,
        provided_peers_hash,
    }
}

fn unsatisfied_required_consumers(
    state: &ResolveState,
    reqs: &[&PeerRequirement],
    chosen: &NpmVersion,
) -> Vec<(String, String)> {
    reqs.iter()
        .filter(|req| !req.optional && !req.range.satisfies(chosen))
        .map(|req| peer_conflict_consumer_entry(state, req))
        .collect()
}

pub(super) fn required_peer_consumer_counts(
    reqs: &[&PeerRequirement],
    chosen: &NpmVersion,
) -> (usize, usize) {
    let mut satisfied = 0usize;
    let mut total = 0usize;
    for req in reqs {
        if req.optional {
            continue;
        }
        total += 1;
        satisfied += usize::from(req.range.satisfies(chosen));
    }
    (satisfied, total)
}

fn unsatisfied_required_consumers_at_indices(
    state: &ResolveState,
    reqs: &[&PeerRequirement],
    indices: Vec<usize>,
) -> Vec<(String, String)> {
    indices
        .into_iter()
        .map(|i| peer_conflict_consumer_entry(state, reqs[i]))
        .collect()
}

fn peer_conflict_consumer_entry(state: &ResolveState, req: &PeerRequirement) -> (String, String) {
    let consumer_canonical = state
        .nodes
        .get(req.consumer as usize)
        .map_or_else(|| "<unknown>".to_string(), |n| n.canonical.to_string());
    (consumer_canonical, req.range.to_string())
}

/// One peer-drain pass.
///
/// Drains the current `state.peer_requirements` snapshot (replacing
/// the field with an empty Vec so the next pass collects fresh
/// requirements from any ambient installs synthesized during this
/// pass). Returns the synthesized edges for the caller to push onto
/// `state.task_queue` and drain through the main loop.
///
/// Pick canonicals that should be speculatively prefetched concurrent with
/// the regular dep walk.
///
/// Returns canonicals from `state.peer_requirements` that satisfy
/// ALL of:
///   - at least one consumer in the group is non-optional
///     (optional-only groups never auto-install, so prefetching
///     would be wasted bandwidth);
///   - at least one required consumer has no matching version in
///     `state.resolved`;
///   - the canonical is not in `cached_canonicals` (manifest already
///     in the shared cache — the eventual drain pass will hit the
///     fast path);
///   - the canonical is not in `inflight_canonicals` (some sibling
///     dispatch already started a fetch — the dispatcher's existing
///     dedup handles us).
///
/// Returned canonicals are sorted alphabetically for deterministic
/// dispatch ordering across runs (same lockfile-equivalence guarantee
/// the regular dep loop holds).
///
/// **Pure function:** no I/O, no `&mut` parameters that would couple
/// it to the dispatcher's spawn machinery. The fused arm calls this
/// once per main-loop iteration to pick prefetch candidates, then
/// spawns metadata jobs through its existing infrastructure. Tests
/// can drive it directly with hand-built state + cached/inflight
/// sets to verify the four predicates.
#[cfg(test)]
pub(super) fn pick_peer_prefetch_candidates(
    state: &ResolveState,
    cached_canonicals: &dashmap::DashMap<CanonicalKey, Arc<CachedPackageInfo>>,
    inflight_canonicals: &AHashSet<CanonicalKey>,
) -> Vec<CanonicalKey> {
    pick_peer_prefetch_candidates_from(state, cached_canonicals, inflight_canonicals, 0)
}

pub(super) fn pick_peer_prefetch_candidates_from(
    state: &ResolveState,
    cached_canonicals: &dashmap::DashMap<CanonicalKey, Arc<CachedPackageInfo>>,
    inflight_canonicals: &AHashSet<CanonicalKey>,
    start_index: usize,
) -> Vec<CanonicalKey> {
    let slice = state
        .peer_requirements
        .get(start_index..)
        .unwrap_or_default();
    if slice.is_empty() {
        return Vec::new();
    }

    let mut picked_set: AHashSet<&CanonicalKey> = AHashSet::new();
    for req in slice {
        if req.optional
            || picked_set.contains(&req.canonical)
            || cached_canonicals.contains_key(&req.canonical)
            || inflight_canonicals.contains(&req.canonical)
            || state
                .ambient_peer_providers
                .contains_key(&(req.canonical.clone(), req.from_local_override))
            || root_provides_peer(state, None, req)
        {
            continue;
        }
        let satisfied = state.resolved.get(&req.canonical).is_some_and(|nodes| {
            nodes.iter().any(|(version, target)| {
                state.local_override_nodes.contains(target) == req.from_local_override
                    && state.nodes[*target as usize].self_platform_compatible
                    && req.range.satisfies(version)
            })
        });
        if !satisfied {
            picked_set.insert(&req.canonical);
        }
    }

    let mut picks: Vec<CanonicalKey> = picked_set.into_iter().cloned().collect();
    picks.sort_by(CanonicalKey::cmp_display);
    picks
}

/// `fetch_manifest` is the arm-specific closure that resolves a
/// canonical to its `Arc<CachedPackageInfo>`, using whatever caching
/// and dispatch machinery the calling arm has (walker arm:
/// synchronous `ensure_manifest`; fused arm: `shared_cache` lookup
/// then direct fetch on miss).
pub(super) async fn drain_peer_requirements_one_pass<F, Fut>(
    state: &mut ResolveState,
    auto_install_peers: bool,
    mut fetch_manifest: F,
) -> Result<Vec<Edge>, ResolveError>
where
    F: FnMut(CanonicalKey) -> Fut,
    Fut: std::future::Future<Output = Result<Arc<CachedPackageInfo>, ResolveError>>,
{
    // Take ownership of the current snapshot so subsequent passes
    // start clean. Synthesized ambient installs may produce further
    // peer requirements via `enqueue_child_deps`; those are caught by
    // the next pass.
    let pending = std::mem::take(&mut state.peer_requirements);
    if pending.is_empty() {
        return Ok(Vec::new());
    }
    let pass_measurement = state.peer_work_stats.begin_pass(&pending);

    // Group by canonical, deterministically. The HashMap walk would
    // produce non-reproducible synthesis order; collect-then-sort
    // gives byte-identical lockfile output across runs.
    let mut grouped: HashMap<CanonicalKey, Vec<PeerRequirement>> = HashMap::new();
    for req in pending {
        grouped.entry(req.canonical.clone()).or_default().push(req);
    }
    let mut canonicals: Vec<CanonicalKey> = grouped.keys().cloned().collect();
    canonicals.sort_by(CanonicalKey::cmp_display);
    let mut pending_queue: VecDeque<CanonicalKey> = canonicals.into_iter().collect();
    let mut in_queue: AHashSet<CanonicalKey> = pending_queue.iter().cloned().collect();
    let mut deferred_this_pass: AHashSet<CanonicalKey> = AHashSet::new();
    let mut overrides_applied: AHashSet<CanonicalKey> = AHashSet::new();

    let declared = declared_roots(state);
    let mut peer_target_canonicals: AHashSet<CanonicalKey> = in_queue.clone();
    for req in &state.recorded_peer_requirements {
        peer_target_canonicals.insert(req.canonical.clone());
    }
    let mut provided_peers = build_provided_peers(state, &declared, &peer_target_canonicals);

    let mut synthesized: Vec<Edge> = Vec::new();
    while let Some(canonical) = pending_queue.pop_front() {
        in_queue.remove(&canonical);
        state.peer_work_stats.record_group();
        let mut reqs_owned = grouped.remove(&canonical).expect("just collected key");
        // Requirements arrive in the order their consumers committed, which
        // follows the order metadata answered; sort them by consumer so the
        // bindings, conflicts and errors below don't depend on it.
        reqs_owned.sort_by(|left, right| {
            let left_consumer = &state.nodes[left.consumer as usize];
            let right_consumer = &state.nodes[right.consumer as usize];
            CanonicalKey::cmp_display(&left_consumer.canonical, &right_consumer.canonical)
                .then_with(|| left_consumer.version.cmp(&right_consumer.version))
                .then_with(|| left.peer_name.cmp(&right.peer_name))
                .then_with(|| left.range.raw().cmp(right.range.raw()))
                .then_with(|| left.optional.cmp(&right.optional))
        });
        if overrides_applied.insert(canonical.clone()) {
            apply_peer_overrides(state, &canonical, &mut reqs_owned, &mut fetch_manifest).await?;
            if reqs_owned.is_empty() {
                continue;
            }
            state
                .recorded_peer_requirements
                .extend(reqs_owned.iter().cloned());
        }
        let any_host_materializable = reqs_owned
            .iter()
            .any(|requirement| state.nodes[requirement.consumer as usize].host_materializable);
        let info = if reqs_owned
            .iter()
            .any(|requirement| requirement.range.dist_tag().is_some())
        {
            match fetch_peer_manifest(state, canonical.clone(), &mut fetch_manifest).await {
                Ok(info) => Some(info),
                Err(error) if !any_host_materializable => {
                    tracing::debug!(
                        "ignoring unavailable peer manifest {canonical} needed only by non-materializable consumer(s): {error}"
                    );
                    continue;
                }
                Err(error) => return Err(error),
            }
        } else {
            None
        };

        let canonical_name = canonical.as_canonical_cow().into_owned();
        let mut reqs: Vec<&PeerRequirement> = Vec::with_capacity(reqs_owned.len());
        for requirement in &reqs_owned {
            // 1. Nearest compatible ancestor (including declared project root when compatible).
            if let Some((_chosen, target)) = find_ancestor_provider_for_requirement(
                state,
                &declared,
                requirement,
                info.as_deref(),
            ) {
                if !requirement.optional {
                    mark_node_required_closure(state, target);
                }
                if state.nodes[requirement.consumer as usize].host_materializable {
                    super::edge::promote_host_materializable_closure(state, target);
                }
                state.record_exact_peer_binding(
                    requirement.consumer,
                    requirement.peer_name.clone(),
                    target,
                );
                continue;
            }
            // 2. Project itself provides the peer.
            if root_self_provides_peer(state, requirement) {
                continue;
            }
            // 3. Project-declared root (handles consumer-0 or detached nodes, plus out-of-range declared roots).
            if let Some(target) = declared_provider(state, &declared, requirement) {
                let target_ver = state.nodes[target as usize].version.clone();
                let effective_info = if requirement.from_local_override {
                    info.as_deref()
                        .and_then(|i| i.local_override_info().or(Some(i)))
                } else {
                    info.as_deref()
                };
                let declared_satisfies = effective_info.map_or_else(
                    || requirement.range.satisfies(&target_ver),
                    |info| info.range_satisfies(&requirement.range, &target_ver),
                );
                if declared_satisfies {
                    if !requirement.optional {
                        mark_node_required_closure(state, target);
                    }
                    if state.nodes[requirement.consumer as usize].host_materializable {
                        super::edge::promote_host_materializable_closure(state, target);
                    }
                    state.record_exact_peer_binding(
                        requirement.consumer,
                        requirement.peer_name.clone(),
                        target,
                    );
                    continue;
                }
                // Declared root is out of range: if another existing copy in the
                // graph satisfies this requirement, prefer the compatible copy.
                if let Some((_chosen, existing_target)) = newest_existing_version_for_requirement(
                    state,
                    &canonical,
                    requirement,
                    info.as_deref(),
                ) {
                    if !requirement.optional {
                        mark_node_required_closure(state, existing_target);
                    }
                    if state.nodes[requirement.consumer as usize].host_materializable {
                        super::edge::promote_host_materializable_closure(state, existing_target);
                    }
                    state.record_exact_peer_binding(
                        requirement.consumer,
                        requirement.peer_name.clone(),
                        existing_target,
                    );
                    continue;
                }
                if !requirement.optional
                    && should_bind_out_of_range_declared_root(
                        requirement.optional,
                        requirement.range_overridden,
                        &requirement.peer_name,
                        &canonical_name,
                    )
                {
                    mark_node_required_closure(state, target);
                    if state.nodes[requirement.consumer as usize].host_materializable {
                        super::edge::promote_host_materializable_closure(state, target);
                    }
                    tracing::debug!(
                        "peer {} of {} bound to the declared {} @ {}",
                        requirement.peer_name,
                        state.nodes[requirement.consumer as usize].canonical,
                        canonical,
                        target_ver,
                    );
                    state.record_exact_peer_binding(
                        requirement.consumer,
                        requirement.peer_name.clone(),
                        target,
                    );
                    continue;
                }
                // Out-of-range optional peer with declared root stays in `reqs`
                // so a required override/synthesis in the same group can satisfy
                // it; if the group ends up optional-only, non-aliased optional
                // peers fall back to the declared root there.
            }
            reqs.push(requirement);
        }

        if reqs.is_empty() {
            state.peer_work_stats.record_already_satisfied_group();
            continue;
        }

        let mut defer_group = false;
        let mut deferred_reqs: Vec<PeerRequirement> = Vec::new();
        let is_union = state.union_declarations.is_some();
        for (pass_idx, from_local_override) in [false, true].into_iter().enumerate() {
            let raw_sub_reqs: Vec<&PeerRequirement> = reqs
                .iter()
                .copied()
                .filter(|r| r.from_local_override == from_local_override)
                .collect();
            if raw_sub_reqs.is_empty() {
                continue;
            }

            // Partition consumer-0 aliased own peers (`"my-react": "npm:react@^18"`)
            // into their own per-alias subgroups separate from canonical
            // `"react"` requirements so an aliased own peer never collides with
            // canonical peer consumers in the same pass. Canonical subgroups run
            // BEFORE aliased subgroups so a canonical deferral never runs after
            // already synthesizing an aliased subgroup, and only deferred /
            // unvisited subgroups are ever requeued.
            let (aliased_own_reqs, canonical_reqs): (Vec<&PeerRequirement>, Vec<&PeerRequirement>) =
                raw_sub_reqs
                    .into_iter()
                    .partition(|r| r.consumer == 0 && r.peer_name != canonical_name);

            let mut sub_groups: Vec<Vec<&PeerRequirement>> = Vec::new();

            // Partition overridden canonical peer requirements into separate
            // sub-groups whenever (a) normal requirements include a required
            // peer, (b) an ambient singleton already exists for this canonical,
            // or (c) multiple distinct scoped override ranges target the same
            // peer, so scoped overrides (`plugin>core-peer: 1.0.0`) always
            // resolve their explicit target instead of colliding with normal
            // peers, an existing ambient singleton, or each other. When normal
            // requirements are optional-only with a single override range and
            // no ambient singleton yet, keep them grouped so optional consumers
            // can bind.
            let has_ambient_singleton = !is_union
                && state
                    .ambient_peer_providers
                    .contains_key(&(canonical.clone(), from_local_override));
            let has_overridden = canonical_reqs.iter().any(|r| r.range_overridden);
            let has_normal_required = canonical_reqs
                .iter()
                .any(|r| !r.range_overridden && !r.optional);
            let has_normal_provider = declared.contains_key(&canonical_name)
                || has_ambient_singleton
                || has_normal_required;
            let distinct_override_ranges = if has_overridden {
                let mut seen: AHashSet<&str> = AHashSet::new();
                for req in canonical_reqs.iter().filter(|r| r.range_overridden) {
                    seen.insert(req.range.raw());
                }
                seen.len()
            } else {
                0
            };
            if !canonical_reqs.is_empty() {
                if has_overridden
                    && (has_normal_required
                        || has_ambient_singleton
                        || distinct_override_ranges > 1)
                {
                    let (overridden_reqs, normal_reqs): (
                        Vec<&PeerRequirement>,
                        Vec<&PeerRequirement>,
                    ) = canonical_reqs.into_iter().partition(|r| r.range_overridden);
                    if !normal_reqs.is_empty() {
                        sub_groups.push(normal_reqs);
                    }
                    // Group overridden requirements by their exact raw range
                    // (deterministic order) so two distinct scoped overrides on
                    // the same peer never conflict with each other.
                    let mut by_range: std::collections::BTreeMap<&str, Vec<&PeerRequirement>> =
                        std::collections::BTreeMap::new();
                    for req in overridden_reqs {
                        by_range.entry(req.range.raw()).or_default().push(req);
                    }
                    for (_, grp) in by_range {
                        sub_groups.push(grp);
                    }
                } else {
                    sub_groups.push(canonical_reqs);
                }
            }
            if !aliased_own_reqs.is_empty() {
                let mut by_alias: std::collections::BTreeMap<&str, Vec<&PeerRequirement>> =
                    std::collections::BTreeMap::new();
                for req in aliased_own_reqs {
                    by_alias
                        .entry(req.peer_name.as_str())
                        .or_default()
                        .push(req);
                }
                for (_, grp) in by_alias {
                    sub_groups.push(grp);
                }
            }

            let mut sub_iter = sub_groups.into_iter();
            while let Some(sub_reqs) = sub_iter.next() {
                let any_required = sub_reqs.iter().any(|r| !r.optional);
                let only_aliased_own_peers = !sub_reqs.is_empty()
                    && sub_reqs
                        .iter()
                        .all(|r| r.consumer == 0 && r.peer_name != canonical_name);
                let all_required_overridden = any_required
                    && sub_reqs
                        .iter()
                        .filter(|r| !r.optional)
                        .all(|r| r.range_overridden);
                let any_pending_host_materializable = sub_reqs.iter().any(|requirement| {
                    state.nodes[requirement.consumer as usize].host_materializable
                });

                // Group-level ambient singleton guard (standalone, non-overridden
                // canonical requirements only): if a previously synthesized root-level
                // ambient provider has materialized for `(canonical, from_local_override)`,
                // reuse it for non-overridden canonical requirements while letting
                // explicitly overridden or aliased own peer requirements resolve
                // their own range.
                if !is_union
                    && !all_required_overridden
                    && !only_aliased_own_peers
                    && let Some((ambient_ver, maybe_target)) = state
                        .ambient_peer_providers
                        .get(&(canonical.clone(), from_local_override))
                        .cloned()
                    && let Some(target) = maybe_target
                        .filter(|id| state.nodes[*id as usize].self_platform_compatible)
                        .or_else(|| {
                            state.resolved.get(&canonical).and_then(|nodes| {
                                nodes
                                    .iter()
                                    .find(|(v, id)| {
                                        v == &ambient_ver
                                            && state.local_override_nodes.contains(id)
                                                == from_local_override
                                            && state.nodes[*id as usize].self_platform_compatible
                                    })
                                    .map(|(_, id)| *id)
                            })
                        })
                {
                    if any_required {
                        mark_node_required_closure(state, target);
                    }
                    if any_pending_host_materializable {
                        super::edge::promote_host_materializable_closure(state, target);
                    }
                    let effective_info = if from_local_override {
                        info.as_deref()
                            .and_then(|i| i.local_override_info().or(Some(i)))
                    } else {
                        info.as_deref()
                    };
                    let unsatisfied: Vec<(String, String)> = sub_reqs
                        .iter()
                        .filter(|req| {
                            !req.optional
                                && !effective_info.map_or_else(
                                    || req.range.satisfies(&ambient_ver),
                                    |info| info.range_satisfies(&req.range, &ambient_ver),
                                )
                        })
                        .map(|req| peer_conflict_consumer_entry(state, req))
                        .collect();
                    record_peer_bindings_checked(
                        state,
                        &sub_reqs,
                        &ambient_ver,
                        from_local_override,
                        Some(target),
                        effective_info,
                    );
                    if !unsatisfied.is_empty() {
                        tracing::warn!(
                            "peer dependency mismatch: ambient {} @ {} reused for {} unsatisfied required consumer(s): {}",
                            canonical,
                            ambient_ver,
                            unsatisfied.len(),
                            unsatisfied
                                .iter()
                                .map(|(c, r)| format!("{c} wants {r}"))
                                .collect::<Vec<_>>()
                                .join("; ")
                        );
                        state.peer_conflicts.push(PeerConflictReport {
                            canonical: canonical.to_string(),
                            chosen_version: ambient_ver.to_string(),
                            unsatisfied_consumers: unsatisfied,
                        });
                    }
                    state.peer_work_stats.record_already_satisfied_group();
                    continue;
                }

                // Optional-only group (or auto_install_peers == false): bind any
                // existing range-compatible version, fall back to non-aliased
                // declared root in standalone mode, and park unbound optional peers
                // in `deferred_optional_peers` for post-fixed-point re-binding.
                // When `auto_install_peers == false`, never promote a private
                // transitive copy to root for consumer 0's own `peerDependencies`.
                if !any_required || !auto_install_peers {
                    state.peer_work_stats.record_classified_group();
                    for requirement in &sub_reqs {
                        if !auto_install_peers && requirement.consumer == 0 {
                            continue;
                        }
                        if let Some((_chosen, target)) = newest_existing_version_for_requirement(
                            state,
                            &canonical,
                            requirement,
                            info.as_deref(),
                        ) {
                            if !requirement.optional {
                                mark_node_required_closure(state, target);
                            }
                            if state.nodes[requirement.consumer as usize].host_materializable {
                                super::edge::promote_host_materializable_closure(state, target);
                            }
                            state.record_exact_peer_binding(
                                requirement.consumer,
                                requirement.peer_name.clone(),
                                target,
                            );
                        } else if !is_union
                            && !from_local_override
                            && should_bind_out_of_range_declared_root(
                                requirement.optional,
                                requirement.range_overridden,
                                &requirement.peer_name,
                                &canonical_name,
                            )
                            && let Some(target) = declared_provider(state, &declared, requirement)
                        {
                            if state.nodes[requirement.consumer as usize].host_materializable {
                                super::edge::promote_host_materializable_closure(state, target);
                            }
                            state.record_exact_peer_binding(
                                requirement.consumer,
                                requirement.peer_name.clone(),
                                target,
                            );
                            if requirement.optional {
                                state.deferred_optional_peers.push((*requirement).clone());
                            }
                        } else if requirement.optional {
                            state.deferred_optional_peers.push((*requirement).clone());
                        }
                    }
                    state.peer_work_stats.record_skipped_opt_out_group();
                    continue;
                }

                // In a workspace union run, per-requirement existing versions still
                // satisfy individual importers' consumers before union-wide fallback,
                // preserving union-expansion semantics for conflicting importers.
                let sub_reqs: Vec<&PeerRequirement> = if is_union {
                    let mut remaining = Vec::with_capacity(sub_reqs.len());
                    for requirement in sub_reqs {
                        if let Some((_chosen, target)) = newest_existing_version_for_requirement(
                            state,
                            &canonical,
                            requirement,
                            info.as_deref(),
                        ) {
                            if !requirement.optional {
                                mark_node_required_closure(state, target);
                            }
                            if state.nodes[requirement.consumer as usize].host_materializable {
                                super::edge::promote_host_materializable_closure(state, target);
                            }
                            state.record_exact_peer_binding(
                                requirement.consumer,
                                requirement.peer_name.clone(),
                                target,
                            );
                        } else {
                            remaining.push(requirement);
                        }
                    }
                    if remaining.is_empty() {
                        state.peer_work_stats.record_already_satisfied_group();
                        continue;
                    }
                    if !remaining.iter().any(|r| !r.optional) {
                        for requirement in remaining {
                            if requirement.optional {
                                state.deferred_optional_peers.push(requirement.clone());
                            }
                        }
                        state.peer_work_stats.record_skipped_opt_out_group();
                        continue;
                    }
                    remaining
                } else {
                    sub_reqs
                };

                // Required group (`auto_install_peers == true`): first check if ONE
                // existing compatible node satisfies ALL required consumers. Do NOT
                // promote a private transitive copy into `ambient_peer_providers`,
                // UNLESS consumer 0 (the project's own non-aliased required peer)
                // is being linked at root under the canonical name, in which case
                // it acts as a root-level provider for downstream peer passes.
                let has_canonical_own_required_peer = sub_reqs
                    .iter()
                    .any(|r| r.consumer == 0 && !r.optional && r.peer_name == canonical_name);
                if !is_union
                    && let Some((chosen, target)) = existing_version_satisfying_all_required(
                        state,
                        &canonical,
                        &sub_reqs,
                        from_local_override,
                        info.as_deref(),
                    )
                {
                    mark_node_required_closure(state, target);
                    if any_pending_host_materializable {
                        super::edge::promote_host_materializable_closure(state, target);
                    }
                    let effective_info = if from_local_override {
                        info.as_deref()
                            .and_then(|i| i.local_override_info().or(Some(i)))
                    } else {
                        info.as_deref()
                    };
                    record_peer_bindings_checked(
                        state,
                        &sub_reqs,
                        &chosen,
                        from_local_override,
                        Some(target),
                        effective_info,
                    );
                    if has_canonical_own_required_peer && !all_required_overridden {
                        state.ambient_peer_providers.insert(
                            (canonical.clone(), from_local_override),
                            (chosen.clone(), Some(target)),
                        );
                    }
                    if !from_local_override
                        && !only_aliased_own_peers
                        && !declared.contains_key(&canonical_name)
                    {
                        provided_peers
                            .insert(canonical_name.clone(), (canonical_name.clone(), chosen));
                    }
                    state.peer_work_stats.record_already_satisfied_group();
                    continue;
                }

                // If existing compatible copies in the graph satisfy some or all
                // required consumers:
                // - When every required consumer matches an existing copy, bind
                //   all of them without synthesizing a new ambient install.
                // - When only a subset matches AND no single version in `info`
                //   satisfies all required consumers (e.g. `holder17 -> rx@17` +
                //   `plugin-a(rx ^17)` + `helper(rx ^18)`), bind the already-
                //   matched consumers to their compatible existing copies so only
                //   the truly unmatched consumers synthesize an ambient peer.
                let mut sub_reqs = sub_reqs;
                if !is_union {
                    let existing_matches: Vec<(&PeerRequirement, Option<NodeId>)> = sub_reqs
                        .iter()
                        .map(|&requirement| {
                            let matched = newest_existing_version_for_requirement(
                                state,
                                &canonical,
                                requirement,
                                info.as_deref(),
                            )
                            .map(|(_, target)| target);
                            (requirement, matched)
                        })
                        .collect();
                    let all_required_matched = existing_matches
                        .iter()
                        .all(|(req, matched)| req.optional || matched.is_some());
                    let any_required_matched = existing_matches
                        .iter()
                        .any(|(req, matched)| !req.optional && matched.is_some());
                    let peel_matched_for_disjoint_group = if !all_required_matched
                        && any_required_matched
                    {
                        let check_info = match info.as_ref() {
                            Some(cached) => Some(Arc::clone(cached)),
                            None => {
                                fetch_peer_manifest(state, canonical.clone(), &mut fetch_manifest)
                                    .await
                                    .ok()
                            }
                        };
                        check_info.as_deref().is_some_and(|pkg_info| {
                            let eff = if from_local_override {
                                pkg_info.local_override_info().unwrap_or(pkg_info)
                            } else {
                                pkg_info
                            };
                            !eff.versions.iter().any(|ver| {
                                sub_reqs
                                    .iter()
                                    .filter(|r| !r.optional)
                                    .all(|r| eff.range_satisfies(&r.range, ver))
                            })
                        })
                    } else {
                        false
                    };
                    if all_required_matched || peel_matched_for_disjoint_group {
                        let mut remaining = Vec::new();
                        for (requirement, matched) in existing_matches {
                            if let Some(target) = matched {
                                if !requirement.optional {
                                    mark_node_required_closure(state, target);
                                }
                                if state.nodes[requirement.consumer as usize].host_materializable {
                                    super::edge::promote_host_materializable_closure(state, target);
                                }
                                state.record_exact_peer_binding(
                                    requirement.consumer,
                                    requirement.peer_name.clone(),
                                    target,
                                );
                                if requirement.consumer == 0
                                    && !requirement.optional
                                    && !requirement.range_overridden
                                    && requirement.peer_name == canonical_name
                                {
                                    let chosen_ver = state.nodes[target as usize].version.clone();
                                    state.ambient_peer_providers.insert(
                                        (canonical.clone(), from_local_override),
                                        (chosen_ver.clone(), Some(target)),
                                    );
                                    if !from_local_override
                                        && !declared.contains_key(&canonical_name)
                                    {
                                        provided_peers.insert(
                                            canonical_name.clone(),
                                            (canonical_name.clone(), chosen_ver),
                                        );
                                    }
                                }
                            } else if all_required_matched {
                                if requirement.optional {
                                    state.deferred_optional_peers.push(requirement.clone());
                                }
                            } else {
                                remaining.push(requirement);
                            }
                        }
                        if all_required_matched {
                            state.peer_work_stats.record_already_satisfied_group();
                            continue;
                        }
                        sub_reqs = remaining;
                    }
                }

                // If every consumer in this group is consumer 0 requesting the same
                // aliased local name (e.g. `"my-react": "npm:react@^18"`), synthesize
                // the ambient root under that alias rather than linking an undeclared
                // canonical root `node_modules/react`.
                let aliased_own_peer_local: Option<&str> = {
                    let first_alias = sub_reqs
                        .first()
                        .filter(|r| r.consumer == 0 && r.peer_name != canonical_name)
                        .map(|r| r.peer_name.as_str());
                    first_alias.filter(|alias| {
                        sub_reqs
                            .iter()
                            .all(|r| r.consumer == 0 && r.peer_name == *alias)
                    })
                };
                // A scoped override subgroup must never overwrite the project's
                // normal root resolution (or another scoped override root slot
                // claimed in this or an earlier pass) regardless of async edge
                // completion order.
                let claimed_override_root = state.scoped_override_root_claims.contains(&canonical);
                let scoped_override_secondary = all_required_overridden
                    && (has_normal_provider || claimed_override_root)
                    && !sub_reqs.iter().any(|r| r.consumer == 0);

                let can_defer = !is_union
                    && !from_local_override
                    && !all_required_overridden
                    && !deferred_this_pass.contains(&canonical);
                let (outcome, classified_info) = match classify_peer_group(
                    state,
                    &canonical,
                    &canonical_name,
                    &sub_reqs,
                    from_local_override,
                    auto_install_peers,
                    &provided_peers,
                    can_defer,
                    &in_queue,
                    &mut fetch_manifest,
                )
                .await
                {
                    Ok(outcome) => outcome,
                    Err(error) if !any_pending_host_materializable => {
                        tracing::debug!(
                            "ignoring unresolvable peer {canonical} needed only by non-materializable consumer(s): {error}"
                        );
                        continue;
                    }
                    Err(error) => return Err(error),
                };

                let effective_info = classified_info.as_deref().or(info.as_deref()).map(|i| {
                    if from_local_override {
                        i.local_override_info().unwrap_or(i)
                    } else {
                        i
                    }
                });

                match outcome {
                    PeerDrainOutcome::DeferToLaterInPass => {
                        defer_group = true;
                        deferred_reqs.extend(sub_reqs.into_iter().cloned());
                        for remaining_grp in sub_iter {
                            deferred_reqs.extend(remaining_grp.into_iter().cloned());
                        }
                        if pass_idx == 0 {
                            deferred_reqs.extend(
                                reqs.iter()
                                    .copied()
                                    .filter(|r| r.from_local_override)
                                    .cloned(),
                            );
                        }
                        break;
                    }
                    PeerDrainOutcome::SkippedOptOut => {
                        for requirement in &sub_reqs {
                            if requirement.optional {
                                state.deferred_optional_peers.push((*requirement).clone());
                            }
                        }
                        state.peer_work_stats.record_skipped_opt_out_group();
                        continue;
                    }
                    PeerDrainOutcome::Synthesize { chosen } => {
                        record_peer_bindings_checked(
                            state,
                            &sub_reqs,
                            &chosen,
                            from_local_override,
                            None,
                            effective_info,
                        );
                        if !is_union && !all_required_overridden && !only_aliased_own_peers {
                            if state.scoped_override_root_claims.remove(&canonical) {
                                demote_scoped_override_root_slot(state, &canonical_name);
                            }
                            state.ambient_peer_providers.insert(
                                (canonical.clone(), from_local_override),
                                (chosen.clone(), None),
                            );
                            if !from_local_override && !declared.contains_key(&canonical_name) {
                                provided_peers.insert(
                                    canonical_name.clone(),
                                    (canonical_name.clone(), chosen.clone()),
                                );
                            }
                        }
                        if all_required_overridden
                            && !scoped_override_secondary
                            && !only_aliased_own_peers
                            && !sub_reqs.iter().any(|r| r.consumer == 0)
                        {
                            state.scoped_override_root_claims.insert(canonical.clone());
                        }
                        synthesize_ambient_edge(
                            state,
                            &canonical,
                            &chosen,
                            aliased_own_peer_local,
                            scoped_override_secondary,
                            sub_reqs.len(),
                            any_pending_host_materializable,
                            from_local_override,
                            &mut synthesized,
                        );
                        state.peer_work_stats.record_synthesized_edge();
                    }
                    PeerDrainOutcome::BestEffortSynthesize {
                        chosen,
                        unsatisfied,
                    } => {
                        let (satisfied_consumer_count, required_consumer_count) =
                            required_peer_consumer_counts(&sub_reqs, &chosen);
                        record_peer_bindings_checked(
                            state,
                            &sub_reqs,
                            &chosen,
                            from_local_override,
                            None,
                            effective_info,
                        );
                        if !is_union && !all_required_overridden && !only_aliased_own_peers {
                            if state.scoped_override_root_claims.remove(&canonical) {
                                demote_scoped_override_root_slot(state, &canonical_name);
                            }
                            state.ambient_peer_providers.insert(
                                (canonical.clone(), from_local_override),
                                (chosen.clone(), None),
                            );
                            if !from_local_override && !declared.contains_key(&canonical_name) {
                                provided_peers.insert(
                                    canonical_name.clone(),
                                    (canonical_name.clone(), chosen.clone()),
                                );
                            }
                        }
                        if all_required_overridden
                            && !scoped_override_secondary
                            && !only_aliased_own_peers
                            && !sub_reqs.iter().any(|r| r.consumer == 0)
                        {
                            state.scoped_override_root_claims.insert(canonical.clone());
                        }
                        synthesize_ambient_edge(
                            state,
                            &canonical,
                            &chosen,
                            aliased_own_peer_local,
                            scoped_override_secondary,
                            sub_reqs.len(),
                            any_pending_host_materializable,
                            from_local_override,
                            &mut synthesized,
                        );
                        state.peer_work_stats.record_synthesized_edge();
                        tracing::warn!(
                            "ambient peer-install best-effort: {} @ {} satisfies {} of {} required consumer(s); \
                             unsatisfied: {}",
                            canonical,
                            chosen,
                            satisfied_consumer_count,
                            required_consumer_count,
                            unsatisfied
                                .iter()
                                .map(|(c, r)| format!("{c} wants {r}"))
                                .collect::<Vec<_>>()
                                .join("; ")
                        );
                        state.peer_conflicts.push(PeerConflictReport {
                            canonical: canonical.to_string(),
                            chosen_version: chosen.to_string(),
                            unsatisfied_consumers: unsatisfied,
                        });
                    }
                    PeerDrainOutcome::ReuseExistingUnsatisfied {
                        chosen,
                        target,
                        unsatisfied,
                    } => {
                        mark_node_required_closure(state, target);
                        if any_pending_host_materializable {
                            super::edge::promote_host_materializable_closure(state, target);
                        }
                        record_peer_bindings_checked(
                            state,
                            &sub_reqs,
                            &chosen,
                            from_local_override,
                            Some(target),
                            effective_info,
                        );
                        if !is_union && !all_required_overridden && !only_aliased_own_peers {
                            state.ambient_peer_providers.insert(
                                (canonical.clone(), from_local_override),
                                (chosen.clone(), Some(target)),
                            );
                            if !from_local_override && !declared.contains_key(&canonical_name) {
                                provided_peers.insert(
                                    canonical_name.clone(),
                                    (canonical_name.clone(), chosen.clone()),
                                );
                            }
                        }
                        tracing::warn!(
                            "peer dependency mismatch: {} @ {} reused for {} unsatisfied required consumer(s): {}",
                            canonical,
                            chosen,
                            unsatisfied.len(),
                            unsatisfied
                                .iter()
                                .map(|(c, r)| format!("{c} wants {r}"))
                                .collect::<Vec<_>>()
                                .join("; ")
                        );
                        state.peer_conflicts.push(PeerConflictReport {
                            canonical: canonical.to_string(),
                            chosen_version: chosen.to_string(),
                            unsatisfied_consumers: unsatisfied,
                        });
                    }
                }
            }
            if defer_group {
                break;
            }
        }
        if defer_group {
            deferred_this_pass.insert(canonical.clone());
            grouped.insert(canonical.clone(), deferred_reqs);
            in_queue.insert(canonical.clone());
            pending_queue.push_back(canonical);
        }
    }

    state.peer_work_stats.finish_pass(pass_measurement);
    Ok(synthesized)
}

/// Post-fixed-point deferred optional peer re-binding.
///
/// Re-checks optional peers that were left unbound (or bound to an out-of-range
/// declared fallback) during earlier passes against providers that entered the
/// graph later. Never synthesizes new packages or triggers network I/O.
pub(super) fn rebind_deferred_optional_peers(
    state: &mut ResolveState,
    cache: &HashMap<CanonicalKey, Arc<CachedPackageInfo>>,
) {
    let mut deferred = std::mem::take(&mut state.deferred_optional_peers);
    if deferred.is_empty() {
        return;
    }
    deferred.sort_by(|left, right| {
        let left_consumer = &state.nodes[left.consumer as usize];
        let right_consumer = &state.nodes[right.consumer as usize];
        CanonicalKey::cmp_display(&left_consumer.canonical, &right_consumer.canonical)
            .then_with(|| left_consumer.version.cmp(&right_consumer.version))
            .then_with(|| left.peer_name.cmp(&right.peer_name))
            .then_with(|| left.range.raw().cmp(right.range.raw()))
    });
    let declared = declared_roots(state);
    for requirement in deferred {
        if state.removed_peers.contains(&(
            lpm_common::ResolutionNodeId::new(requirement.consumer),
            requirement.peer_name.clone(),
        )) || root_self_provides_peer(state, &requirement)
        {
            continue;
        }
        let info = cache.get(&requirement.canonical).map(Arc::as_ref);
        let effective_info = if requirement.from_local_override {
            info.and_then(|i| i.local_override_info().or(Some(i)))
        } else {
            info
        };
        // Skip if already bound to a range-compatible target.
        if let Some(&existing_target) = state
            .peer_bindings
            .get(&requirement.consumer)
            .and_then(|b| b.get(&requirement.peer_name))
        {
            let existing_ver = &state.nodes[existing_target as usize].version;
            if optional_requirement_accepts_version(
                &requirement.range,
                existing_ver,
                effective_info,
            ) {
                continue;
            }
        }
        // Try nearest compatible ancestor first, then any existing compatible version in graph.
        let found = find_ancestor_provider_for_requirement(state, &declared, &requirement, info)
            .or_else(|| {
                newest_existing_version_for_requirement(
                    state,
                    &requirement.canonical,
                    &requirement,
                    info,
                )
            });
        if let Some((_chosen, target)) = found {
            if state.nodes[requirement.consumer as usize].host_materializable {
                super::edge::promote_host_materializable_closure(state, target);
            }
            state.record_exact_peer_binding(
                requirement.consumer,
                requirement.peer_name.clone(),
                target,
            );
        }
    }
}

/// A copy of a package the project declares, which its dependencies' peers
/// bind to.
pub(super) struct DeclaredRoot {
    pub(super) node: NodeId,
    /// The package the declaration names, which an alias's local name doesn't.
    pub(super) package: String,
    pub(super) version: NpmVersion,
}

/// The project's own declarations a peer binds to, by local name: the first
/// root child under a name the manifest declares (later ones are
/// auto-installed peers), naming that package and installed on this host. In
/// a workspace union, a declaration every importer makes at one version; one
/// only some importers make would decide peers for importers that never
/// reach them.
pub(super) fn declared_roots(state: &ResolveState) -> AHashMap<String, DeclaredRoot> {
    let Some(root) = state.nodes.first() else {
        return AHashMap::new();
    };
    let mut declared = AHashMap::with_capacity(root.children.len());
    let Some(union) = &state.union_declarations else {
        let mut seen = AHashSet::with_capacity(root.children.len());
        for (local, target) in &root.children {
            if !seen.insert(local.as_str())
                || !state.root_deps.contains_key(local)
                || state.ambient_only_root_names.contains(local)
                || state.undeclared_root_names.contains(local)
                || state.local_override_nodes.contains(target)
            {
                continue;
            }
            let node = &state.nodes[*target as usize];
            let package = state.root_aliases.get(local).unwrap_or(local);
            if node.self_platform_compatible && node.canonical.is_named(package) {
                declared.insert(
                    local.clone(),
                    DeclaredRoot {
                        node: *target,
                        package: package.clone(),
                        version: node.version.clone(),
                    },
                );
            }
        }
        return declared;
    };
    let mut declaring: AHashMap<&str, (AHashSet<usize>, bool)> = AHashMap::new();
    for (synthetic, target) in &root.children {
        let Some((importer, local)) = union.by_root.get(synthetic) else {
            continue;
        };
        let node = &state.nodes[*target as usize];
        let Some(package) = state.root_aliases.get(synthetic) else {
            continue;
        };
        if state.local_override_nodes.contains(target)
            || !node.self_platform_compatible
            || !node.canonical.is_named(package)
        {
            continue;
        }
        let (importers, agreed) = declaring
            .entry(local.as_str())
            .or_insert_with(|| (AHashSet::new(), true));
        match declared.get(local.as_str()) {
            None => {
                declared.insert(
                    local.clone(),
                    DeclaredRoot {
                        node: *target,
                        package: package.clone(),
                        version: node.version.clone(),
                    },
                );
            }
            Some(existing) => {
                *agreed &= existing.package == *package && existing.version == node.version;
            }
        }
        importers.insert(*importer);
    }
    declared.retain(|local, _| {
        declaring
            .get(local.as_str())
            .is_some_and(|(importers, agreed)| *agreed && importers.len() == union.importer_count)
    });
    declared
}

/// The copy the project declares under the name `requirement`'s consumer
/// gives its peer, when it is that same package. A peer range an override
/// set is the override's to provide.
pub(super) fn declared_provider(
    state: &ResolveState,
    declared: &AHashMap<String, DeclaredRoot>,
    requirement: &PeerRequirement,
) -> Option<NodeId> {
    if requirement.range_overridden {
        return None;
    }
    let root = declared.get(&requirement.peer_name)?;
    (state.nodes[root.node as usize].canonical == requirement.canonical).then_some(root.node)
}

/// Whether the project's copy will provide `requirement`'s peer, so the drain
/// needs no manifest for it. `declared` comes from [`declared_roots`] once
/// the root dependencies are resolved; before that, the manifest decides.
pub(super) fn root_self_provides_peer(state: &ResolveState, requirement: &PeerRequirement) -> bool {
    if requirement.range_overridden || state.union_declarations.is_some() {
        return false;
    }
    state.root_package.as_ref().is_some_and(|(name, version)| {
        requirement.peer_name == *name
            && requirement.canonical.is_named(name)
            && requirement.range.satisfies(version)
    })
}

pub(super) fn root_provides_peer(
    state: &ResolveState,
    declared: Option<&AHashMap<String, DeclaredRoot>>,
    requirement: &PeerRequirement,
) -> bool {
    if overrides_may_match(state, &requirement.canonical) {
        return false;
    }
    if root_self_provides_peer(state, requirement) {
        return true;
    }
    if let Some(declared) = declared {
        return declared_provider(state, declared, requirement).is_some();
    }
    let name = requirement.peer_name.as_str();
    state.union_declarations.is_none()
        && state.root_deps.contains_key(name)
        && !state.undeclared_root_names.contains(name)
        && (state.include_optional_dependencies || !state.optional_root_names.contains(name))
        && requirement
            .canonical
            .is_named(state.root_aliases.get(name).map_or(name, String::as_str))
}

fn overrides_may_match(state: &ResolveState, canonical: &CanonicalKey) -> bool {
    !state.overrides.is_empty()
        && match canonical {
            CanonicalKey::Npm { name } => state.overrides.may_match_package(name),
            other => state.overrides.may_match_package(&other.to_string()),
        }
}

/// Whether a peer range accepts the version the project provides under the
/// peer's name, by `(name, range)`: a package's versions mostly repeat both.
pub(super) type PeerRangeVerdicts<'a> = std::cell::RefCell<AHashMap<(&'a str, &'a str), bool>>;

/// Whether every peer of `info`'s `version` accepts the version `provided`
/// names, as `(package, version)`, under the peer's name, where that is the
/// peer's own package: an auto-installed peer that works with what the
/// project declares needs neither a second copy of those packages nor a
/// mismatched one. An optional peer counts as well, since the package is
/// present. A dist-tag range other than `latest` never accepts, as the
/// version it names isn't known here.
pub(super) fn peers_accept_provided<'a, 'p>(
    info: &'a CachedPackageInfo,
    version: &NpmVersion,
    provided: impl Fn(&str) -> Option<(&'p str, &'p NpmVersion)>,
    verdicts: &PeerRangeVerdicts<'a>,
) -> bool {
    let Some(mut peers) = crate::effective_deps::effective_peer_dependencies(info, version) else {
        return true;
    };
    peers.all(|peer| {
        let Some((package, provided)) = provided(peer.name) else {
            return true;
        };
        if package != peer.alias.unwrap_or(peer.name) {
            return true;
        }
        *verdicts
            .borrow_mut()
            .entry((peer.name, peer.range))
            .or_insert_with(|| {
                NpmRange::parse_registry_spec(peer.range)
                    .is_ok_and(|range| range.satisfies_with_dist_tag(provided, None))
            })
    })
}

/// Move an earlier consumer-scoped override's public root child entry off
/// `canonical_name` to an internal secondary slot so a newly arriving normal
/// peer provider can claim the public root resolution for `canonical_name`.
/// Never demotes a declared root dependency slot.
fn demote_scoped_override_root_slot(state: &mut ResolveState, canonical_name: &str) {
    if state.root_deps.contains_key(canonical_name)
        && !state.undeclared_root_names.contains(canonical_name)
        && !state.ambient_only_root_names.contains(canonical_name)
    {
        return;
    }
    let mut demoted_names = Vec::new();
    if let Some(root) = state.nodes.first_mut() {
        for (local, node_id) in &mut root.children {
            if local == canonical_name {
                let internal =
                    format!("__lpm_scoped_peer_override__:{canonical_name}@node-{node_id}");
                *local = internal.clone();
                demoted_names.push(internal);
            }
        }
    }
    for name in demoted_names {
        state.synthesized_ambient_peer_roots.insert(name);
    }
}

/// Push a single ambient root-scoped Edge for the chosen peer version
/// and record the canonical on `state.ambient_peer_installs`. Shared
/// between the strict-satisfies-all path and the best-effort
/// satisfies-most fallback so both paths produce byte-identical edges.
#[allow(clippy::too_many_arguments)]
fn synthesize_ambient_edge(
    state: &mut ResolveState,
    canonical: &CanonicalKey,
    chosen: &NpmVersion,
    ambient_local_name: Option<&str>,
    scoped_override_secondary: bool,
    consumer_count: usize,
    host_materializable: bool,
    from_local_override: bool,
    out: &mut Vec<Edge>,
) {
    let exact_range = NpmRange::exact(chosen.clone());
    let canonical_name = canonical.to_string();
    let local_name = if scoped_override_secondary {
        format!("__lpm_scoped_peer_override__:{canonical_name}@{chosen}")
    } else {
        ambient_local_name.map_or_else(|| canonical_name.clone(), str::to_owned)
    };
    if !scoped_override_secondary {
        // Peer synthesis follows the declared-edge drain. An absent declaration must
        // not acquire the peer's selection, even when the names are equal.
        if state.root_deps.contains_key(&local_name)
            && !state.nodes[0]
                .children
                .iter()
                .any(|(local, _)| local == &local_name)
        {
            state.ambient_only_root_names.insert(local_name.clone());
        }
        if local_name != canonical_name {
            state
                .root_aliases
                .entry(local_name.clone())
                .or_insert_with(|| canonical_name.clone());
        }
    }
    if !host_materializable {
        state
            .non_materializable_ambient_roots
            .insert(local_name.clone());
    } else {
        state.non_materializable_ambient_roots.remove(&local_name);
    }
    out.push(Edge {
        parent: 0,
        local_name: local_name.clone(),
        canonical: canonical.clone(),
        range: exact_range,
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override,
        },
    });
    state
        .synthesized_ambient_peer_roots
        .insert(local_name.clone());
    if !scoped_override_secondary && !state.ambient_peer_installs.iter().any(|n| n == &local_name) {
        state.ambient_peer_installs.push(local_name);
    }
    tracing::debug!(
        "ambient-install: {} @ {} (consumers: {})",
        canonical,
        chosen,
        consumer_count,
    );
}

/// Classify one peer-canonical group. Splits the satisfaction check
/// from the synthesis path so callers can short-circuit the manifest
/// fetch when it's not needed.
#[allow(clippy::too_many_arguments)]
async fn classify_peer_group<F, Fut>(
    state: &mut ResolveState,
    canonical: &CanonicalKey,
    canonical_name: &str,
    reqs: &[&PeerRequirement],
    from_local_override: bool,
    auto_install_peers: bool,
    provided_peers: &ProvidedPeersMap,
    can_defer: bool,
    in_queue: &AHashSet<CanonicalKey>,
    fetch_manifest: &mut F,
) -> Result<(PeerDrainOutcome, Option<Arc<CachedPackageInfo>>), ResolveError>
where
    F: FnMut(CanonicalKey) -> Fut,
    Fut: std::future::Future<Output = Result<Arc<CachedPackageInfo>, ResolveError>>,
{
    state.peer_work_stats.record_classified_group();
    // Opt-out gates. If every requirement is optional, the
    // manifest author asked us not to fail; same skip path as
    // `auto_install_peers = false`.
    let any_required = reqs.iter().any(|r| !r.optional);
    if !any_required || !auto_install_peers {
        return Ok((PeerDrainOutcome::SkippedOptOut, None));
    }

    let mut cache_key: Option<PeerResolutionCacheKey> = None;
    if !can_defer || in_queue.is_empty() {
        let provided_peers_hash = compute_provided_hash_excluding(provided_peers, canonical_name);
        let key = peer_resolution_cache_key_with_provided(canonical, reqs, provided_peers_hash);
        let cached_outcome = state
            .peer_resolution_cache
            .get(&key)
            .map(|cached| cached.value().to_outcome(state, reqs));
        if let Some(outcome) = cached_outcome {
            state.peer_work_stats.record_resolution_cache_hit();
            return Ok((outcome, None));
        }
        cache_key = Some(key);
    }
    state.peer_work_stats.record_resolution_cache_miss();

    let fetched_info = fetch_peer_manifest(state, canonical.clone(), fetch_manifest).await?;
    let info: &CachedPackageInfo = if from_local_override {
        fetched_info.local_override_info().unwrap_or(&fetched_info)
    } else {
        &fetched_info
    };
    let default_policy = ResolverPolicy::default();
    let effective_policy = if from_local_override {
        &default_policy
    } else {
        &state.policy
    };
    let any = |_: &NpmVersion| true;
    let required: Vec<&PeerRequirement> = if reqs.iter().any(|requirement| requirement.optional) {
        reqs.iter()
            .copied()
            .filter(|requirement| !requirement.optional)
            .collect()
    } else {
        Vec::new()
    };

    // Dependency-order deferral: if the top candidate itself has a required
    // peer still pending later in this pass (e.g. `react-dom` or `a-dom`
    // needing `react` or `z-core`), defer once so the target peer resolves first.
    if can_defer && !in_queue.is_empty() {
        let probe_reqs = if !required.is_empty() {
            required.as_slice()
        } else {
            reqs
        };
        if let Some(top) =
            find_version_satisfying_all(canonical, info, probe_reqs, effective_policy, &any)
            && crate::effective_deps::effective_peer_dependencies(info, &top)
                .into_iter()
                .flatten()
                .any(|peer| {
                    if peer.optional {
                        return false;
                    }
                    let target_name = peer.alias.unwrap_or(peer.name);
                    let target_key = CanonicalKey::from_dep_name(target_name);
                    target_key != *canonical
                        && !provided_peers.contains_key(peer.name)
                        && in_queue.contains(&target_key)
                })
        {
            return Ok((PeerDrainOutcome::DeferToLaterInPass, Some(fetched_info)));
        }
    }

    let cache_key = cache_key.unwrap_or_else(|| {
        let provided_peers_hash = compute_provided_hash_excluding(provided_peers, canonical_name);
        peer_resolution_cache_key_with_provided(canonical, reqs, provided_peers_hash)
    });

    let verdicts = PeerRangeVerdicts::default();
    let compatible = |version: &NpmVersion| {
        peers_accept_provided(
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
    let mut tiers: Vec<(VersionFilter<'_>, &[&PeerRequirement])> = Vec::with_capacity(4);
    if !provided_peers.is_empty() && !from_local_override {
        tiers.push((&compatible, reqs));
        if !required.is_empty() {
            tiers.push((&compatible, &required));
        }
    }
    tiers.push((&any, reqs));
    if !required.is_empty() {
        tiers.push((&any, &required));
    }
    let workspace_picks = if from_local_override {
        Vec::new()
    } else {
        state
            .workspace_specs
            .as_deref()
            .and_then(|specs| specs.ranges(canonical))
            .map(|ranges| ranked_workspace_picks(canonical, info, ranges, effective_policy))
            .unwrap_or_default()
    };
    if let Some((missing_req, missing_ver)) = reqs.iter().find_map(|requirement| {
        (!requirement.optional).then_some(())?;
        super::version::missing_enforced_locked_version(
            canonical,
            info,
            &requirement.range,
            effective_policy,
        )
        .map(|ver| (*requirement, ver))
    }) {
        let consumer_canonical = state
            .nodes
            .get(missing_req.consumer as usize)
            .map_or_else(|| "project root".to_string(), |n| n.canonical.to_string());
        return Err(super::policy::missing_locked_peer_version_error(
            canonical,
            &missing_req.range,
            info,
            missing_ver,
            consumer_canonical,
        ));
    }
    let chosen = tiers.into_iter().find_map(|(accept, reqs)| {
        workspace_picks
            .iter()
            .find(|version| {
                reqs.iter()
                    .all(|requirement| info.range_satisfies(&requirement.range, version))
                    && accept(version)
            })
            .cloned()
            .or_else(|| {
                find_version_satisfying_all(canonical, info, reqs, effective_policy, accept)
            })
    });
    if let Some(chosen) = chosen {
        let outcome = PeerDrainOutcome::Synthesize {
            chosen: chosen.clone(),
        };
        state
            .peer_resolution_cache
            .insert(cache_key, CachedPeerResolution::Synthesize { chosen });
        return Ok((outcome, Some(fetched_info)));
    }
    if let Some((chosen, unsatisfied_idx)) =
        find_version_satisfying_most(canonical, info, reqs, effective_policy)
    {
        let unsatisfied = unsatisfied_required_consumers_at_indices(state, reqs, unsatisfied_idx);
        let outcome = PeerDrainOutcome::BestEffortSynthesize {
            chosen: chosen.clone(),
            unsatisfied,
        };
        state.peer_resolution_cache.insert(
            cache_key,
            CachedPeerResolution::BestEffortSynthesize { chosen },
        );
        return Ok((outcome, Some(fetched_info)));
    }
    if let Some((chosen, target)) = state.resolved.get(canonical).and_then(|nodes| {
        nodes
            .iter()
            .filter(|(_, node_id)| {
                state.local_override_nodes.contains(node_id) == from_local_override
            })
            .max_by(|(left, _), (right, _)| left.cmp(right))
            .map(|(version, node_id)| (version.clone(), *node_id))
    }) {
        let required_indices = reqs
            .iter()
            .enumerate()
            .filter_map(|(i, r)| (!r.optional).then_some(i))
            .collect();
        let unsatisfied = unsatisfied_required_consumers_at_indices(state, reqs, required_indices);
        return Ok((
            PeerDrainOutcome::ReuseExistingUnsatisfied {
                chosen,
                target,
                unsatisfied,
            },
            Some(fetched_info),
        ));
    }
    // Truly irreconcilable: no platform-compatible version satisfies
    // any required consumer's range and no provider exists in the graph.
    Err(ResolveError::PeerConflict {
        canonical: canonical.to_string(),
        requirements: reqs
            .iter()
            .map(|r| {
                let consumer_canonical = state
                    .nodes
                    .get(r.consumer as usize)
                    .map_or_else(|| "<unknown>".to_string(), |n| n.canonical.to_string());
                (consumer_canonical, r.range.to_string(), r.optional)
            })
            .collect(),
    })
}

type VersionFilter<'f> = &'f dyn Fn(&NpmVersion) -> bool;

async fn fetch_peer_manifest<F, Fut>(
    state: &mut ResolveState,
    canonical: CanonicalKey,
    fetch_manifest: &mut F,
) -> Result<Arc<CachedPackageInfo>, ResolveError>
where
    F: FnMut(CanonicalKey) -> Fut,
    Fut: std::future::Future<Output = Result<Arc<CachedPackageInfo>, ResolveError>>,
{
    let started = std::time::Instant::now();
    let result = fetch_manifest(canonical).await;
    state
        .peer_work_stats
        .record_manifest_wait(started.elapsed());
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::parse_owned_metadata_to_cache_info;

    fn deprecated_latest_info() -> CachedPackageInfo {
        let meta: lpm_registry::PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "peer-pkg",
            "dist-tags": { "latest": "2.0.0" },
            "versions": {
                "1.0.0": { "name": "peer-pkg", "version": "1.0.0", "dependencies": {} },
                "2.0.0": {
                    "name": "peer-pkg",
                    "version": "2.0.0",
                    "deprecated": "moved to another package",
                    "dependencies": {}
                }
            }
        }))
        .unwrap();
        parse_owned_metadata_to_cache_info(meta)
    }

    #[test]
    fn peer_versions_by_policy_preference_preserves_explicit_latest_dist_tag_when_deprecated() {
        let info = deprecated_latest_info();
        let canonical = CanonicalKey::npm("peer-pkg");
        let policy = ResolverPolicy::default();

        let latest_req = PeerRequirement {
            consumer: 1,
            peer_name: "peer-pkg".to_string(),
            canonical: canonical.clone(),
            range: NpmRange::parse_registry_spec("latest").unwrap(),
            optional: false,
            range_overridden: false,
            from_local_override: false,
        };
        let latest_order: Vec<String> =
            peer_versions_by_policy_preference(&canonical, &info, &[&latest_req], &policy)
                .map(ToString::to_string)
                .collect();
        assert_eq!(latest_order, vec!["2.0.0", "1.0.0"]);

        let range_req = PeerRequirement {
            consumer: 1,
            peer_name: "peer-pkg".to_string(),
            canonical: canonical.clone(),
            range: NpmRange::parse("*").unwrap(),
            optional: false,
            range_overridden: false,
            from_local_override: false,
        };
        let range_order: Vec<String> =
            peer_versions_by_policy_preference(&canonical, &info, &[&range_req], &policy)
                .map(ToString::to_string)
                .collect();
        assert_eq!(range_order, vec!["1.0.0", "2.0.0"]);
    }
}
