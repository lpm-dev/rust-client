use super::edge::mark_node_required_closure;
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

fn newest_existing_version_for_requirement(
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

fn record_peer_bindings(
    state: &mut ResolveState,
    requirements: &[&PeerRequirement],
    chosen: &NpmVersion,
    from_local_override: bool,
    exact_target: Option<NodeId>,
) {
    for requirement in requirements {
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

pub(super) fn peer_resolution_cache_key(
    canonical: &CanonicalKey,
    reqs: &[&PeerRequirement],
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
            || root_provides_peer(state, None, req)
        {
            continue;
        }
        let satisfied = state.resolved.get(&req.canonical).is_some_and(|nodes| {
            nodes.iter().any(|(version, target)| {
                state.local_override_nodes.contains(target) == req.from_local_override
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
    let declared = declared_roots(state);

    let mut synthesized: Vec<Edge> = Vec::new();
    for canonical in canonicals {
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
        apply_peer_overrides(state, &canonical, &mut reqs_owned, &mut fetch_manifest).await?;
        if reqs_owned.is_empty() {
            continue;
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
        let mut reqs = Vec::with_capacity(reqs_owned.len());
        for requirement in &reqs_owned {
            if let Some((chosen, target)) = newest_existing_version_for_requirement(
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
                record_peer_bindings(
                    state,
                    &[requirement],
                    &chosen,
                    requirement.from_local_override,
                    Some(target),
                );
            } else {
                reqs.push(requirement);
            }
        }
        if reqs.is_empty() {
            state.peer_work_stats.record_already_satisfied_group();
            continue;
        }
        reqs.retain(|requirement| !root_self_provides_peer(state, requirement));
        if reqs.is_empty() {
            state.peer_work_stats.record_already_satisfied_group();
            continue;
        }

        // The project declares the peer's package itself, so its consumers use
        // that copy, as pnpm and Bun bind a peer to the provider in scope; one
        // out of range is the unmet-peer check's to report, not a second copy
        // to install.
        if !declared.is_empty() {
            let providers = reqs
                .iter()
                .map(|requirement| {
                    (!requirement.optional)
                        .then(|| declared_provider(state, &declared, requirement))
                        .flatten()
                })
                .collect::<Vec<_>>();
            if providers.iter().any(Option::is_some) {
                let mut remaining = Vec::with_capacity(reqs.len());
                for (requirement, provider) in reqs.into_iter().zip(providers) {
                    let Some(target) = provider else {
                        remaining.push(requirement);
                        continue;
                    };
                    if !requirement.optional {
                        mark_node_required_closure(state, target);
                    }
                    if state.nodes[requirement.consumer as usize].host_materializable {
                        super::edge::promote_host_materializable_closure(state, target);
                    }
                    let chosen = state.nodes[target as usize].version.clone();
                    tracing::debug!(
                        "peer {} of {} bound to the declared {} @ {}",
                        requirement.peer_name,
                        state.nodes[requirement.consumer as usize].canonical,
                        canonical,
                        chosen,
                    );
                    record_peer_bindings(
                        state,
                        &[requirement],
                        &chosen,
                        requirement.from_local_override,
                        Some(target),
                    );
                }
                reqs = remaining;
                if reqs.is_empty() {
                    state.peer_work_stats.record_already_satisfied_group();
                    continue;
                }
            }
        }

        for from_local_override in [false, true] {
            let sub_reqs: Vec<&PeerRequirement> = reqs
                .iter()
                .copied()
                .filter(|r| r.from_local_override == from_local_override)
                .collect();
            if sub_reqs.is_empty() {
                continue;
            }
            let any_pending_host_materializable = sub_reqs
                .iter()
                .any(|requirement| state.nodes[requirement.consumer as usize].host_materializable);
            let outcome = match classify_peer_group(
                state,
                &canonical,
                &sub_reqs,
                from_local_override,
                auto_install_peers,
                &declared,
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

            match outcome {
                PeerDrainOutcome::SkippedOptOut => {
                    if state.union_declarations.is_none() && !from_local_override {
                        for requirement in &sub_reqs {
                            if requirement.range_overridden {
                                continue;
                            }
                            if let Some(target) = declared_provider(state, &declared, requirement) {
                                let chosen = state.nodes[target as usize].version.clone();
                                if state.nodes[requirement.consumer as usize].host_materializable {
                                    super::edge::promote_host_materializable_closure(state, target);
                                }
                                record_peer_bindings(
                                    state,
                                    &[requirement],
                                    &chosen,
                                    false,
                                    Some(target),
                                );
                            }
                        }
                    }
                    state.peer_work_stats.record_skipped_opt_out_group();
                    continue;
                }
                PeerDrainOutcome::Synthesize { chosen } => {
                    record_peer_bindings(state, &sub_reqs, &chosen, from_local_override, None);
                    synthesize_ambient_edge(
                        state,
                        &canonical,
                        &chosen,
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
                    record_peer_bindings(state, &sub_reqs, &chosen, from_local_override, None);
                    synthesize_ambient_edge(
                        state,
                        &canonical,
                        &chosen,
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
                    record_peer_bindings(
                        state,
                        &sub_reqs,
                        &chosen,
                        from_local_override,
                        Some(target),
                    );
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
    }

    state.peer_work_stats.finish_pass(pass_measurement);
    Ok(synthesized)
}

/// A copy of a package the project declares, which its dependencies' peers
/// bind to.
pub(super) struct DeclaredRoot {
    node: NodeId,
    /// The package the declaration names, which an alias's local name doesn't.
    package: String,
    version: NpmVersion,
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
fn declared_provider(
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
fn root_self_provides_peer(state: &ResolveState, requirement: &PeerRequirement) -> bool {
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

/// Push a single ambient root-scoped Edge for the chosen peer version
/// and record the canonical on `state.ambient_peer_installs`. Shared
/// between the strict-satisfies-all path and the best-effort
/// satisfies-most fallback so both paths produce byte-identical edges.
#[allow(clippy::too_many_arguments)]
fn synthesize_ambient_edge(
    state: &mut ResolveState,
    canonical: &CanonicalKey,
    chosen: &NpmVersion,
    consumer_count: usize,
    host_materializable: bool,
    from_local_override: bool,
    out: &mut Vec<Edge>,
) {
    let exact_range = NpmRange::exact(chosen.clone());
    let canonical_name = canonical.to_string();
    // Peer synthesis follows the declared-edge drain. An absent declaration must
    // not acquire the peer's selection, even when the names are equal.
    if state.root_deps.contains_key(&canonical_name)
        && !state.nodes[0]
            .children
            .iter()
            .any(|(local, _)| local == &canonical_name)
    {
        state.ambient_only_root_names.insert(canonical_name.clone());
    }
    if !host_materializable {
        state
            .non_materializable_ambient_roots
            .insert(canonical_name.clone());
    } else {
        state
            .non_materializable_ambient_roots
            .remove(&canonical_name);
    }
    out.push(Edge {
        parent: 0,
        local_name: canonical_name.clone(),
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
        .insert(canonical_name.clone());
    state.ambient_peer_installs.push(canonical_name);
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
    reqs: &[&PeerRequirement],
    from_local_override: bool,
    auto_install_peers: bool,
    declared: &AHashMap<String, DeclaredRoot>,
    fetch_manifest: &mut F,
) -> Result<PeerDrainOutcome, ResolveError>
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
        return Ok(PeerDrainOutcome::SkippedOptOut);
    }

    let cache_key = peer_resolution_cache_key(canonical, reqs);
    let cached_outcome = state
        .peer_resolution_cache
        .get(&cache_key)
        .map(|cached| cached.value().to_outcome(state, reqs));
    if let Some(outcome) = cached_outcome {
        state.peer_work_stats.record_resolution_cache_hit();
        return Ok(outcome);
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
    let verdicts = PeerRangeVerdicts::default();
    let compatible = |version: &NpmVersion| {
        peers_accept_provided(
            info,
            version,
            |name| {
                declared
                    .get(name)
                    .map(|root| (root.package.as_str(), &root.version))
            },
            &verdicts,
        )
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
    let mut tiers: Vec<(VersionFilter<'_>, &[&PeerRequirement])> = Vec::with_capacity(4);
    if !declared.is_empty() && !from_local_override {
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
        return Ok(outcome);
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
        return Ok(outcome);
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
        return Ok(PeerDrainOutcome::ReuseExistingUnsatisfied {
            chosen,
            target,
            unsatisfied,
        });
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
