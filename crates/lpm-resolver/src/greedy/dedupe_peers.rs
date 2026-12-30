//! Pre-lockfile `dedupePeerDependents` pass across workspace importers.
//!
//! When multiple workspace importers resolve the same `(package, version)` with
//! identical regular dependencies and required peers, differing only because
//! one importer binds an optional peer (e.g. `react-dom` on `react-router`)
//! that another importer omits, this bottom-up fixed-point pass merges the
//! subset instance into its unique maximal conflict-free superset before
//! `lpm.lock` is written.
//!
//! Because merging happens on the resolved importer graphs prior to lockfile
//! persistence:
//! - `lpm install`, single-member installs, and `lpm ci` produce identical
//!   graphs and virtual-store `GraphKey`s;
//! - borrowed optional peer closures still pass through every downstream
//!   security, integrity, cooldown, and engine check;
//! - borrowed providers are never added to `root_resolutions` or
//!   `ambient_peer_installs`, so they never leak into the borrowing member's
//!   top-level `node_modules/`.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hash, Hasher};

use lpm_common::{PeerEdge, ResolutionNodeId};

use super::prelude::*;

const MAX_FIXED_POINT_PASSES: usize = 16;

/// Deterministic fixed-seed 64-bit hasher for Weisfeiler-Lehman structural
/// color refinement across importers.
fn deterministic_wl_state() -> ahash::RandomState {
    ahash::RandomState::with_seeds(
        0x517c_c1b7_2722_0a95,
        0x9e37_79b9_7f4a_7c15,
        0xbf58_476d_1ce4_e5b9,
        0x94d0_49bb_1331_11eb,
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct BaseInstanceKey {
    canonical: String,
    version: NpmVersion,
    /// Sorted `(edge_kind, local_name, target_canonical, target_version, child_sig)`
    /// for regular dependencies (`0`) and required peers (`1`).
    fixed_edges: Vec<(u8, String, String, NpmVersion, u64)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct OptionalPeerValue {
    target_canonical: String,
    target_version: NpmVersion,
    target_sig: u64,
}

type OptionalPeerSet = BTreeMap<String, OptionalPeerValue>;

/// Run the bottom-up `dedupePeerDependents` fixed-point pass across `importers`.
///
/// Only importers with `eligible[i] == true` (and `importers[i].is_some()`)
/// participate in donating or borrowing optional peer bindings. Returns `true`
/// if any importer graph was modified.
pub fn dedupe_peer_dependents_across_importers(
    importers: &mut [Option<ResolveResult>],
    eligible: &[bool],
) -> bool {
    dedupe_peer_dependents_across_importers_with_readonly_tail(importers, eligible, importers.len())
}

/// Same as [`dedupe_peer_dependents_across_importers`], treating indices
/// `>= mutable_count` as read-only donors (for example, untouched workspace
/// sibling importers loaded from an existing lockfile during `--filter` or
/// member-only installs). Only indices `< mutable_count` are ever mutated.
pub fn dedupe_peer_dependents_across_importers_with_readonly_tail(
    importers: &mut [Option<ResolveResult>],
    eligible: &[bool],
    mutable_count: usize,
) -> bool {
    let mutable_limit = mutable_count.min(importers.len());
    let eligible_indices: Vec<usize> = importers
        .iter()
        .enumerate()
        .filter_map(|(idx, res)| {
            (eligible.get(idx).copied().unwrap_or(false)
                && res.as_ref().is_some_and(|r| r.removed_peers.is_empty()))
            .then_some(idx)
        })
        .collect();
    if eligible_indices.len() < 2 || !eligible_indices.iter().any(|&idx| idx < mutable_limit) {
        return false;
    }

    // Fast zero-clone skip: if no `(canonical, version)` has >= 2 distinct
    // optional-peer sets across eligible importers, nothing can ever merge.
    if !has_divergent_optional_peer_instances(importers, &eligible_indices) {
        return false;
    }

    let mut any_modified = false;
    let mut modified_importers: HashSet<usize> = HashSet::new();

    for _pass in 0..MAX_FIXED_POINT_PASSES {
        let mut by_id_maps: HashMap<usize, HashMap<ResolutionNodeId, usize>> =
            HashMap::with_capacity(eligible_indices.len());
        let mut by_canonical_maps: HashMap<usize, HashMap<String, Vec<usize>>> =
            HashMap::with_capacity(eligible_indices.len());
        for &imp_idx in &eligible_indices {
            let res = importers[imp_idx].as_ref().expect("checked is_some");
            by_id_maps.insert(imp_idx, build_id_index(&res.packages));
            by_canonical_maps.insert(imp_idx, build_canonical_index(&res.packages));
        }

        // Joint Weisfeiler-Lehman 64-bit color refinement across all eligible
        // importers so cross-importer colors share the exact same round depth
        // and stop as soon as the global partition stabilizes.
        let (mut sig_maps, rounds_used) =
            compute_joint_wl_signatures(importers, &eligible_indices, &by_id_maps);

        // Group eligible package instances by `(canonical, version, fixed_edges)`.
        // Exclude local override nodes from deduping so member-local overrides
        // stay isolated to their declaring importer.
        struct InstanceEntry {
            imp_idx: usize,
            pkg_idx: usize,
            optional_peers: OptionalPeerSet,
        }
        let mut groups: HashMap<BaseInstanceKey, Vec<InstanceEntry>> = HashMap::new();
        for &imp_idx in &eligible_indices {
            let res = importers[imp_idx].as_ref().expect("checked is_some");
            let by_id = &by_id_maps[&imp_idx];
            let sigs = &sig_maps[&imp_idx];
            for (pkg_idx, pkg) in res.packages.iter().enumerate() {
                if res.local_override_nodes.contains(&pkg.resolution_id)
                    || pkg
                        .platform
                        .as_ref()
                        .is_some_and(|p| !crate::provider::is_platform_compatible(p))
                {
                    continue;
                }
                let Some((base_key, optional_peers)) = classify_instance(pkg, res, by_id, sigs)
                else {
                    continue;
                };
                groups.entry(base_key).or_default().push(InstanceEntry {
                    imp_idx,
                    pkg_idx,
                    optional_peers,
                });
            }
        }

        // Plan conflict-free merges for this pass (read-only snapshot so
        // evaluation order across groups does not depend on HashMap iteration).
        struct MergePlan {
            target_imp: usize,
            target_pkg_idx: usize,
            donor_imp: usize,
            donor_pkg_idx: usize,
            extra_peer_names: Vec<String>,
        }
        let mut plans: Vec<MergePlan> = Vec::new();

        for entries in groups.values() {
            if entries.len() < 2 {
                continue;
            }
            // Deduplicate distinct optional peer sets in this group.
            let mut distinct_sets: Vec<(&OptionalPeerSet, usize, usize)> = Vec::new();
            for entry in entries {
                if !distinct_sets
                    .iter()
                    .any(|(set, _, _)| **set == entry.optional_peers)
                {
                    distinct_sets.push((&entry.optional_peers, entry.imp_idx, entry.pkg_idx));
                }
            }
            if distinct_sets.len() < 2 {
                continue;
            }

            for entry in entries {
                if entry.imp_idx >= mutable_limit {
                    continue;
                }
                let target_res = importers[entry.imp_idx].as_ref().expect("checked is_some");
                let target_by_canonical = &by_canonical_maps[&entry.imp_idx];
                let target_sigs = &sig_maps[&entry.imp_idx];

                // Collect all conflict-free strict supersets of `entry.optional_peers`.
                let mut candidates: Vec<(&OptionalPeerSet, usize, usize)> = Vec::new();
                for &(cand_set, donor_imp, donor_pkg_idx) in &distinct_sets {
                    if !is_strict_superset(cand_set, &entry.optional_peers) {
                        continue;
                    }
                    let donor_res = importers[donor_imp].as_ref().expect("checked is_some");
                    let donor_by_id = &by_id_maps[&donor_imp];
                    let donor_sigs = &sig_maps[&donor_imp];
                    let extra_names: Vec<&str> = cand_set
                        .keys()
                        .filter(|k| !entry.optional_peers.contains_key(*k))
                        .map(String::as_str)
                        .collect();
                    if borrowed_peers_are_conflict_free(
                        donor_res,
                        donor_pkg_idx,
                        donor_by_id,
                        donor_sigs,
                        &extra_names,
                        target_res,
                        target_by_canonical,
                        target_sigs,
                    ) {
                        candidates.push((cand_set, donor_imp, donor_pkg_idx));
                    }
                }
                if candidates.is_empty() {
                    continue;
                }

                // Keep only maximal candidates (not strictly contained in another candidate).
                let maximal: Vec<(&OptionalPeerSet, usize, usize)> = candidates
                    .iter()
                    .copied()
                    .filter(|(set, _, _)| {
                        !candidates
                            .iter()
                            .any(|(other, _, _)| is_strict_superset(other, set))
                    })
                    .collect();

                // Merge ONLY when there is a unique maximal conflict-free superset.
                if let [(best_set, donor_imp, donor_pkg_idx)] = maximal.as_slice() {
                    let extra_peer_names: Vec<String> = best_set
                        .keys()
                        .filter(|k| !entry.optional_peers.contains_key(*k))
                        .cloned()
                        .collect();
                    plans.push(MergePlan {
                        target_imp: entry.imp_idx,
                        target_pkg_idx: entry.pkg_idx,
                        donor_imp: *donor_imp,
                        donor_pkg_idx: *donor_pkg_idx,
                        extra_peer_names,
                    });
                }
            }
        }

        if plans.is_empty() {
            break;
        }

        // Apply plans deterministically, reusing per-importer indices & WL
        // signatures and recomputing ONLY mutated importers actually referenced
        // by a subsequent plan (`dirty[imp_idx]`).
        plans.sort_by_key(|p| (p.target_imp, p.target_pkg_idx, p.donor_imp, p.donor_pkg_idx));
        let mut dirty = vec![false; importers.len()];
        let mut applied_any = false;
        for plan in plans {
            if plan.target_imp == plan.donor_imp || plan.target_imp >= mutable_limit {
                continue;
            }
            for imp_idx in [plan.donor_imp, plan.target_imp] {
                if dirty[imp_idx] {
                    let res = importers[imp_idx].as_ref().expect("checked is_some");
                    let by_id = build_id_index(&res.packages);
                    let by_canonical = build_canonical_index(&res.packages);
                    let sigs =
                        compute_wl_signatures_fixed_rounds(&res.packages, &by_id, rounds_used);
                    by_id_maps.insert(imp_idx, by_id);
                    by_canonical_maps.insert(imp_idx, by_canonical);
                    sig_maps.insert(imp_idx, sigs);
                    dirty[imp_idx] = false;
                }
            }
            let (donor_res, target_res): (&ResolveResult, &mut ResolveResult) =
                if plan.donor_imp < plan.target_imp {
                    let (left, right) = importers.split_at_mut(plan.target_imp);
                    (
                        left[plan.donor_imp].as_ref().expect("checked is_some"),
                        right[0].as_mut().expect("checked is_some"),
                    )
                } else {
                    let (left, right) = importers.split_at_mut(plan.donor_imp);
                    (
                        right[0].as_ref().expect("checked is_some"),
                        left[plan.target_imp].as_mut().expect("checked is_some"),
                    )
                };
            let donor_by_id = &by_id_maps[&plan.donor_imp];
            let donor_sigs = &sig_maps[&plan.donor_imp];
            let target_by_canonical = &by_canonical_maps[&plan.target_imp];
            let target_sigs = &sig_maps[&plan.target_imp];
            let extra_refs: Vec<&str> = plan.extra_peer_names.iter().map(String::as_str).collect();

            if !borrowed_peers_are_conflict_free(
                donor_res,
                plan.donor_pkg_idx,
                donor_by_id,
                donor_sigs,
                &extra_refs,
                target_res,
                target_by_canonical,
                target_sigs,
            ) {
                continue;
            }

            if apply_borrowed_optional_peers(
                target_res,
                plan.target_pkg_idx,
                donor_res,
                plan.donor_pkg_idx,
                donor_by_id,
                donor_sigs,
                target_sigs,
                &plan.extra_peer_names,
            ) {
                applied_any = true;
                any_modified = true;
                dirty[plan.target_imp] = true;
                modified_importers.insert(plan.target_imp);
            }
        }

        if !applied_any {
            break;
        }
    }

    for imp_idx in modified_importers {
        if let Some(res) = importers[imp_idx].as_mut() {
            res.packages.sort_by_cached_key(|pkg| {
                let peer_key: Vec<(String, String, String)> = pkg
                    .peers
                    .iter()
                    .map(|p| {
                        (
                            p.local_name.clone(),
                            p.target_name.clone(),
                            p.target_version.clone(),
                        )
                    })
                    .collect();
                (pkg.package.to_string(), pkg.version.clone(), peer_key)
            });
        }
    }

    any_modified
}

type BorrowedOptionalPeerSummary<'a> = (&'a str, &'a str, &'a str);

fn has_divergent_optional_peer_instances(
    importers: &[Option<ResolveResult>],
    eligible_indices: &[usize],
) -> bool {
    let mut first_opt_peers: AHashMap<
        (std::borrow::Cow<'_, str>, &NpmVersion),
        Vec<BorrowedOptionalPeerSummary<'_>>,
    > = AHashMap::new();
    for &imp_idx in eligible_indices {
        let Some(res) = importers[imp_idx].as_ref() else {
            continue;
        };
        for pkg in &res.packages {
            if res.local_override_nodes.contains(&pkg.resolution_id) {
                continue;
            }
            let key = (pkg.package.as_canonical_cow(), &pkg.version);
            let opt_peers: Vec<BorrowedOptionalPeerSummary<'_>> = pkg
                .peers
                .iter()
                .filter(|p| p.optional)
                .map(|p| {
                    (
                        p.local_name.as_str(),
                        p.target_name.as_str(),
                        p.target_version.as_str(),
                    )
                })
                .collect();
            match first_opt_peers.get(&key) {
                None => {
                    first_opt_peers.insert(key, opt_peers);
                }
                Some(prev) if *prev != opt_peers => {
                    return true;
                }
                Some(_) => {}
            }
        }
    }
    false
}

fn build_id_index(packages: &[ResolvedPackage]) -> HashMap<ResolutionNodeId, usize> {
    packages
        .iter()
        .enumerate()
        .map(|(idx, pkg)| (pkg.resolution_id, idx))
        .collect()
}

fn build_canonical_index(packages: &[ResolvedPackage]) -> HashMap<String, Vec<usize>> {
    let mut by_canonical: HashMap<String, Vec<usize>> = HashMap::with_capacity(packages.len());
    for (idx, pkg) in packages.iter().enumerate() {
        by_canonical
            .entry(pkg.package.canonical_name())
            .or_default()
            .push(idx);
    }
    by_canonical
}

fn wl_init_color(state: &ahash::RandomState, pkg: &ResolvedPackage) -> u64 {
    let mut h = state.build_hasher();
    0x01u8.hash(&mut h);
    pkg.package.as_canonical_cow().hash(&mut h);
    pkg.version.hash(&mut h);
    h.finish()
}

fn wl_refine_step(
    state: &ahash::RandomState,
    packages: &[ResolvedPackage],
    by_id: &HashMap<ResolutionNodeId, usize>,
    prev: &[u64],
    next: &mut [u64],
) {
    let mut deps_buf: Vec<(&str, ResolutionNodeId)> = Vec::new();
    let mut peers_buf: Vec<&PeerEdge> = Vec::new();
    for (idx, pkg) in packages.iter().enumerate() {
        let mut h = state.build_hasher();
        0x02u8.hash(&mut h);
        pkg.package.as_canonical_cow().hash(&mut h);
        pkg.version.hash(&mut h);

        deps_buf.clear();
        deps_buf.extend(pkg.dependency_targets.iter().map(|(k, &v)| (k.as_str(), v)));
        deps_buf.sort_unstable_by_key(|(k, _)| *k);
        for &(local, target_id) in &deps_buf {
            0x10u8.hash(&mut h);
            local.hash(&mut h);
            if let Some(&child_idx) = by_id.get(&target_id) {
                prev[child_idx].hash(&mut h);
            }
        }

        peers_buf.clear();
        peers_buf.extend(pkg.peers.iter());
        peers_buf.sort_unstable_by(|a, b| a.local_name.cmp(&b.local_name));
        for &peer in &peers_buf {
            (if peer.optional { 0x20u8 } else { 0x21u8 }).hash(&mut h);
            peer.local_name.hash(&mut h);
            peer.target_name.hash(&mut h);
            peer.target_version.hash(&mut h);
            if let Some(target_id) = pkg.peer_targets.get(&peer.local_name)
                && let Some(&target_idx) = by_id.get(target_id)
            {
                prev[target_idx].hash(&mut h);
            }
        }
        next[idx] = h.finish();
    }
}

/// Joint Weisfeiler-Lehman 64-bit color refinement across all eligible
/// importers. Stops as soon as the global count of distinct color classes stops
/// increasing, ensuring cycle-safety, arbitrary depth, and identical round
/// depth across all importers.
fn compute_joint_wl_signatures(
    importers: &[Option<ResolveResult>],
    eligible_indices: &[usize],
    by_id_maps: &HashMap<usize, HashMap<ResolutionNodeId, usize>>,
) -> (HashMap<usize, Vec<u64>>, usize) {
    let wl_state = deterministic_wl_state();
    let mut sig_maps: HashMap<usize, Vec<u64>> = HashMap::with_capacity(eligible_indices.len());
    let mut next_maps: HashMap<usize, Vec<u64>> = HashMap::with_capacity(eligible_indices.len());
    let mut distinct_colors: AHashSet<u64> = AHashSet::new();
    let mut max_nodes = 0usize;

    for &imp_idx in eligible_indices {
        let res = importers[imp_idx].as_ref().expect("checked is_some");
        max_nodes = max_nodes.max(res.packages.len());
        let init: Vec<u64> = res
            .packages
            .iter()
            .map(|pkg| wl_init_color(&wl_state, pkg))
            .collect();
        distinct_colors.extend(init.iter().copied());
        next_maps.insert(imp_idx, vec![0u64; init.len()]);
        sig_maps.insert(imp_idx, init);
    }

    let mut prev_classes = distinct_colors.len();
    let max_rounds = max_nodes.clamp(1, 64);
    let mut rounds_used = 0usize;
    for round in 1..=max_rounds {
        distinct_colors.clear();
        for &imp_idx in eligible_indices {
            let res = importers[imp_idx].as_ref().expect("checked is_some");
            let by_id = &by_id_maps[&imp_idx];
            let prev = &sig_maps[&imp_idx];
            let next = next_maps.get_mut(&imp_idx).expect("allocated");
            wl_refine_step(&wl_state, &res.packages, by_id, prev, next);
            distinct_colors.extend(next.iter().copied());
        }
        std::mem::swap(&mut sig_maps, &mut next_maps);
        rounds_used = round;
        let new_classes = distinct_colors.len();
        if round >= 1 && new_classes <= prev_classes {
            break;
        }
        prev_classes = new_classes;
    }
    (sig_maps, rounds_used)
}

fn compute_wl_signatures_fixed_rounds(
    packages: &[ResolvedPackage],
    by_id: &HashMap<ResolutionNodeId, usize>,
    rounds: usize,
) -> Vec<u64> {
    let wl_state = deterministic_wl_state();
    let mut prev: Vec<u64> = packages
        .iter()
        .map(|pkg| wl_init_color(&wl_state, pkg))
        .collect();
    let mut next = vec![0u64; prev.len()];
    for _ in 0..rounds {
        wl_refine_step(&wl_state, packages, by_id, &prev, &mut next);
        std::mem::swap(&mut prev, &mut next);
    }
    prev
}

fn classify_instance(
    pkg: &ResolvedPackage,
    res: &ResolveResult,
    by_id: &HashMap<ResolutionNodeId, usize>,
    sigs: &[u64],
) -> Option<(BaseInstanceKey, OptionalPeerSet)> {
    let canonical = pkg.package.canonical_name();
    let canonical_key = CanonicalKey::from(&pkg.package);
    let version_info = res.cache.get(&canonical_key);

    let mut fixed_edges: Vec<(u8, String, String, NpmVersion, u64)> =
        Vec::with_capacity(pkg.dependency_targets.len() + pkg.peers.len());
    for (local, target_id) in &pkg.dependency_targets {
        let &child_idx = by_id.get(target_id)?;
        let child = &res.packages[child_idx];
        fixed_edges.push((
            0,
            local.clone(),
            child.package.canonical_name(),
            child.version.clone(),
            sigs[child_idx],
        ));
    }

    let mut optional_peers: OptionalPeerSet = BTreeMap::new();
    for peer in pkg.peers.iter() {
        let target_id = pkg.peer_targets.get(&peer.local_name)?;
        let &target_idx = by_id.get(target_id)?;
        let target = &res.packages[target_idx];
        // Confirm optionality against the manifest cache when available.
        let is_optional_in_manifest = peer.optional
            && version_info.is_none_or(|info| {
                crate::effective_deps::effective_peer_dependencies(info, &pkg.version)
                    .into_iter()
                    .flatten()
                    .any(|decl| decl.name == peer.local_name && decl.optional)
            });
        if is_optional_in_manifest {
            optional_peers.insert(
                peer.local_name.clone(),
                OptionalPeerValue {
                    target_canonical: target.package.canonical_name(),
                    target_version: target.version.clone(),
                    target_sig: sigs[target_idx],
                },
            );
        } else {
            fixed_edges.push((
                1,
                peer.local_name.clone(),
                target.package.canonical_name(),
                target.version.clone(),
                sigs[target_idx],
            ));
        }
    }
    fixed_edges.sort();
    Some((
        BaseInstanceKey {
            canonical,
            version: pkg.version.clone(),
            fixed_edges,
        },
        optional_peers,
    ))
}

fn is_strict_superset(candidate: &OptionalPeerSet, base: &OptionalPeerSet) -> bool {
    if candidate.len() <= base.len() {
        return false;
    }
    base.iter()
        .all(|(k, v)| candidate.get(k).is_some_and(|cv| cv == v))
}

#[allow(clippy::too_many_arguments)]
fn borrowed_peers_are_conflict_free(
    donor_res: &ResolveResult,
    donor_pkg_idx: usize,
    donor_by_id: &HashMap<ResolutionNodeId, usize>,
    donor_sigs: &[u64],
    extra_peer_names: &[&str],
    target_res: &ResolveResult,
    target_by_canonical: &HashMap<String, Vec<usize>>,
    target_sigs: &[u64],
) -> bool {
    let donor_pkg = &donor_res.packages[donor_pkg_idx];

    // Collect the entire transitive closure (dependencies + peers) of the extra
    // optional peer providers in `donor_res`.
    let mut visited: HashSet<usize> = HashSet::new();
    let mut queue: VecDeque<usize> = VecDeque::new();
    for &peer_name in extra_peer_names {
        let Some(target_id) = donor_pkg.peer_targets.get(peer_name) else {
            return false;
        };
        let Some(&idx) = donor_by_id.get(target_id) else {
            return false;
        };
        if visited.insert(idx) {
            queue.push_back(idx);
        }
    }

    while let Some(idx) = queue.pop_front() {
        let pkg = &donor_res.packages[idx];
        if donor_res.local_override_nodes.contains(&pkg.resolution_id)
            || pkg
                .platform
                .as_ref()
                .is_some_and(|p| !crate::provider::is_platform_compatible(p))
        {
            return false;
        }
        let name = pkg.package.as_canonical_cow();
        // O(|closure|) conflict check via pre-indexed canonical lookup: any
        // conflicting version or conflicting structural signature rejects merge.
        if let Some(target_indices) = target_by_canonical.get(name.as_ref()) {
            for &t_idx in target_indices {
                let t_pkg = &target_res.packages[t_idx];
                if t_pkg.version != pkg.version || target_sigs[t_idx] != donor_sigs[idx] {
                    return false;
                }
            }
        }
        for child_id in pkg
            .dependency_targets
            .values()
            .chain(pkg.peer_targets.values())
        {
            let Some(&child_idx) = donor_by_id.get(child_id) else {
                return false;
            };
            if visited.insert(child_idx) {
                queue.push_back(child_idx);
            }
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn apply_borrowed_optional_peers(
    target_res: &mut ResolveResult,
    target_pkg_idx: usize,
    donor_res: &ResolveResult,
    donor_pkg_idx: usize,
    donor_by_id: &HashMap<ResolutionNodeId, usize>,
    donor_sigs: &[u64],
    target_sigs: &[u64],
    extra_peer_names: &[String],
) -> bool {
    let donor_pkg = &donor_res.packages[donor_pkg_idx];

    // Map `(canonical, version, sig)` -> existing `ResolutionNodeId` in `target_res`.
    let mut existing_by_sig: HashMap<(String, NpmVersion, u64), ResolutionNodeId> =
        HashMap::with_capacity(target_res.packages.len());
    let mut next_raw_id: u32 = target_res
        .packages
        .iter()
        .map(|p| p.resolution_id.get())
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    for (idx, pkg) in target_res.packages.iter().enumerate() {
        existing_by_sig.insert(
            (
                pkg.package.canonical_name(),
                pkg.version.clone(),
                target_sigs[idx],
            ),
            pkg.resolution_id,
        );
    }

    // BFS over donor closure to collect all donor indices to map/copy.
    let mut closure_order: Vec<usize> = Vec::new();
    let mut seen: HashSet<usize> = HashSet::new();
    let mut queue: VecDeque<usize> = VecDeque::new();
    for peer_name in extra_peer_names {
        let Some(donor_target_id) = donor_pkg.peer_targets.get(peer_name) else {
            return false;
        };
        let Some(&idx) = donor_by_id.get(donor_target_id) else {
            return false;
        };
        if seen.insert(idx) {
            queue.push_back(idx);
        }
    }
    while let Some(idx) = queue.pop_front() {
        closure_order.push(idx);
        let pkg = &donor_res.packages[idx];
        for child_id in pkg
            .dependency_targets
            .values()
            .chain(pkg.peer_targets.values())
        {
            let Some(&child_idx) = donor_by_id.get(child_id) else {
                return false;
            };
            if seen.insert(child_idx) {
                queue.push_back(child_idx);
            }
        }
    }

    // Assign mapped ResolutionNodeId for every donor node in the closure.
    let mut donor_to_target_id: HashMap<ResolutionNodeId, ResolutionNodeId> =
        HashMap::with_capacity(closure_order.len());
    let mut to_insert: Vec<usize> = Vec::new();
    for &idx in &closure_order {
        let pkg = &donor_res.packages[idx];
        let sig_key = (
            pkg.package.canonical_name(),
            pkg.version.clone(),
            donor_sigs[idx],
        );
        if let Some(&existing_id) = existing_by_sig.get(&sig_key) {
            donor_to_target_id.insert(pkg.resolution_id, existing_id);
        } else {
            let fresh_id = ResolutionNodeId::new(next_raw_id);
            next_raw_id = next_raw_id.saturating_add(1);
            donor_to_target_id.insert(pkg.resolution_id, fresh_id);
            existing_by_sig.insert(sig_key, fresh_id);
            to_insert.push(idx);
        }
    }

    // Copy missing donor cache entries when donor and target do not share the
    // exact same cache `Arc` so downstream peer/tarball lookups stay complete.
    if !Arc::ptr_eq(&target_res.cache, &donor_res.cache) {
        let missing_keys: Vec<CanonicalKey> = to_insert
            .iter()
            .map(|&idx| CanonicalKey::from(&donor_res.packages[idx].package))
            .filter(|key| !target_res.cache.contains_key(key) && donor_res.cache.contains_key(key))
            .collect();
        if !missing_keys.is_empty() {
            let target_cache = Arc::make_mut(&mut target_res.cache);
            for key in missing_keys {
                if let Some(info) = donor_res.cache.get(&key) {
                    target_cache.insert(key, Arc::clone(info));
                }
            }
        }
    }

    // Materialize newly borrowed packages into `target_res.packages` with remapped IDs.
    for idx in to_insert {
        let donor_node = &donor_res.packages[idx];
        let new_id = donor_to_target_id[&donor_node.resolution_id];
        let remapped_dep_targets: HashMap<String, ResolutionNodeId> = donor_node
            .dependency_targets
            .iter()
            .map(|(local, old_id)| (local.clone(), donor_to_target_id[old_id]))
            .collect();
        let remapped_peer_targets: HashMap<String, ResolutionNodeId> = donor_node
            .peer_targets
            .iter()
            .map(|(local, old_id)| (local.clone(), donor_to_target_id[old_id]))
            .collect();
        let cloned = ResolvedPackage::from_parts(
            new_id,
            donor_node.package.clone(),
            donor_node.version.clone(),
            donor_node.dependencies.clone(),
            remapped_dep_targets,
            donor_node.optional_dependencies.clone(),
            donor_node.aliases.clone(),
            donor_node.peers.to_vec(),
            remapped_peer_targets,
            donor_node.tarball_url.clone(),
            donor_node.integrity.clone(),
            donor_node.platform.clone(),
            donor_node.node_engine.clone(),
            donor_node.optional,
        )
        .with_publish_time_evidence(donor_node.publish_time_evidence.clone())
        .with_packument_modified(donor_node.packument_modified.clone())
        .with_locked_provenance(
            donor_node.registry_signatures.clone(),
            donor_node.registry_published_at.clone(),
        );
        target_res.packages.push(cloned);
    }

    // Attach the borrowed optional peer edges onto `target_res.packages[target_pkg_idx]`.
    let mut attached = false;
    let target_pkg = &mut target_res.packages[target_pkg_idx];
    let mut updated_peers: Vec<PeerEdge> = target_pkg.peers.to_vec();
    let updated_peer_targets = Arc::make_mut(&mut target_pkg.peer_targets);
    for peer_name in extra_peer_names {
        if updated_peer_targets.contains_key(peer_name) {
            continue;
        }
        let Some(donor_target_id) = donor_pkg.peer_targets.get(peer_name) else {
            continue;
        };
        let Some(donor_peer_edge) = donor_pkg
            .peers
            .iter()
            .find(|edge| edge.local_name == *peer_name)
        else {
            continue;
        };
        let mapped_id = donor_to_target_id[donor_target_id];
        updated_peer_targets.insert(peer_name.clone(), mapped_id);
        updated_peers.push(donor_peer_edge.clone());
        attached = true;
    }
    if attached {
        updated_peers.sort_by(|a, b| a.local_name.cmp(&b.local_name));
        target_pkg.peers = Arc::from(updated_peers);
    }
    attached
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_pkg(
        id: u32,
        name: &str,
        ver: &str,
        deps: &[(&str, &str, u32)],
        peers: &[(&str, &str, &str, u32, bool)],
    ) -> ResolvedPackage {
        let dependencies: Vec<(String, String)> = deps
            .iter()
            .map(|(n, v, _)| ((*n).to_string(), (*v).to_string()))
            .collect();
        let dependency_targets: HashMap<String, ResolutionNodeId> = deps
            .iter()
            .map(|(n, _, target)| ((*n).to_string(), ResolutionNodeId::new(*target)))
            .collect();
        let peer_edges: Vec<PeerEdge> = peers
            .iter()
            .map(|(local, target, v, _, opt)| {
                PeerEdge::registry(*local, *target, *v).optional(*opt)
            })
            .collect();
        let peer_targets: HashMap<String, ResolutionNodeId> = peers
            .iter()
            .map(|(local, _, _, target, _)| ((*local).to_string(), ResolutionNodeId::new(*target)))
            .collect();
        ResolvedPackage::from_parts(
            ResolutionNodeId::new(id),
            ResolverPackage::Npm {
                name: name.to_string(),
                context: None,
            },
            NpmVersion::parse(ver).unwrap(),
            dependencies,
            dependency_targets,
            HashSet::new(),
            HashMap::new(),
            peer_edges,
            peer_targets,
            None,
            None,
            None,
            None,
            false,
        )
    }

    fn mk_result(packages: Vec<ResolvedPackage>) -> ResolveResult {
        ResolveResult {
            packages,
            cache: Arc::new(HashMap::new()),
            applied_overrides: Vec::new(),
            override_warnings: Vec::new(),
            platform_skipped: 0,
            root_aliases: HashMap::new(),
            root_resolutions: HashMap::new(),
            local_override_nodes: HashSet::new(),
            ambient_peer_installs: Vec::new(),
            removed_peers: HashSet::new(),
            peer_conflicts: Vec::new(),
            stage_timing: Default::default(),
        }
    }

    #[test]
    fn merges_subset_optional_peer_instance_into_unique_superset_and_skips_conflicts() {
        let react_19 = mk_pkg(1, "react", "19.1.0", &[], &[]);
        let react_dom_19 = mk_pkg(
            2,
            "react-dom",
            "19.1.0",
            &[],
            &[("react", "react", "19.1.0", 1, false)],
        );
        let router_full = mk_pkg(
            3,
            "react-router",
            "7.6.2",
            &[],
            &[
                ("react", "react", "19.1.0", 1, false),
                ("react-dom", "react-dom", "19.1.0", 2, true),
            ],
        );

        let router_sub = mk_pkg(
            2,
            "react-router",
            "7.6.2",
            &[],
            &[("react", "react", "19.1.0", 1, false)],
        );

        // Importer 2 has conflicting react-dom@18.3.1 so it must NOT borrow react-dom@19.1.0.
        let react_dom_18 = mk_pkg(3, "react-dom", "18.3.1", &[], &[]);
        let router_conflict_imp = mk_pkg(
            2,
            "react-router",
            "7.6.2",
            &[],
            &[("react", "react", "19.1.0", 1, false)],
        );

        let mut importers = vec![
            Some(mk_result(vec![react_19.clone(), react_dom_19, router_full])),
            Some(mk_result(vec![react_19.clone(), router_sub])),
            Some(mk_result(vec![react_19, router_conflict_imp, react_dom_18])),
        ];
        let modified = dedupe_peer_dependents_across_importers(&mut importers, &[true, true, true]);
        assert!(modified);

        // Importer 1 borrowed react-dom@19.1.0 onto react-router@7.6.2 without adding root links.
        let imp1 = importers[1].as_ref().unwrap();
        let imp1_router = imp1
            .packages
            .iter()
            .find(|p| p.package.canonical_name() == "react-router")
            .unwrap();
        assert!(imp1_router.peer_targets.contains_key("react-dom"));
        assert!(imp1.root_resolutions.is_empty());
        assert!(imp1.ambient_peer_installs.is_empty());

        // Importer 2 kept its own react-router without conflicting react-dom@19.1.0.
        let imp2 = importers[2].as_ref().unwrap();
        let imp2_router = imp2
            .packages
            .iter()
            .find(|p| p.package.canonical_name() == "react-router")
            .unwrap();
        assert!(!imp2_router.peer_targets.contains_key("react-dom"));
    }

    #[test]
    fn skips_merge_when_two_importers_offer_conflicting_maximal_supersets() {
        let react = mk_pkg(1, "react", "19.1.0", &[], &[]);
        let dom_a = mk_pkg(2, "react-dom", "19.0.0", &[], &[]);
        let router_a = mk_pkg(
            3,
            "react-router",
            "7.6.2",
            &[],
            &[
                ("react", "react", "19.1.0", 1, false),
                ("react-dom", "react-dom", "19.0.0", 2, true),
            ],
        );
        let dom_b = mk_pkg(2, "react-dom", "19.1.0", &[], &[]);
        let router_b = mk_pkg(
            3,
            "react-router",
            "7.6.2",
            &[],
            &[
                ("react", "react", "19.1.0", 1, false),
                ("react-dom", "react-dom", "19.1.0", 2, true),
            ],
        );
        let router_plain = mk_pkg(
            2,
            "react-router",
            "7.6.2",
            &[],
            &[("react", "react", "19.1.0", 1, false)],
        );

        let mut importers = vec![
            Some(mk_result(vec![react.clone(), dom_a, router_a])),
            Some(mk_result(vec![react.clone(), dom_b, router_b])),
            Some(mk_result(vec![react, router_plain])),
        ];
        let modified = dedupe_peer_dependents_across_importers(&mut importers, &[true, true, true]);
        assert!(!modified, "ambiguous maximal supersets must not merge");
    }

    #[test]
    fn dedupe_handles_cyclic_optional_peer_subgraphs_and_copies_missing_donor_cache_entries() {
        // Cyclic optional peer subgraph: cyc-a <-> cyc-b
        let cyc_a = mk_pkg(10, "cyc-a", "1.0.0", &[("cyc-b", "1.0.0", 11)], &[]);
        let cyc_b = mk_pkg(11, "cyc-b", "1.0.0", &[("cyc-a", "1.0.0", 10)], &[]);
        let host_with_cyc = mk_pkg(
            1,
            "host",
            "1.0.0",
            &[],
            &[("cyc-a", "cyc-a", "1.0.0", 10, true)],
        );
        let host_without_cyc = mk_pkg(1, "host", "1.0.0", &[], &[]);

        let mut donor = mk_result(vec![host_with_cyc, cyc_a, cyc_b]);
        let mut donor_cache = HashMap::new();
        donor_cache.insert(
            CanonicalKey::from_dep_name("cyc-a"),
            Arc::new(CachedPackageInfo::empty()),
        );
        donor.cache = Arc::new(donor_cache);

        let target = mk_result(vec![host_without_cyc]);
        let mut importers = vec![Some(donor), Some(target)];
        let modified = dedupe_peer_dependents_across_importers(&mut importers, &[true, true]);
        assert!(modified, "cyclic optional peer subgraph must merge cleanly");

        let merged = importers[1].as_ref().unwrap();
        let merged_host = merged
            .packages
            .iter()
            .find(|p| p.package.canonical_name() == "host")
            .unwrap();
        assert!(merged_host.peer_targets.contains_key("cyc-a"));
        assert!(
            merged
                .cache
                .contains_key(&CanonicalKey::from_dep_name("cyc-a")),
            "missing donor cache entries must be copied when target uses a separate cache Arc"
        );
    }
}
