use super::PeerConflictReport;
use super::prelude::*;
use super::state::ResolveState;
use super::types::{NodeId, PeerRequirement};

/// Reusable scratch buffers for generation-stamped upward BFS across ancestor
/// edges. Avoids per-requirement heap allocation and is cycle-safe.
#[derive(Debug, Default)]
pub(super) struct PeerAncestorScratch {
    visited: Vec<u32>,
    generation: u32,
    queue: VecDeque<(usize, u32)>,
}

impl PeerAncestorScratch {
    fn reset(&mut self, node_count: usize) -> u32 {
        if self.visited.len() < node_count {
            self.visited.resize(node_count, 0);
        }
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.visited.fill(0);
            self.generation = 1;
        }
        self.queue.clear();
        self.generation
    }
}

/// Level-by-level upward BFS from `consumer` along parent edges to find the
/// nearest ancestor that provides a range-compatible copy of a peer.
///
/// At depth `d >= 1`, all ancestors at depth `d` are inspected before moving to
/// `d + 1`. If one or more ancestors at depth `d` provide a compatible copy,
/// the best candidate at depth `d` is returned immediately (preferring the
/// declared project root when tied at the same depth, then the newest
/// compatible version, then the lowest target index for determinism).
#[allow(clippy::too_many_arguments)]
pub(super) fn find_nearest_compatible_ancestor<'a, TId, FP, FM>(
    scratch: &mut PeerAncestorScratch,
    node_count: usize,
    root_index: usize,
    consumer: usize,
    mut for_each_parent: FP,
    mut match_ancestor_provider: FM,
) -> Option<(TId, NpmVersion)>
where
    TId: Copy + Ord,
    FP: FnMut(usize, &mut dyn FnMut(usize)),
    FM: FnMut(usize) -> Option<(TId, &'a NpmVersion)>,
{
    if consumer >= node_count {
        return None;
    }
    let visit_gen = scratch.reset(node_count);
    scratch.visited[consumer] = visit_gen;
    for_each_parent(consumer, &mut |parent| {
        if parent < node_count && scratch.visited[parent] != visit_gen {
            scratch.visited[parent] = visit_gen;
            scratch.queue.push_back((parent, 1));
        }
    });

    let mut current_depth: u32 = 1;
    let mut best_at_depth: Option<(bool, NpmVersion, TId)> = None;

    while let Some((anc, depth)) = scratch.queue.pop_front() {
        if depth > current_depth {
            if let Some((_, version, id)) = best_at_depth {
                return Some((id, version));
            }
            current_depth = depth;
        }

        if let Some((target_id, version)) = match_ancestor_provider(anc) {
            let is_root = anc == root_index;
            let replace = match &best_at_depth {
                None => true,
                Some((best_is_root, best_ver, best_id)) => {
                    (is_root, version, std::cmp::Reverse(target_id))
                        > (*best_is_root, best_ver, std::cmp::Reverse(*best_id))
                }
            };
            if replace {
                best_at_depth = Some((is_root, version.clone(), target_id));
            }
        }

        // Only expand further if we haven't already found a match at this depth.
        if best_at_depth.is_none() && anc != root_index {
            let next_depth = depth.saturating_add(1);
            for_each_parent(anc, &mut |parent| {
                if parent < node_count && scratch.visited[parent] != visit_gen {
                    scratch.visited[parent] = visit_gen;
                    scratch.queue.push_back((parent, next_depth));
                }
            });
        }
    }

    best_at_depth.map(|(_, version, id)| (id, version))
}

/// Whether an out-of-range declared project root should still bind `peer_name`.
///
/// Required peers bind to the declared root (leaving unmet-peer diagnostics to
/// report the range mismatch without synthesizing a duplicate copy). Optional
/// peers bind out-of-range ONLY when non-aliased (`peer_name == canonical_name`);
/// an aliased optional peer (e.g. `"@typescript/native": "npm:typescript@>=7.1.2"`)
/// must never bind to an incompatible major of the target package.
#[inline]
pub(super) fn should_bind_out_of_range_declared_root(
    optional: bool,
    range_overridden: bool,
    peer_name: &str,
    canonical_name: &str,
) -> bool {
    if range_overridden {
        return false;
    }
    !optional || peer_name == canonical_name
}

/// Whether an optional peer requirement accepts a chosen provider version.
#[inline]
pub(super) fn optional_requirement_accepts_version(
    range: &NpmRange,
    version: &NpmVersion,
    info: Option<&CachedPackageInfo>,
) -> bool {
    info.map_or_else(
        || range.satisfies(version),
        |info| info.range_satisfies(range, version),
    )
}

/// Stable 32-byte digest of currently provided peer `(local_name, canonical, version)`
/// entries so `PeerResolutionCacheKey` invalidates whenever the ambient or
/// declared peer environment changes.
pub(super) fn hash_provided_peers<'a>(
    entries: impl IntoIterator<Item = (&'a str, &'a str, &'a NpmVersion)>,
) -> [u8; 32] {
    let mut sorted: Vec<(&str, &str, String)> = entries
        .into_iter()
        .map(|(local, pkg, ver)| (local, pkg, ver.to_string()))
        .collect();
    if sorted.is_empty() {
        return [0u8; 32];
    }
    sorted.sort_unstable();
    sorted.dedup();
    let mut hasher = Sha256::new();
    hasher.update(b"lpm-provided-peers-v1\0");
    for (local, pkg, ver) in sorted {
        hasher.update(local.as_bytes());
        hasher.update(b"\0");
        hasher.update(pkg.as_bytes());
        hasher.update(b"\0");
        hasher.update(ver.as_bytes());
        hasher.update(b"\0");
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Nearest-first candidate stacks per peer local name, kept sorted by peer name.
type NearestPeerCtx<TId> = Vec<(String, Vec<TId>)>;

fn overlay_nearest_ctx<TId: Copy + Eq>(
    base: &NearestPeerCtx<TId>,
    entries: impl IntoIterator<Item = (String, TId)>,
) -> NearestPeerCtx<TId> {
    let mut out = base.clone();
    let mut added_new_key = false;
    for (local, id) in entries {
        if let Some((_, stack)) = out.iter_mut().find(|(k, _)| k == &local) {
            if stack.first() != Some(&id) {
                stack.retain(|&existing| existing != id);
                stack.insert(0, id);
            }
        } else {
            out.push((local, vec![id]));
            added_new_key = true;
        }
    }
    if added_new_key {
        out.sort_by(|a, b| a.0.cmp(&b.0));
    }
    out
}

fn overlay_nearest_ctx_dedup_orig(
    base: &NearestPeerCtx<NodeId>,
    entries: impl IntoIterator<Item = (String, NodeId, bool)>,
    orig_of_node: &[NodeId],
) -> NearestPeerCtx<NodeId> {
    let mut out = base.clone();
    let mut added_new_key = false;
    for (local, id, promote_if_present) in entries {
        let id_orig = orig_of_node.get(id as usize).copied().unwrap_or(id);
        if let Some((_, stack)) = out.iter_mut().find(|(k, _)| k == &local) {
            if let Some(pos) = stack.iter().position(|&existing| {
                orig_of_node
                    .get(existing as usize)
                    .copied()
                    .unwrap_or(existing)
                    == id_orig
            }) {
                // Keep at most one entry per original node ID so dependency
                // cycles never accumulate unbounded duplicate stack entries.
                if promote_if_present {
                    // Self-entry or specialized replacement: promote `id` to nearest.
                    if stack[pos] != id || pos > 0 {
                        stack.remove(pos);
                        stack.insert(0, id);
                    }
                } else if pos > 0 {
                    // Unspecialized child edge whose original node already has
                    // a specialized instance deeper in scope: promote that
                    // specialized instance to nearest without re-pushing the
                    // unspecialized original on top of it.
                    let existing = stack.remove(pos);
                    stack.insert(0, existing);
                }
            } else {
                stack.insert(0, id);
            }
        } else {
            out.push((local, vec![id]));
            added_new_key = true;
        }
    }
    if added_new_key {
        out.sort_by(|a, b| a.0.cmp(&b.0));
    }
    out
}

/// Compute dependency-edge SCCs over `orig_children[0..orig_len]` via iterative
/// Tarjan's algorithm so cyclic dependency components can normalize intra-SCC
/// context entries in memo keys and terminate cleanly.
fn compute_dep_sccs(orig_children: &[Vec<(String, NodeId)>]) -> (Vec<usize>, Vec<bool>) {
    let n = orig_children.len();
    let mut index_counter = 0usize;
    let mut indices = vec![usize::MAX; n];
    let mut lowlink = vec![0usize; n];
    let mut on_stack = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::with_capacity(n);
    let mut call_stack: Vec<(usize, usize)> = Vec::new();
    let mut dep_scc_id = vec![0usize; n];
    let mut in_dep_cycle = vec![false; n];
    let mut next_scc = 0usize;

    for start in 0..n {
        if indices[start] != usize::MAX {
            continue;
        }
        indices[start] = index_counter;
        lowlink[start] = index_counter;
        index_counter += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;
        call_stack.push((start, 0));

        while let Some((v, next_edge)) = call_stack.last_mut() {
            let v_val = *v;
            if *next_edge < orig_children[v_val].len() {
                let w = orig_children[v_val][*next_edge].1 as usize;
                *next_edge += 1;
                if w >= n {
                    continue;
                }
                if indices[w] == usize::MAX {
                    indices[w] = index_counter;
                    lowlink[w] = index_counter;
                    index_counter += 1;
                    tarjan_stack.push(w);
                    on_stack[w] = true;
                    call_stack.push((w, 0));
                } else if on_stack[w] {
                    lowlink[v_val] = lowlink[v_val].min(indices[w]);
                }
            } else {
                if lowlink[v_val] == indices[v_val] {
                    let scc_id = next_scc;
                    next_scc += 1;
                    let mut members = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        dep_scc_id[w] = scc_id;
                        members.push(w);
                        if w == v_val {
                            break;
                        }
                    }
                    let cyclic = members.len() > 1
                        || orig_children[v_val]
                            .iter()
                            .any(|&(_, c)| c as usize == v_val);
                    if cyclic {
                        for w in members {
                            in_dep_cycle[w] = true;
                        }
                    }
                }
                call_stack.pop();
                if let Some((parent, _)) = call_stack.last() {
                    lowlink[*parent] = lowlink[*parent].min(lowlink[v_val]);
                }
            }
        }
    }
    (dep_scc_id, in_dep_cycle)
}

/// Lazily compute the normalizable original-node mask for a cyclic dependency
/// SCC `target_scc`.
///
/// Marks a node `u` as normalizable ONLY if:
/// - `dep_scc_id[u] == target_scc`, OR
/// - `u` is reachable from `target_scc` via `orig_children` AND `u` transitively
///   depends on the cycle (either `needed_names[u]` references a provider name
///   of a cycle-dependent node, or `u` has a dependency child already marked
///   cycle-dependent).
///
/// This terminates cycles with cycle-dependent external providers (`a <-> b`,
/// `a -> c` where `c` peers on `a` and `b` peers on `c`) while keeping
/// cycle-independent providers (e.g. `provider` peering only on `react`)
/// un-normalized so distinct ancestor clones stay isolated.
fn compute_cyclic_scc_normalizable_mask(
    target_scc: usize,
    orig_children: &[Vec<(String, NodeId)>],
    dep_scc_id: &[usize],
    needed_names: &[AHashSet<String>],
    node_canonicals: &[String],
) -> Vec<bool> {
    let n = orig_children.len();
    let mut reachable = vec![false; n];
    let mut cycle_dependent = vec![false; n];
    let mut queue = VecDeque::new();
    for (u, &scc) in dep_scc_id.iter().enumerate() {
        if scc == target_scc {
            reachable[u] = true;
            cycle_dependent[u] = true;
            queue.push_back(u);
        }
    }
    while let Some(u) = queue.pop_front() {
        for &(_, child) in &orig_children[u] {
            let ci = child as usize;
            if ci < n && !reachable[ci] {
                reachable[ci] = true;
                queue.push_back(ci);
            }
        }
    }

    let mut changed = true;
    while changed {
        changed = false;
        let mut dep_provider_names: AHashSet<&str> = AHashSet::new();
        for (u, &is_dep) in cycle_dependent.iter().enumerate() {
            if is_dep && u < node_canonicals.len() && !node_canonicals[u].is_empty() {
                dep_provider_names.insert(node_canonicals[u].as_str());
            }
        }
        for edges in orig_children {
            for (local, child) in edges {
                let ci = *child as usize;
                if ci < n && cycle_dependent[ci] {
                    dep_provider_names.insert(local.as_str());
                }
            }
        }
        for w in 0..n {
            if !reachable[w] || cycle_dependent[w] {
                continue;
            }
            let peers_on_cycle = needed_names[w]
                .iter()
                .any(|name| dep_provider_names.contains(name.as_str()));
            let child_in_cycle = orig_children[w].iter().any(|&(_, ch)| {
                let ci = ch as usize;
                ci < n && cycle_dependent[ci]
            });
            if peers_on_cycle || child_in_cycle {
                cycle_dependent[w] = true;
                changed = true;
            }
        }
    }
    cycle_dependent
}

#[allow(clippy::too_many_arguments)]
fn normalize_ctx_for_dep_scc(
    restricted: &NearestPeerCtx<NodeId>,
    target_scc: usize,
    orig_children: &[Vec<(String, NodeId)>],
    dep_scc_id: &[usize],
    needed_names: &[AHashSet<String>],
    node_canonicals: &[String],
    cyclic_scc_normalizable: &mut AHashMap<usize, Vec<bool>>,
    orig_of_node: &[NodeId],
) -> NearestPeerCtx<NodeId> {
    let normalizable_mask = cyclic_scc_normalizable
        .entry(target_scc)
        .or_insert_with(|| {
            compute_cyclic_scc_normalizable_mask(
                target_scc,
                orig_children,
                dep_scc_id,
                needed_names,
                node_canonicals,
            )
        });
    restricted
        .iter()
        .map(|(name, stack)| {
            let norm_stack: Vec<NodeId> = stack
                .iter()
                .map(|&id| {
                    let orig = orig_of_node.get(id as usize).copied().unwrap_or(id);
                    if normalizable_mask
                        .get(orig as usize)
                        .copied()
                        .unwrap_or(false)
                    {
                        orig
                    } else {
                        id
                    }
                })
                .collect();
            (name.clone(), norm_stack)
        })
        .collect()
}

/// Replace any existing entry in `ctx[local]` whose original node matches
/// `orig_child` with `assigned_child` and promote it to nearest, so nested
/// providers always override a stale outer ancestor clone of the same original
/// node even when `assigned_child == orig_child`.
fn replace_orig_in_nearest_ctx(
    ctx: &mut NearestPeerCtx<NodeId>,
    local: &str,
    orig_child: NodeId,
    assigned_child: NodeId,
    orig_of_node: &[NodeId],
) {
    if let Some((_, stack)) = ctx.iter_mut().find(|(k, _)| k == local) {
        if let Some(pos) = stack
            .iter()
            .position(|&id| orig_of_node.get(id as usize).copied().unwrap_or(id) == orig_child)
        {
            stack.remove(pos);
        }
        stack.insert(0, assigned_child);
    } else {
        ctx.push((local.to_string(), vec![assigned_child]));
        ctx.sort_by(|a, b| a.0.cmp(&b.0));
    }
}

/// Filter a sorted `NearestPeerCtx` to keys present in `needed`. Preserves
/// sorted key order without re-sorting.
fn restrict_nearest_ctx<TId: Copy>(
    ctx: &NearestPeerCtx<TId>,
    needed: &AHashSet<String>,
) -> NearestPeerCtx<TId> {
    ctx.iter()
        .filter(|(name, _)| needed.contains(name))
        .cloned()
        .collect()
}

/// Checks whether any consumer in an importer graph has two reachable ancestor
/// paths that provide different compatible versions for the same peer
/// (including transitively through peer-provider chains), requiring
/// context-split node cloning.
#[allow(clippy::too_many_arguments)]
pub(super) fn graph_has_conflicting_peer_contexts(
    node_count: usize,
    declared_roots: &[(String, usize)],
    root_traversal_seeds: &[usize],
    children_of: impl Fn(usize) -> Vec<(String, usize)>,
    node_canonical: impl Fn(usize) -> String,
    node_version: impl Fn(usize) -> NpmVersion,
    peer_reqs_of: impl Fn(usize) -> Vec<(String, String, NpmRange, bool)>,
    range_matches: impl Fn(&str, &NpmRange, &NpmVersion) -> bool,
) -> bool {
    // Fast skip: find canonicals with >= 2 distinct versions.
    let mut first_ver_by_canonical: AHashMap<String, NpmVersion> = AHashMap::new();
    let mut multi_version: AHashSet<String> = AHashSet::new();
    let canonicals: Vec<String> = (0..node_count).map(&node_canonical).collect();
    let versions: Vec<NpmVersion> = (0..node_count).map(&node_version).collect();
    for idx in 0..node_count {
        match first_ver_by_canonical.get(&canonicals[idx]) {
            None => {
                first_ver_by_canonical.insert(canonicals[idx].clone(), versions[idx].clone());
            }
            Some(prev) if *prev != versions[idx] => {
                multi_version.insert(canonicals[idx].clone());
            }
            Some(_) => {}
        }
    }
    if multi_version.is_empty() {
        return false;
    }

    let mut all_reqs: Vec<Vec<(String, String, NpmRange)>> = vec![Vec::new(); node_count];
    let mut relevant_canonicals: AHashSet<String> = AHashSet::new();
    for (idx, slot) in all_reqs.iter_mut().enumerate() {
        for (peer_name, target_canonical, range, overridden) in peer_reqs_of(idx) {
            if !overridden {
                if multi_version.contains(&target_canonical) {
                    relevant_canonicals.insert(target_canonical.clone());
                }
                slot.push((peer_name, target_canonical, range));
            }
        }
    }
    if relevant_canonicals.is_empty() {
        return false;
    }

    let children_table: Vec<Vec<(String, usize)>> = (0..node_count)
        .map(|idx| {
            let mut ch = children_of(idx);
            ch.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            ch
        })
        .collect();

    // Fixed-point propagate `subtree_has_peer`, `needed_names`, and transitive
    // peer providers whose own peer contexts may diverge.
    let mut subtree_has_peer: Vec<bool> = vec![false; node_count];
    let mut needed_names: Vec<AHashSet<String>> = vec![AHashSet::new(); node_count];
    let mut peer_reqs_by_node: Vec<Vec<(String, String, NpmRange)>> = vec![Vec::new(); node_count];
    for idx in 0..node_count {
        for req in &all_reqs[idx] {
            if relevant_canonicals.contains(&req.1) {
                subtree_has_peer[idx] = true;
                needed_names[idx].insert(req.0.clone());
                peer_reqs_by_node[idx].push(req.clone());
            }
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for u in 0..node_count {
            for &(_, child) in &children_table[u] {
                if child >= node_count || !subtree_has_peer[child] {
                    continue;
                }
                if !subtree_has_peer[u] {
                    subtree_has_peer[u] = true;
                    changed = true;
                }
                let child_needed: Vec<String> = needed_names[child]
                    .iter()
                    .filter(|name| !needed_names[u].contains(*name))
                    .cloned()
                    .collect();
                if !child_needed.is_empty() {
                    needed_names[u].extend(child_needed);
                    changed = true;
                }
            }
        }
        // Any node with `subtree_has_peer` that is itself consumed as a peer
        // can specialize into distinct instances, so its consumers also need
        // context tracking.
        let mut newly_relevant = Vec::new();
        for u in 0..node_count {
            if subtree_has_peer[u] && !relevant_canonicals.contains(&canonicals[u]) {
                let target_can = &canonicals[u];
                if all_reqs
                    .iter()
                    .any(|reqs| reqs.iter().any(|(_, can, _)| can == target_can))
                {
                    newly_relevant.push(target_can.clone());
                }
            }
        }
        if !newly_relevant.is_empty() {
            for can in newly_relevant {
                relevant_canonicals.insert(can);
            }
            for idx in 0..node_count {
                for req in &all_reqs[idx] {
                    if relevant_canonicals.contains(&req.1)
                        && !peer_reqs_by_node[idx].iter().any(|r| r.0 == req.0)
                    {
                        subtree_has_peer[idx] = true;
                        needed_names[idx].insert(req.0.clone());
                        peer_reqs_by_node[idx].push(req.clone());
                        changed = true;
                    }
                }
            }
        }
    }

    let initial_ctx = overlay_nearest_ctx(
        &Vec::new(),
        declared_roots
            .iter()
            .filter(|(_, target)| {
                *target < node_count && relevant_canonicals.contains(&canonicals[*target])
            })
            .map(|(local, target)| (local.clone(), *target)),
    );

    let mut first_bindings: AHashMap<usize, Vec<(String, Option<usize>)>> = AHashMap::new();
    let mut visited: AHashSet<(usize, NearestPeerCtx<usize>)> = AHashSet::new();
    let mut queue: VecDeque<(usize, NearestPeerCtx<usize>)> = VecDeque::new();
    for &target in root_traversal_seeds {
        if target >= node_count || !subtree_has_peer[target] {
            continue;
        }
        let projected = restrict_nearest_ctx(&initial_ctx, &needed_names[target]);
        if visited.insert((target, projected.clone())) {
            queue.push_back((target, projected));
        }
    }

    let mut expansions = 0usize;
    const MAX_EXPANSIONS: usize = 8192;
    while let Some((node, ctx)) = queue.pop_front() {
        expansions += 1;
        if expansions > MAX_EXPANSIONS {
            return true;
        }
        if !peer_reqs_by_node[node].is_empty() {
            let resolved: Vec<(String, Option<usize>)> = peer_reqs_by_node[node]
                .iter()
                .map(|(peer_name, target_canonical, range)| {
                    let chosen = ctx
                        .iter()
                        .find(|(k, _)| k == peer_name)
                        .and_then(|(_, stack)| {
                            stack.iter().copied().find(|&target| {
                                canonicals[target] == *target_canonical
                                    && range_matches(target_canonical, range, &versions[target])
                            })
                        });
                    (peer_name.clone(), chosen)
                })
                .collect();
            match first_bindings.get(&node) {
                None => {
                    first_bindings.insert(node, resolved);
                }
                Some(prev) if *prev != resolved => {
                    return true;
                }
                Some(_) => {}
            }
        }

        if children_table[node].is_empty() {
            continue;
        }
        let self_entry = relevant_canonicals
            .contains(&canonicals[node])
            .then(|| (canonicals[node].clone(), node));
        let child_ctx = overlay_nearest_ctx(
            &ctx,
            self_entry.into_iter().chain(
                children_table[node]
                    .iter()
                    .filter(|(_, target)| {
                        *target < node_count && relevant_canonicals.contains(&canonicals[*target])
                    })
                    .map(|(local, target)| (local.clone(), *target)),
            ),
        );
        for &(_, target) in &children_table[node] {
            if target >= node_count || !subtree_has_peer[target] {
                continue;
            }
            let projected = restrict_nearest_ctx(&child_ctx, &needed_names[target]);
            if visited.insert((target, projected.clone())) {
                queue.push_back((target, projected));
            }
        }
    }
    false
}

/// Post-fixed-point peer-context node splitting.
///
/// Zero-cost skip when running a workspace union graph or when no package both
/// has `>= 2` versions in the resolved graph AND is consumed as a peer. When a
/// shared consumer (or a transitive peer-provider chain) is reached under two
/// or more ancestor contexts that provide different compatible peer targets,
/// clones the consumer with fresh `NodeId`s so each path receives its nearest
/// compatible ancestor's peer binding, then deduplicates identical clones.
pub(super) fn split_peer_context_nodes(
    state: &mut ResolveState,
    cache: &HashMap<CanonicalKey, Arc<CachedPackageInfo>>,
) {
    // Workspace union graphs hold multiple importers simultaneously; never
    // split nodes across importers in the union graph (per-importer projection
    // splits single-importer graphs in place and falls back to isolated
    // resolution only when projection invariants cannot be preserved).
    if state.union_declarations.is_some()
        || state.nodes.len() <= 1
        || state.recorded_peer_requirements.is_empty()
    {
        return;
    }

    // Fast skip: find canonicals with >= 2 distinct platform-compatible versions
    // that are referenced by at least one non-overridden peer requirement.
    let mut multi_version_canonicals: AHashSet<CanonicalKey> = AHashSet::new();
    for (canonical, entries) in &state.resolved {
        if matches!(canonical, CanonicalKey::Root) || entries.len() < 2 {
            continue;
        }
        let mut distinct_versions: AHashSet<&NpmVersion> = AHashSet::new();
        for (ver, id) in entries {
            if state.nodes[*id as usize].self_platform_compatible {
                distinct_versions.insert(ver);
            }
        }
        if distinct_versions.len() >= 2 {
            multi_version_canonicals.insert(canonical.clone());
        }
    }
    if multi_version_canonicals.is_empty() {
        return;
    }

    let mut all_active_reqs: Vec<PeerRequirement> = Vec::new();
    let mut relevant_canonicals: AHashSet<CanonicalKey> = AHashSet::new();
    for req in &state.recorded_peer_requirements {
        if req.consumer == 0
            || req.range_overridden
            || state.removed_peers.contains(&(
                lpm_common::ResolutionNodeId::new(req.consumer),
                req.peer_name.clone(),
            ))
        {
            continue;
        }
        if multi_version_canonicals.contains(&req.canonical) {
            relevant_canonicals.insert(req.canonical.clone());
        }
        all_active_reqs.push(req.clone());
    }
    if relevant_canonicals.is_empty() {
        return;
    }

    let orig_len = state.nodes.len();
    // Snapshot original children (sorted by local name for deterministic
    // traversal regardless of metadata arrival order) and original peer
    // bindings (so clones never inherit another branch's mutated bindings).
    let orig_children: Vec<Vec<(String, NodeId)>> = state
        .nodes
        .iter()
        .map(|n| {
            let mut ch = n.children.clone();
            ch.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            ch
        })
        .collect();
    let orig_peer_bindings: AHashMap<NodeId, AHashMap<String, NodeId>> =
        state.peer_bindings.clone();

    // Fixed-point propagate:
    // 1. `subtree_has_peer[u]`: whether `u` or any descendant consumes a peer
    //    whose target canonical is in `relevant_canonicals`.
    // 2. `needed_names[u]`: peer local names needed in `u`'s subtree (kept even
    //    when `u` has a child of the same name so an incompatible nearer child
    //    never shadows a compatible grandparent).
    // 3. Transitive peer-provider expansion: if node `p` has `subtree_has_peer`
    //    and some consumer peers on `p.canonical`, add `p.canonical` to
    //    `relevant_canonicals` so downstream peer consumers receive the
    //    specialized instance of `p`.
    let mut reqs_by_consumer: AHashMap<NodeId, Vec<PeerRequirement>> = AHashMap::new();
    let mut subtree_has_peer: Vec<bool> = vec![false; orig_len];
    let mut needed_names: Vec<AHashSet<String>> = vec![AHashSet::new(); orig_len];
    for req in &all_active_reqs {
        if relevant_canonicals.contains(&req.canonical) {
            subtree_has_peer[req.consumer as usize] = true;
            needed_names[req.consumer as usize].insert(req.peer_name.clone());
            reqs_by_consumer
                .entry(req.consumer)
                .or_default()
                .push(req.clone());
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for u in (1..orig_len).rev() {
            for &(_, child) in &orig_children[u] {
                let child_idx = child as usize;
                if child_idx >= orig_len || !subtree_has_peer[child_idx] {
                    continue;
                }
                if !subtree_has_peer[u] {
                    subtree_has_peer[u] = true;
                    changed = true;
                }
                let to_add: Vec<String> = needed_names[child_idx]
                    .iter()
                    .filter(|name| !needed_names[u].contains(*name))
                    .cloned()
                    .collect();
                if !to_add.is_empty() {
                    needed_names[u].extend(to_add);
                    changed = true;
                }
            }
        }
        let mut newly_relevant: Vec<CanonicalKey> = Vec::new();
        for (u, &has_peer) in subtree_has_peer.iter().enumerate().take(orig_len).skip(1) {
            if has_peer && !relevant_canonicals.contains(&state.nodes[u].canonical) {
                let can = &state.nodes[u].canonical;
                if all_active_reqs.iter().any(|r| &r.canonical == can) {
                    newly_relevant.push(can.clone());
                }
            }
        }
        if !newly_relevant.is_empty() {
            for can in newly_relevant {
                relevant_canonicals.insert(can);
            }
            for req in &all_active_reqs {
                if relevant_canonicals.contains(&req.canonical) {
                    let entry = reqs_by_consumer.entry(req.consumer).or_default();
                    if !entry.iter().any(|existing| {
                        existing.peer_name == req.peer_name
                            && existing.canonical == req.canonical
                            && existing.from_local_override == req.from_local_override
                    }) {
                        entry.push(req.clone());
                        subtree_has_peer[req.consumer as usize] = true;
                        needed_names[req.consumer as usize].insert(req.peer_name.clone());
                        changed = true;
                    }
                }
            }
        }
    }

    // Build root's initial context from declared root children only (sorted).
    let declared = super::peer::declared_roots(state);
    let mut declared_sorted: Vec<(String, NodeId)> = declared
        .iter()
        .filter(|(_, root)| {
            relevant_canonicals.contains(&state.nodes[root.node as usize].canonical)
        })
        .map(|(local, root)| (local.clone(), root.node))
        .collect();
    declared_sorted.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let root_ctx = overlay_nearest_ctx(&Vec::new(), declared_sorted);

    type PeerContextKey = (NodeId, NearestPeerCtx<NodeId>);
    type SccContextKey = (Vec<NodeId>, NearestPeerCtx<NodeId>);
    let mut memo: AHashMap<PeerContextKey, NodeId> = AHashMap::new();
    let mut scc_memo: AHashMap<SccContextKey, Vec<NodeId>> = AHashMap::new();
    let mut orig_claimed: Vec<bool> = vec![false; orig_len];
    let mut orig_of_node: Vec<NodeId> = (0..orig_len as NodeId).collect();
    let (dep_scc_id, in_dep_cycle) = compute_dep_sccs(&orig_children);
    let mut cyclic_scc_normalizable: AHashMap<usize, Vec<bool>> = AHashMap::new();
    let orig_canonicals: Vec<String> = if in_dep_cycle.iter().any(|&c| c) {
        (0..orig_len)
            .map(|u| {
                if u == 0 {
                    String::new()
                } else {
                    state.nodes[u].canonical.as_canonical_cow().into_owned()
                }
            })
            .collect()
    } else {
        Vec::new()
    };
    let mut clones_created = 0usize;
    let mut hit_clone_cap = false;
    const MAX_CLONES: usize = 4096;

    fn req_matches_node(
        state: &ResolveState,
        cache: &HashMap<CanonicalKey, Arc<CachedPackageInfo>>,
        req: &PeerRequirement,
        target_id: NodeId,
    ) -> bool {
        let target_node = &state.nodes[target_id as usize];
        let info = cache.get(&req.canonical).map(|arc| {
            if req.from_local_override {
                arc.local_override_info().unwrap_or(arc.as_ref())
            } else {
                arc.as_ref()
            }
        });
        target_node.canonical == req.canonical
            && state.local_override_nodes.contains(&target_id) == req.from_local_override
            && target_node.self_platform_compatible
            && info.map_or_else(
                || req.range.satisfies(&target_node.version),
                |info| info.range_satisfies(&req.range, &target_node.version),
            )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_node_peer_bindings(
        orig_u: NodeId,
        assigned_id: NodeId,
        restricted: &NearestPeerCtx<NodeId>,
        reqs_by_consumer: &AHashMap<NodeId, Vec<PeerRequirement>>,
        declared: &AHashMap<String, super::peer::DeclaredRoot>,
        orig_peer_bindings: &AHashMap<NodeId, AHashMap<String, NodeId>>,
        cache: &HashMap<CanonicalKey, Arc<CachedPackageInfo>>,
        state: &mut ResolveState,
    ) {
        let Some(reqs) = reqs_by_consumer.get(&orig_u) else {
            return;
        };
        for req in reqs {
            // 1. Nearest compatible ancestor candidate in this branch's context.
            let ctx_stack = restricted
                .iter()
                .find(|(k, _)| k == &req.peer_name)
                .map(|(_, stack)| stack.as_slice());
            if let Some(target_id) = ctx_stack.and_then(|stack| {
                stack
                    .iter()
                    .copied()
                    .find(|&tid| req_matches_node(state, cache, req, tid))
            }) {
                state.record_exact_peer_binding(assigned_id, req.peer_name.clone(), target_id);
                continue;
            }
            // 2. Root itself provides the peer (yields to a nearer compatible ancestor).
            if super::peer::root_self_provides_peer(state, req) {
                if let Some(map) = state.peer_bindings.get_mut(&assigned_id) {
                    map.remove(&req.peer_name);
                }
                continue;
            }
            // 3. Compatible declared root provider.
            let decl_target = super::peer::declared_provider(state, declared, req);
            if let Some(decl_id) = decl_target
                && req_matches_node(state, cache, req, decl_id)
            {
                state.record_exact_peer_binding(assigned_id, req.peer_name.clone(), decl_id);
                continue;
            }
            // 3. Compatible platform-valid ambient provider.
            let amb_target = state
                .ambient_peer_providers
                .get(&(req.canonical.clone(), req.from_local_override))
                .and_then(|(_, maybe_id)| *maybe_id)
                .filter(|&amb_id| state.nodes[amb_id as usize].self_platform_compatible);
            if let Some(amb_id) = amb_target
                && req_matches_node(state, cache, req, amb_id)
            {
                state.record_exact_peer_binding(assigned_id, req.peer_name.clone(), amb_id);
                continue;
            }
            // 4. Compatible original binding (never overwritten by an
            //    out-of-range ambient or declared copy). For optional peers,
            //    only skip when an ancestor on THIS branch explicitly shadowed
            //    the peer name with incompatible version(s).
            let orig_target = orig_peer_bindings
                .get(&orig_u)
                .and_then(|map| map.get(&req.peer_name))
                .copied();
            if let Some(orig_id) = orig_target
                && req_matches_node(state, cache, req, orig_id)
                && !(req.optional && ctx_stack.is_some())
            {
                state.record_exact_peer_binding(assigned_id, req.peer_name.clone(), orig_id);
                continue;
            }
            // 5. Out-of-range fallback matching `peer.rs`: required peers fall
            //    back to declared root -> platform-valid ambient -> original;
            //    optional peers fall back only to non-aliased declared root
            //    when unshadowed, else clear.
            let canonical_name = req.canonical.as_canonical_cow();
            if !req.optional {
                if let Some(decl_id) = decl_target
                    && should_bind_out_of_range_declared_root(
                        req.optional,
                        req.range_overridden,
                        &req.peer_name,
                        &canonical_name,
                    )
                {
                    state.record_exact_peer_binding(assigned_id, req.peer_name.clone(), decl_id);
                } else if let Some(amb_id) = amb_target {
                    state.record_exact_peer_binding(assigned_id, req.peer_name.clone(), amb_id);
                } else if let Some(orig_id) = orig_target {
                    state.record_exact_peer_binding(assigned_id, req.peer_name.clone(), orig_id);
                }
            } else if ctx_stack.is_none()
                && let Some(decl_id) = decl_target
                && should_bind_out_of_range_declared_root(
                    req.optional,
                    req.range_overridden,
                    &req.peer_name,
                    &canonical_name,
                )
            {
                state.record_exact_peer_binding(assigned_id, req.peer_name.clone(), decl_id);
            } else if let Some(map) = state.peer_bindings.get_mut(&assigned_id) {
                map.remove(&req.peer_name);
            }
        }
    }

    /// Order a node's child slots into provider-first topological SCCs using
    /// iterative Tarjan's algorithm (providers before sibling consumers;
    /// mutually peering siblings grouped in one SCC).
    fn order_sibling_sccs(
        edges: &[(String, NodeId)],
        is_provider: &[bool],
        needed_names: &[AHashSet<String>],
        orig_len: usize,
    ) -> Vec<Vec<usize>> {
        let n = edges.len();
        if n <= 1 {
            return (0..n).map(|i| vec![i]).collect();
        }
        let mut provider_by_local: AHashMap<&str, Vec<usize>> = AHashMap::new();
        for (idx, (local, _)) in edges.iter().enumerate() {
            if is_provider[idx] {
                provider_by_local
                    .entry(local.as_str())
                    .or_default()
                    .push(idx);
            }
        }
        if provider_by_local.is_empty() {
            return (0..n).map(|i| vec![i]).collect();
        }
        // Build dependency adjacency: `i -> j` means child `i` needs provider
        // sibling `j` (so `j` must be specialized before `i`).
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (i, (_, orig_child)) in edges.iter().enumerate() {
            let cid = *orig_child as usize;
            if cid == 0 || cid >= orig_len {
                continue;
            }
            for peer_name in &needed_names[cid] {
                if let Some(targets) = provider_by_local.get(peer_name.as_str()) {
                    for &j in targets {
                        if j != i && !adj[i].contains(&j) {
                            adj[i].push(j);
                        }
                    }
                }
            }
            adj[i].sort_unstable();
        }

        // Iterative Tarjan SCC (emits sink/provider SCCs first).
        let mut index_counter = 0usize;
        let mut indices = vec![usize::MAX; n];
        let mut lowlink = vec![0usize; n];
        let mut on_stack = vec![false; n];
        let mut tarjan_stack: Vec<usize> = Vec::with_capacity(n);
        let mut call_stack: Vec<(usize, usize)> = Vec::new();
        let mut sccs: Vec<Vec<usize>> = Vec::new();

        for start in 0..n {
            if indices[start] != usize::MAX {
                continue;
            }
            indices[start] = index_counter;
            lowlink[start] = index_counter;
            index_counter += 1;
            tarjan_stack.push(start);
            on_stack[start] = true;
            call_stack.push((start, 0));

            while let Some((v, next_edge)) = call_stack.last_mut() {
                let v_val = *v;
                if *next_edge < adj[v_val].len() {
                    let w = adj[v_val][*next_edge];
                    *next_edge += 1;
                    if indices[w] == usize::MAX {
                        indices[w] = index_counter;
                        lowlink[w] = index_counter;
                        index_counter += 1;
                        tarjan_stack.push(w);
                        on_stack[w] = true;
                        call_stack.push((w, 0));
                    } else if on_stack[w] {
                        lowlink[v_val] = lowlink[v_val].min(indices[w]);
                    }
                } else {
                    if lowlink[v_val] == indices[v_val] {
                        let mut scc = Vec::new();
                        while let Some(w) = tarjan_stack.pop() {
                            on_stack[w] = false;
                            scc.push(w);
                            if w == v_val {
                                break;
                            }
                        }
                        scc.sort_unstable();
                        sccs.push(scc);
                    }
                    call_stack.pop();
                    if let Some((parent, _)) = call_stack.last() {
                        lowlink[*parent] = lowlink[*parent].min(lowlink[v_val]);
                    }
                }
            }
        }
        sccs
    }

    #[allow(clippy::too_many_arguments)]
    fn claim_or_clone_node(
        orig_u: NodeId,
        orig_children: &[Vec<(String, NodeId)>],
        orig_peer_bindings: &AHashMap<NodeId, AHashMap<String, NodeId>>,
        state: &mut ResolveState,
        orig_claimed: &mut [bool],
        orig_of_node: &mut Vec<NodeId>,
        clones_created: &mut usize,
        hit_clone_cap: &mut bool,
    ) -> (NodeId, bool) {
        let u_idx = orig_u as usize;
        let assigned_id = if !orig_claimed[u_idx] {
            orig_claimed[u_idx] = true;
            orig_u
        } else if *clones_created < MAX_CLONES {
            *clones_created += 1;
            let new_id = state.nodes.len() as NodeId;
            let template = &state.nodes[u_idx];
            let cloned_node = super::state::ResolvedNodeBuilder {
                canonical: template.canonical.clone(),
                version: template.version.clone(),
                optional: template.optional,
                self_platform_compatible: template.self_platform_compatible,
                host_materializable: template.host_materializable,
                deferred_selected_event: None,
                children: orig_children[u_idx].clone(),
            };
            state.nodes.push(cloned_node);
            orig_of_node.push(orig_u);
            if state.local_override_nodes.contains(&orig_u) {
                state.local_override_nodes.insert(new_id);
            }
            if let Some(existing_bindings) = orig_peer_bindings.get(&orig_u).cloned() {
                state.peer_bindings.insert(new_id, existing_bindings);
            }
            let orig_res = lpm_common::ResolutionNodeId::new(orig_u);
            let new_res = lpm_common::ResolutionNodeId::new(new_id);
            let removed_for_orig: Vec<String> = state
                .removed_peers
                .iter()
                .filter(|(id, _)| *id == orig_res)
                .map(|(_, name)| name.clone())
                .collect();
            for peer_name in removed_for_orig {
                state.removed_peers.insert((new_res, peer_name));
            }
            new_id
        } else {
            *hit_clone_cap = true;
            return (orig_u, false);
        };
        (assigned_id, true)
    }

    #[allow(clippy::too_many_arguments)]
    fn allocate_node_for_context(
        orig_u: NodeId,
        key: PeerContextKey,
        orig_children: &[Vec<(String, NodeId)>],
        orig_peer_bindings: &AHashMap<NodeId, AHashMap<String, NodeId>>,
        state: &mut ResolveState,
        memo: &mut AHashMap<PeerContextKey, NodeId>,
        orig_claimed: &mut [bool],
        orig_of_node: &mut Vec<NodeId>,
        clones_created: &mut usize,
        hit_clone_cap: &mut bool,
    ) -> (NodeId, bool) {
        if let Some(&existing) = memo.get(&key) {
            return (existing, false);
        }
        let (assigned_id, is_new) = claim_or_clone_node(
            orig_u,
            orig_children,
            orig_peer_bindings,
            state,
            orig_claimed,
            orig_of_node,
            clones_created,
            hit_clone_cap,
        );
        if is_new {
            memo.insert(key, assigned_id);
        }
        (assigned_id, is_new)
    }

    // Explicit iterative worklist (zero recursion; safe on arbitrarily deep chains).
    // Each entry is `(orig_u, assigned_id, incoming_ctx)` whose children need
    // specialization and wiring.
    let mut worklist: VecDeque<(NodeId, NodeId, NearestPeerCtx<NodeId>)> = VecDeque::new();
    worklist.push_back((0u32, 0u32, root_ctx));

    while let Some((orig_u, assigned_u, incoming_ctx)) = worklist.pop_front() {
        let u_idx = orig_u as usize;
        let edges = &orig_children[u_idx];
        if edges.is_empty() {
            continue;
        }

        let is_root = orig_u == 0;
        let mut child_ctx = if is_root {
            incoming_ctx
        } else {
            // Include the node itself (under its canonical package name) plus
            // its own relevant children so descendant consumers (e.g.
            // `webpack -> terser-webpack-plugin`) see this exact instance,
            // deduplicating by `orig_id` so dependency cycles never grow the
            // context stack unboundedly.
            let self_canonical = &state.nodes[u_idx].canonical;
            let self_entry = relevant_canonicals.contains(self_canonical).then(|| {
                (
                    self_canonical.as_canonical_cow().into_owned(),
                    assigned_u,
                    true,
                )
            });
            overlay_nearest_ctx_dedup_orig(
                &incoming_ctx,
                self_entry.into_iter().chain(
                    edges
                        .iter()
                        .filter(|(_, child_id)| {
                            relevant_canonicals.contains(&state.nodes[*child_id as usize].canonical)
                        })
                        .map(|(local, child_id)| (local.clone(), *child_id, false)),
                ),
                &orig_of_node,
            )
        };

        let is_provider: Vec<bool> = edges
            .iter()
            .map(|(local, cid)| {
                let canonical_relevant =
                    relevant_canonicals.contains(&state.nodes[*cid as usize].canonical);
                if is_root {
                    declared.contains_key(local) && canonical_relevant
                } else {
                    canonical_relevant
                }
            })
            .collect();

        let sccs = order_sibling_sccs(edges, &is_provider, &needed_names, orig_len);
        let mut resolved_children: Vec<NodeId> = edges.iter().map(|(_, id)| *id).collect();
        let mut newly_allocated: Vec<(NodeId, NodeId)> = Vec::new();

        for scc in sccs {
            if scc.len() == 1 {
                let idx = scc[0];
                let (local, orig_child) = &edges[idx];
                let cid = *orig_child as usize;
                if cid == 0 || cid >= orig_len || !subtree_has_peer[cid] {
                    continue;
                }
                let restricted = restrict_nearest_ctx(&child_ctx, &needed_names[cid]);
                let memo_ctx = if in_dep_cycle[cid] {
                    normalize_ctx_for_dep_scc(
                        &restricted,
                        dep_scc_id[cid],
                        &orig_children,
                        &dep_scc_id,
                        &needed_names,
                        &orig_canonicals,
                        &mut cyclic_scc_normalizable,
                        &orig_of_node,
                    )
                } else {
                    restricted.clone()
                };
                let (assigned_child, is_new) = allocate_node_for_context(
                    *orig_child,
                    (*orig_child, memo_ctx),
                    &orig_children,
                    &orig_peer_bindings,
                    state,
                    &mut memo,
                    &mut orig_claimed,
                    &mut orig_of_node,
                    &mut clones_created,
                    &mut hit_clone_cap,
                );
                if is_new {
                    apply_node_peer_bindings(
                        *orig_child,
                        assigned_child,
                        &restricted,
                        &reqs_by_consumer,
                        &declared,
                        &orig_peer_bindings,
                        cache,
                        state,
                    );
                    newly_allocated.push((*orig_child, assigned_child));
                }
                resolved_children[idx] = assigned_child;
                if is_provider[idx] {
                    replace_orig_in_nearest_ctx(
                        &mut child_ctx,
                        local,
                        *orig_child,
                        assigned_child,
                        &orig_of_node,
                    );
                }
            } else {
                // Mutually peering sibling cycle: key the entire SCC cohort
                // together by the union of external `needed_names` across all
                // SCC members in a dedicated `scc_memo`, so asymmetric cycles
                // (`a` peers on `react + b`, `b` peers only on `a`) split
                // consistently and never collide with single-node memo entries.
                let active_scc: Vec<usize> = scc
                    .into_iter()
                    .filter(|&idx| {
                        let cid = edges[idx].1 as usize;
                        cid > 0 && cid < orig_len && subtree_has_peer[cid]
                    })
                    .collect();
                if active_scc.is_empty() {
                    continue;
                }
                let mut scc_needed: AHashSet<String> = AHashSet::new();
                let mut scc_orig_ids: Vec<NodeId> = Vec::with_capacity(active_scc.len());
                for &idx in &active_scc {
                    let orig_child = edges[idx].1;
                    scc_orig_ids.push(orig_child);
                    for name in &needed_names[orig_child as usize] {
                        scc_needed.insert(name.clone());
                    }
                }
                let mut scc_ctx = restrict_nearest_ctx(&child_ctx, &scc_needed);
                for &orig_child in &scc_orig_ids {
                    let cid = orig_child as usize;
                    if in_dep_cycle[cid] {
                        scc_ctx = normalize_ctx_for_dep_scc(
                            &scc_ctx,
                            dep_scc_id[cid],
                            &orig_children,
                            &dep_scc_id,
                            &needed_names,
                            &orig_canonicals,
                            &mut cyclic_scc_normalizable,
                            &orig_of_node,
                        );
                    }
                }
                let scc_key: SccContextKey = (scc_orig_ids, scc_ctx);
                if let Some(cached_ids) = scc_memo.get(&scc_key).cloned() {
                    for (&idx, assigned_child) in active_scc.iter().zip(cached_ids) {
                        let (local, orig_child) = &edges[idx];
                        resolved_children[idx] = assigned_child;
                        if is_provider[idx] {
                            replace_orig_in_nearest_ctx(
                                &mut child_ctx,
                                local,
                                *orig_child,
                                assigned_child,
                                &orig_of_node,
                            );
                        }
                    }
                    continue;
                }

                let mut assigned_ids: Vec<NodeId> = Vec::with_capacity(active_scc.len());
                let mut scc_new: Vec<(NodeId, NodeId)> = Vec::new();
                for &idx in &active_scc {
                    let (local, orig_child) = &edges[idx];
                    let (assigned_child, is_new) = claim_or_clone_node(
                        *orig_child,
                        &orig_children,
                        &orig_peer_bindings,
                        state,
                        &mut orig_claimed,
                        &mut orig_of_node,
                        &mut clones_created,
                        &mut hit_clone_cap,
                    );
                    assigned_ids.push(assigned_child);
                    resolved_children[idx] = assigned_child;
                    if is_provider[idx] {
                        replace_orig_in_nearest_ctx(
                            &mut child_ctx,
                            local,
                            *orig_child,
                            assigned_child,
                            &orig_of_node,
                        );
                    }
                    if is_new {
                        scc_new.push((*orig_child, assigned_child));
                    }
                }
                if scc_new.len() == active_scc.len() {
                    scc_memo.insert(scc_key, assigned_ids);
                }
                for (orig_child, assigned_child) in scc_new {
                    let full_restricted =
                        restrict_nearest_ctx(&child_ctx, &needed_names[orig_child as usize]);
                    apply_node_peer_bindings(
                        orig_child,
                        assigned_child,
                        &full_restricted,
                        &reqs_by_consumer,
                        &declared,
                        &orig_peer_bindings,
                        cache,
                        state,
                    );
                    newly_allocated.push((orig_child, assigned_child));
                }
            }
        }

        let mut new_children = Vec::with_capacity(edges.len());
        for ((local, orig_child), new_child) in edges.iter().zip(resolved_children) {
            if new_child != *orig_child && state.optional_edges.contains(&(orig_u, *orig_child)) {
                state.optional_edges.insert((assigned_u, new_child));
            }
            new_children.push((local.clone(), new_child));
        }
        state.nodes[assigned_u as usize].children = new_children;

        for (orig_child, assigned_child) in newly_allocated {
            if !orig_children[orig_child as usize].is_empty() {
                worklist.push_back((orig_child, assigned_child, child_ctx.clone()));
            }
        }
    }

    if hit_clone_cap {
        tracing::warn!(
            "peer context splitting reached the {} clone cap; some shared consumers may retain non-specialized peer bindings",
            MAX_CLONES
        );
        state.peer_conflicts.push(PeerConflictReport {
            canonical: "<peer-context-clone-cap>".to_string(),
            chosen_version: MAX_CLONES.to_string(),
            unsatisfied_consumers: vec![(
                "<graph>".to_string(),
                format!("peer context splitting exceeded {MAX_CLONES} clones"),
            )],
        });
    }

    if clones_created > 0 {
        deduplicate_and_compact_clones(state);
    }
}

/// Deduplicates cloned nodes via Moore bisimulation partition refinement so
/// identical acyclic, diamond, and cyclic subgraphs collapse to a single copy,
/// then compacts all unreachable nodes out of `state.nodes`.
fn deduplicate_and_compact_clones(state: &mut ResolveState) {
    type BaseKey = (
        CanonicalKey,
        NpmVersion,
        bool,
        bool,
        bool,
        bool,
        Vec<String>,
    );

    let node_count = state.nodes.len();
    if node_count <= 1 {
        return;
    }

    // Group removed peers per node in a single linear pass.
    let mut removed_by_node: Vec<Vec<String>> = vec![Vec::new(); node_count];
    for (rid, peer) in &state.removed_peers {
        let idx = rid.get() as usize;
        if idx < node_count {
            removed_by_node[idx].push(peer.clone());
        }
    }
    for removed in &mut removed_by_node {
        removed.sort();
        removed.dedup();
    }

    // Initial partition: root `0` gets singleton class `0`; all other nodes
    // are grouped by intrinsic package identity & flags.
    let mut class: Vec<u32> = vec![0; node_count];
    let mut base_classes: AHashMap<BaseKey, u32> = AHashMap::with_capacity(node_count);
    let mut num_classes = 1u32;
    for id in 1..node_count {
        let nid = id as NodeId;
        let n = &state.nodes[id];
        let key: BaseKey = (
            n.canonical.clone(),
            n.version.clone(),
            n.optional,
            n.self_platform_compatible,
            n.host_materializable,
            state.local_override_nodes.contains(&nid),
            std::mem::take(&mut removed_by_node[id]),
        );
        let c = *base_classes.entry(key).or_insert_with(|| {
            let next = num_classes;
            num_classes += 1;
            next
        });
        class[id] = c;
    }

    type RefineKey<'a> = (u32, Vec<(&'a str, u32)>, Vec<(&'a str, u32)>);

    // Refine partition until equivalence class count stabilizes (exact
    // coarsest bisimulation over `(children, peer_bindings)`).
    loop {
        let mut next_class: Vec<u32> = vec![0; node_count];
        let mut refine_map: AHashMap<RefineKey<'_>, u32> = AHashMap::with_capacity(node_count);
        let mut next_num_classes = 1u32;
        for id in 1..node_count {
            let nid = id as NodeId;
            let mut child_sig: Vec<(&str, u32)> = state.nodes[id]
                .children
                .iter()
                .map(|(local, child)| (local.as_str(), class[*child as usize]))
                .collect();
            child_sig.sort_unstable();
            let mut peer_sig: Vec<(&str, u32)> = state
                .peer_bindings
                .get(&nid)
                .map(|m| {
                    m.iter()
                        .map(|(local, target)| (local.as_str(), class[*target as usize]))
                        .collect()
                })
                .unwrap_or_default();
            peer_sig.sort_unstable();
            let key = (class[id], child_sig, peer_sig);
            let c = *refine_map.entry(key).or_insert_with(|| {
                let next = next_num_classes;
                next_num_classes += 1;
                next
            });
            next_class[id] = c;
        }
        let changed = next_num_classes != num_classes;
        class = next_class;
        num_classes = next_num_classes;
        if !changed {
            break;
        }
    }

    // Remap every equivalence class to its lowest surviving NodeId.
    let mut class_rep: Vec<NodeId> = vec![NodeId::MAX; num_classes as usize];
    let mut remap: Vec<NodeId> = (0..node_count as NodeId).collect();
    let mut any_merged = false;
    for id in 0..node_count {
        let c = class[id] as usize;
        if class_rep[c] == NodeId::MAX {
            class_rep[c] = id as NodeId;
        } else {
            remap[id] = class_rep[c];
            any_merged = true;
        }
    }
    if any_merged {
        for node in &mut state.nodes {
            for (_, child) in &mut node.children {
                *child = remap[*child as usize];
            }
        }
        for bindings in state.peer_bindings.values_mut() {
            for target in bindings.values_mut() {
                *target = remap[*target as usize];
            }
        }
        let old_optional = std::mem::take(&mut state.optional_edges);
        state.optional_edges = old_optional
            .into_iter()
            .map(|(p, c)| (remap[p as usize], remap[c as usize]))
            .collect();
    }

    // Reachability from root `0` across children + peer bindings. Keep ONLY
    // root `0` and nodes actually reachable from `0`, so unreachable originals
    // or superseded clones never survive to fail lockfile graph validation.
    let node_count = state.nodes.len();
    let mut keep = vec![false; node_count];
    if node_count > 0 {
        keep[0] = true;
    }
    let mut queue = VecDeque::new();
    queue.push_back(0u32);
    let mut visited = vec![false; node_count];
    visited[0] = true;
    while let Some(u) = queue.pop_front() {
        for &(_, child) in &state.nodes[u as usize].children {
            let ci = child as usize;
            if ci < node_count {
                keep[ci] = true;
                if !visited[ci] {
                    visited[ci] = true;
                    queue.push_back(child);
                }
            }
        }
        if let Some(peers) = state.peer_bindings.get(&u) {
            for &target in peers.values() {
                let ti = target as usize;
                if ti < node_count {
                    keep[ti] = true;
                    if !visited[ti] {
                        visited[ti] = true;
                        queue.push_back(target);
                    }
                }
            }
        }
    }

    if keep.iter().all(|&k| k) {
        return;
    }

    let mut new_id_of: Vec<Option<NodeId>> = vec![None; node_count];
    let mut old_nodes = std::mem::take(&mut state.nodes);
    let mut next_id = 0u32;
    for (old_idx, node) in old_nodes.drain(..).enumerate() {
        if keep[old_idx] {
            new_id_of[old_idx] = Some(next_id);
            state.nodes.push(node);
            next_id += 1;
        }
    }
    let map_id = |id: NodeId| -> Option<NodeId> { new_id_of.get(id as usize).copied().flatten() };

    for node in &mut state.nodes {
        node.children.retain_mut(|(_, child)| {
            if let Some(mapped) = map_id(*child) {
                *child = mapped;
                true
            } else {
                false
            }
        });
    }
    let old_peer_bindings = std::mem::take(&mut state.peer_bindings);
    for (consumer, bindings) in old_peer_bindings {
        if let Some(new_consumer) = map_id(consumer) {
            let mut new_map = AHashMap::with_capacity(bindings.len());
            for (k, target) in bindings {
                if let Some(new_target) = map_id(target) {
                    new_map.insert(k, new_target);
                }
            }
            if !new_map.is_empty() {
                state.peer_bindings.insert(new_consumer, new_map);
            }
        }
    }
    let old_local = std::mem::take(&mut state.local_override_nodes);
    state.local_override_nodes = old_local.into_iter().filter_map(map_id).collect();
    let old_removed = std::mem::take(&mut state.removed_peers);
    state.removed_peers = old_removed
        .into_iter()
        .filter_map(|(rid, peer)| {
            map_id(rid.get()).map(|mapped| (lpm_common::ResolutionNodeId::new(mapped), peer))
        })
        .collect();
    let old_optional = std::mem::take(&mut state.optional_edges);
    state.optional_edges = old_optional
        .into_iter()
        .filter_map(|(p, c)| Some((map_id(p)?, map_id(c)?)))
        .collect();
}
