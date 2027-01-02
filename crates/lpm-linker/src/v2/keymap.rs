use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;

use sha2::{Digest, Sha256};

use lpm_common::{LpmError, PackageInstanceId};
use lpm_store::v2::{GraphKey, LinkerModeTag, PlatformTuple};

use super::V2Target;
use crate::LinkDependency;

/// Per-install lookup table from exact package-instance identity to the
/// derived `GraphKey`.
///
/// Built once during [`link_v2_prepare`], stored on [`LinkPlanV2`],
/// consulted by every [`link_v2_one`] / [`link_v2_finalize`] call.
/// Public so callers can hold a reference across spawn boundaries
/// without reaching into linker private API.
#[derive(Default)]
pub struct KeyMap {
    by_instance: HashMap<PackageInstanceId, Arc<GraphKey>>,
}

#[derive(Clone, Eq, Hash, PartialEq)]
enum EncodedSource<'a> {
    Parsed { alg: u8, len: u8, hash: [u8; 64] },
    Raw(&'a str),
}

impl<'a> EncodedSource<'a> {
    fn from_sri(source_sri: &'a str) -> Self {
        let mut hash = [0u8; 64];
        match lpm_common::integrity::Integrity::decode_into(source_sri, &mut hash) {
            Some((algorithm, len)) => {
                let alg = match algorithm {
                    lpm_common::integrity::HashAlgorithm::Sha1 => 1,
                    lpm_common::integrity::HashAlgorithm::Sha256 => 2,
                    lpm_common::integrity::HashAlgorithm::Sha512 => 3,
                    lpm_common::integrity::HashAlgorithm::Sha384 => 4,
                };
                Self::Parsed {
                    alg,
                    len: len as u8,
                    hash,
                }
            }
            None => Self::Raw(source_sri),
        }
    }

    fn hash_into(&self, hasher: &mut Sha256) {
        match self {
            Self::Parsed { alg, len, hash } => {
                hasher.update([1, *alg]);
                hasher.update(&hash[..usize::from(*len)]);
            }
            Self::Raw(raw) => {
                hasher.update([0]);
                hasher.update((raw.len() as u64).to_le_bytes());
                hasher.update(raw.as_bytes());
            }
        }
    }
}

#[derive(Clone, Eq, Hash, PartialEq)]
struct LeafDigestKey {
    name: String,
    version: String,
    source_sri: String,
    project_scope: Option<Arc<str>>,
    runtime_abi: Option<Arc<str>>,
    wrapper_id: Option<String>,
    patch_fingerprint: Option<String>,
    platform: PlatformTuple,
    linker_tag: LinkerModeTag,
}

impl LeafDigestKey {
    fn from_target(
        target: &V2Target,
        platform: &PlatformTuple,
        linker_tag: LinkerModeTag,
    ) -> Option<Self> {
        let lt = &target.target;
        if !(lt.dependencies.is_empty()
            && lt.aliases.is_empty()
            && lt.peers.is_empty()
            && target.dependency_targets.is_empty()
            && target.peer_targets.is_empty())
        {
            return None;
        }
        Some(Self {
            name: lt.name.clone(),
            version: lt.version.clone(),
            source_sri: target.source_sri.clone(),
            project_scope: target.project_scope.clone(),
            runtime_abi: target.runtime_abi.clone(),
            wrapper_id: lt.wrapper_id.clone(),
            patch_fingerprint: lt.patch_fingerprint.clone(),
            platform: platform.clone(),
            linker_tag,
        })
    }
}

#[derive(Default)]
struct CachedKeys {
    by_digest: HashMap<[u8; 32], Arc<GraphKey>>,
    leaf_digests: HashMap<LeafDigestKey, [u8; 32]>,
}

#[derive(Default)]
pub struct GraphKeyCache {
    entries: Mutex<CachedKeys>,
}

impl GraphKeyCache {
    fn derive_many(
        &self,
        targets: &[Arc<V2Target>],
        platform: &PlatformTuple,
        linker_tag: LinkerModeTag,
    ) -> Vec<Arc<GraphKey>> {
        let mut leaf_keys: Vec<Option<LeafDigestKey>> = Vec::with_capacity(targets.len());
        let mut precomputed_leaves: Vec<Option<[u8; 32]>> = vec![None; targets.len()];
        let mut any_leaf = false;
        for target in targets {
            let key = LeafDigestKey::from_target(target, platform, linker_tag);
            any_leaf |= key.is_some();
            leaf_keys.push(key);
        }
        if any_leaf {
            let entries = self.lock();
            if !entries.leaf_digests.is_empty() {
                for (index, key_opt) in leaf_keys.iter().enumerate() {
                    if let Some(key) = key_opt
                        && let Some(&digest) = entries.leaf_digests.get(key)
                    {
                        precomputed_leaves[index] = Some(digest);
                    }
                }
            }
        }

        let mut borrowed_deps_scratch: Vec<(&str, &str)> = Vec::new();
        let mut own_digests: Vec<[u8; 32]> = Vec::with_capacity(targets.len());
        let mut encoded_sources: Vec<EncodedSource<'_>> = Vec::with_capacity(targets.len());
        for (index, target) in targets.iter().enumerate() {
            if precomputed_leaves[index].is_some() {
                own_digests.push([0u8; 32]);
                encoded_sources.push(EncodedSource::Raw(""));
            } else {
                own_digests.push(own_digest_with_scratch(
                    target,
                    platform,
                    linker_tag,
                    &mut borrowed_deps_scratch,
                ));
                encoded_sources.push(EncodedSource::from_sri(&target.source_sri));
            }
        }

        // Workspace members derive their keys at once, so the walk over the
        // graph stays outside the lock.
        let digests = linked_digests_with_sources_and_precomputed(
            targets,
            &own_digests,
            &encoded_sources,
            &precomputed_leaves,
        );
        let mut entries = self.lock();
        if entries.by_digest.is_empty() {
            entries.by_digest.reserve(targets.len());
        }
        for ((leaf_key, precomputed), &digest) in leaf_keys
            .into_iter()
            .zip(precomputed_leaves.iter())
            .zip(digests.iter())
        {
            if precomputed.is_none()
                && let Some(key) = leaf_key
            {
                entries.leaf_digests.insert(key, digest);
            }
        }
        targets
            .iter()
            .zip(digests)
            .map(|(target, digest)| {
                Arc::clone(
                    entries
                        .by_digest
                        .entry(digest)
                        .or_insert_with(|| graph_key(target, digest)),
                )
            })
            .collect()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CachedKeys> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().by_digest.len()
    }
}

fn own_digest_with_scratch<'a>(
    target: &'a V2Target,
    platform: &PlatformTuple,
    linker_tag: LinkerModeTag,
    scratch: &mut Vec<(&'a str, &'a str)>,
) -> [u8; 32] {
    let link_target = &target.target;
    scratch.clear();
    scratch.reserve(link_target.dependencies.len());
    scratch.extend(
        link_target
            .dependencies
            .iter()
            .map(|dep| (dep.local.as_str(), dep.graph_key_value())),
    );
    let empty_targets = HashMap::new();
    // V2 link directories only materialize the package's files and sibling
    // dependency/peer symlinks, never project root symlinks. Exact dependency
    // and peer target identities are folded structurally by slot and target
    // GraphKey digest inside `closure_digest`, so content-identical link trees
    // across workspace targets share one store entry.
    let mut own = GraphKey::own_digest_raw_borrowed(
        &link_target.name,
        &link_target.version,
        platform,
        linker_tag,
        scratch,
        &empty_targets,
        &link_target.aliases,
        &link_target.peers,
        &empty_targets,
        None,
        link_target.wrapper_id.as_deref(),
        link_target.patch_fingerprint.as_deref(),
    );
    if let Some(abi) = target.runtime_abi.as_deref() {
        own = GraphKey::runtime_abi_digest(&own, abi);
    }
    match target.project_scope.as_deref() {
        Some(scope) => GraphKey::project_digest(&own, scope),
        None => own,
    }
}

fn graph_key(target: &V2Target, digest: [u8; 32]) -> Arc<GraphKey> {
    let key = GraphKey::from_recorded(
        target.target.name.as_str(),
        target.target.version.as_str(),
        digest,
    );
    Arc::new(if target.project_scope.is_some() {
        key.into_unshared()
    } else {
        key
    })
}

/// The digest of each target's key, given the digest of each target's own
/// inputs.
///
/// A link entry holds the package's files and links to its dependencies'
/// and peers' entries, so what a package's own code can load is fixed by its
/// source and by the keys of those entries. A target's key therefore covers
/// its source and the key of every target it links to, and through those
/// keys everything it reaches.
///
/// Targets on a dependency cycle reach each other, so no member's key can
/// come first. They take one digest over all of them: each member's own
/// digest and source, and the keys of the targets the cycle links to outside
/// itself. A target on no cycle leaves its instance id out, which lets two
/// instances of the same materialization keep one entry.
fn linked_digests(targets: &[Arc<V2Target>], own_digests: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let encoded_sources: Vec<EncodedSource<'_>> = targets
        .iter()
        .map(|target| EncodedSource::from_sri(&target.source_sri))
        .collect();
    linked_digests_with_sources(targets, own_digests, &encoded_sources)
}

fn linked_digests_with_sources(
    targets: &[Arc<V2Target>],
    own_digests: &[[u8; 32]],
    encoded_sources: &[EncodedSource<'_>],
) -> Vec<[u8; 32]> {
    linked_digests_with_sources_and_precomputed(targets, own_digests, encoded_sources, &[])
}

fn linked_digests_with_sources_and_precomputed(
    targets: &[Arc<V2Target>],
    own_digests: &[[u8; 32]],
    encoded_sources: &[EncodedSource<'_>],
    precomputed_leaves: &[Option<[u8; 32]>],
) -> Vec<[u8; 32]> {
    const UNSEEN: usize = usize::MAX;

    let mut discovered = vec![UNSEEN; targets.len()];
    let mut lowest = vec![UNSEEN; targets.len()];
    let mut completed = vec![false; targets.len()];
    let mut digests = vec![[0; 32]; targets.len()];

    // Complete leaf packages (no outgoing dependency or peer links) up front
    // so they never enter Tarjan's stack or adjacency lists.
    let mut remaining_non_leaves = 0usize;
    for index in 0..targets.len() {
        if let Some(Some(digest)) = precomputed_leaves.get(index) {
            discovered[index] = 0;
            completed[index] = true;
            digests[index] = *digest;
        } else if targets[index].dependency_targets.is_empty()
            && targets[index].peer_targets.is_empty()
        {
            let mut hasher = Sha256::new();
            hasher.update(b"lpm-link-closure-v2\0");
            hasher.update([0]);
            encoded_sources[index].hash_into(&mut hasher);
            let closure: [u8; 32] = hasher.finalize().into();
            let digest = GraphKey::linked_digest(&own_digests[index], &closure);
            discovered[index] = 0;
            completed[index] = true;
            digests[index] = digest;
        } else {
            remaining_non_leaves += 1;
        }
    }
    if remaining_non_leaves == 0 {
        return digests;
    }

    let by_instance: HashMap<_, _> = targets
        .iter()
        .enumerate()
        .map(|(index, target)| (target.instance_id, index))
        .collect();
    let linked: Vec<Vec<usize>> = targets
        .iter()
        .enumerate()
        .map(|(index, target)| {
            if completed[index] {
                return Vec::new();
            }
            let mut linked: Vec<usize> = target
                .dependency_targets
                .values()
                .chain(target.peer_targets.values())
                .filter_map(|instance_id| by_instance.get(instance_id).copied())
                .filter(|&other| other != index && !completed[other])
                .collect();
            linked.sort_unstable();
            linked.dedup();
            linked
        })
        .collect();

    // Tarjan's algorithm, with its own stack so a deep graph can't exhaust
    // the thread's. It completes a cycle only after everything the cycle
    // reaches, so each key is ready when a dependent needs it.
    let mut open = Vec::new();
    let mut visiting: Vec<(usize, usize)> = Vec::new();
    let mut edges_scratch: Vec<(u8, &str, [u8; 32])> = Vec::new();
    let mut next = 1;
    for root in 0..targets.len() {
        if discovered[root] != UNSEEN {
            continue;
        }
        visiting.push((root, 0));
        while let Some(&(index, position)) = visiting.last() {
            if position == 0 {
                discovered[index] = next;
                lowest[index] = next;
                next += 1;
                open.push(index);
            }
            if let Some(&other) = linked[index].get(position) {
                visiting
                    .last_mut()
                    .expect("the frame read above is still on the stack")
                    .1 += 1;
                if discovered[other] == UNSEEN {
                    visiting.push((other, 0));
                } else if !completed[other] {
                    lowest[index] = lowest[index].min(discovered[other]);
                }
                continue;
            }
            visiting.pop();
            if let Some(&(parent, _)) = visiting.last() {
                lowest[parent] = lowest[parent].min(lowest[index]);
            }
            if lowest[index] != discovered[index] {
                continue;
            }
            let start = open
                .iter()
                .rposition(|&member| member == index)
                .expect("a target stays open until its cycle completes");
            let members = open.split_off(start);
            if let [member] = members.as_slice() {
                let closure = singleton_closure_digest(
                    targets,
                    &by_instance,
                    *member,
                    &completed,
                    encoded_sources,
                    &digests,
                    &mut edges_scratch,
                );
                completed[*member] = true;
                digests[*member] = GraphKey::linked_digest(&own_digests[*member], &closure);
            } else {
                write_scc_digests(
                    targets,
                    &by_instance,
                    &members,
                    &completed,
                    own_digests,
                    encoded_sources,
                    &mut digests,
                    &mut edges_scratch,
                );
                for member in members {
                    completed[member] = true;
                }
            }
        }
    }
    digests
}

/// The closure digest of one target on no cycle.
#[allow(clippy::too_many_arguments)]
fn singleton_closure_digest<'a>(
    targets: &'a [Arc<V2Target>],
    by_instance: &HashMap<PackageInstanceId, usize>,
    member: usize,
    completed: &[bool],
    encoded_sources: &[EncodedSource],
    digests: &[[u8; 32]],
    edges: &mut Vec<(u8, &'a str, [u8; 32])>,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"lpm-link-closure-v2\0");
    hasher.update([0]);
    let target = &targets[member];
    encoded_sources[member].hash_into(&mut hasher);
    edges.clear();
    edges.reserve(target.dependency_targets.len() + target.peer_targets.len());
    for (edge_kind, map) in [
        (0u8, &target.dependency_targets),
        (1u8, &target.peer_targets),
    ] {
        for (slot, instance_id) in map {
            match by_instance.get(instance_id).copied() {
                Some(other) if other == member => {
                    edges.push((edge_kind + 2, slot.as_str(), [0u8; 32]));
                }
                Some(other) if completed[other] => {
                    edges.push((edge_kind, slot.as_str(), digests[other]));
                }
                _ => {
                    edges.push((edge_kind + 4, slot.as_str(), *instance_id.as_bytes()));
                }
            }
        }
    }
    edges.sort_unstable();
    for &(kind, slot, target_digest) in edges.iter() {
        hasher.update([kind]);
        hasher.update((slot.len() as u64).to_le_bytes());
        hasher.update(slot.as_bytes());
        hasher.update(target_digest);
    }
    hasher.finalize().into()
}

/// Compute canonical, instance-ID-independent digests for every target in a
/// multi-member strongly connected component.
///
/// Each outgoing edge from a package is uniquely identified by `(edge_kind, slot)`,
/// so a deterministic BFS rooted at `member` following sorted `(edge_kind, slot)`
/// intra-SCC edges visits all `m` members in an exact canonical order that depends
/// only on the labeled cycle structure and external closure digests — never on
/// BFS-path-dependent `PackageInstanceId`s. Two workspace members resolving the
/// same cycle therefore share identical `GraphKey`s, while asymmetric instances
/// of the same package inside one cycle remain distinct.
#[allow(clippy::too_many_arguments)]
fn write_scc_digests<'a>(
    targets: &'a [Arc<V2Target>],
    by_instance: &HashMap<PackageInstanceId, usize>,
    members: &[usize],
    completed: &[bool],
    own_digests: &[[u8; 32]],
    encoded_sources: &[EncodedSource],
    digests: &mut [[u8; 32]],
    external_edges: &mut Vec<(u8, &'a str, [u8; 32])>,
) {
    let m = members.len();
    let local_index: HashMap<usize, usize> = members
        .iter()
        .enumerate()
        .map(|(local, &member)| (member, local))
        .collect();
    let mut local_sigs: Vec<[u8; 32]> = Vec::with_capacity(m);
    let mut intra_edges: Vec<Vec<(u8, &'a str, usize)>> = Vec::with_capacity(m);

    for &member in members {
        let target = &targets[member];
        external_edges.clear();
        let mut intra: Vec<(u8, &'a str, usize)> = Vec::new();
        for (edge_kind, map) in [
            (0u8, &target.dependency_targets),
            (1u8, &target.peer_targets),
        ] {
            for (slot, instance_id) in map {
                match by_instance.get(instance_id).copied() {
                    Some(other) if completed[other] => {
                        external_edges.push((edge_kind, slot.as_str(), digests[other]));
                    }
                    Some(other) => {
                        if let Some(&local_other) = local_index.get(&other) {
                            intra.push((edge_kind, slot.as_str(), local_other));
                        } else {
                            external_edges.push((
                                edge_kind + 4,
                                slot.as_str(),
                                *instance_id.as_bytes(),
                            ));
                        }
                    }
                    None => {
                        external_edges.push((
                            edge_kind + 4,
                            slot.as_str(),
                            *instance_id.as_bytes(),
                        ));
                    }
                }
            }
        }
        external_edges.sort_unstable();
        intra.sort_unstable_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));

        let mut node_hasher = Sha256::new();
        node_hasher.update(b"lpm-link-scc-node-v1\0");
        node_hasher.update(own_digests[member]);
        encoded_sources[member].hash_into(&mut node_hasher);
        node_hasher.update((external_edges.len() as u64).to_le_bytes());
        for &(kind, slot, target_digest) in external_edges.iter() {
            node_hasher.update([kind]);
            node_hasher.update((slot.len() as u64).to_le_bytes());
            node_hasher.update(slot.as_bytes());
            node_hasher.update(target_digest);
        }
        local_sigs.push(node_hasher.finalize().into());
        intra_edges.push(intra);
    }

    let mut assigned = vec![usize::MAX; m];
    let mut order = Vec::with_capacity(m);

    // Fast path (`O(V log V + E)`): when any local signature in the SCC is
    // unique (virtually all real npm cycles, even when the global minimum
    // ties), pick the lexicographically smallest *unique* signature as the
    // canonical root, run a single BFS from that root, and derive each
    // member's closure digest from `(component_digest, canonical_bfs_index)`.
    // Fall back to per-member rooted BFS (`O(V (V + E))`) only when every
    // signature in the SCC is duplicated.
    let mut ranked: Vec<([u8; 32], usize)> = local_sigs
        .iter()
        .enumerate()
        .map(|(idx, &sig)| (sig, idx))
        .collect();
    ranked.sort_unstable_by_key(|a| a.0);
    let mut unique_root: Option<usize> = None;
    let mut i = 0usize;
    while i < ranked.len() {
        let sig = ranked[i].0;
        let mut j = i + 1;
        while j < ranked.len() && ranked[j].0 == sig {
            j += 1;
        }
        if j - i == 1 {
            unique_root = Some(ranked[i].1);
            break;
        }
        i = j;
    }

    let hash_rooted_bfs =
        |start_local: usize, assigned: &mut [usize], order: &mut Vec<usize>, tag: u8| -> [u8; 32] {
            assigned.fill(usize::MAX);
            order.clear();
            assigned[start_local] = 0;
            order.push(start_local);

            let mut hasher = Sha256::new();
            hasher.update(b"lpm-link-closure-v3\0");
            hasher.update([tag]);
            hasher.update((m as u64).to_le_bytes());

            let mut q = 0usize;
            while q < order.len() {
                let u = order[q];
                q += 1;
                hasher.update(local_sigs[u]);
                hasher.update((intra_edges[u].len() as u64).to_le_bytes());
                for &(kind, slot, v) in &intra_edges[u] {
                    if assigned[v] == usize::MAX {
                        assigned[v] = order.len();
                        order.push(v);
                    }
                    hasher.update([kind]);
                    hasher.update((slot.len() as u64).to_le_bytes());
                    hasher.update(slot.as_bytes());
                    hasher.update((assigned[v] as u64).to_le_bytes());
                }
            }
            hasher.finalize().into()
        };

    if let Some(root) = unique_root {
        let component_digest = hash_rooted_bfs(root, &mut assigned, &mut order, 2);
        for (local, &member) in members.iter().enumerate() {
            let mut member_hasher = Sha256::new();
            member_hasher.update(b"lpm-link-closure-v3-member\0");
            member_hasher.update(component_digest);
            member_hasher.update((assigned[local] as u64).to_le_bytes());
            let closure: [u8; 32] = member_hasher.finalize().into();
            digests[member] = GraphKey::linked_digest(&own_digests[member], &closure);
        }
    } else {
        for (start_local, &start_member) in members.iter().enumerate() {
            let closure = hash_rooted_bfs(start_local, &mut assigned, &mut order, 1);
            digests[start_member] = GraphKey::linked_digest(&own_digests[start_member], &closure);
        }
    }
}

impl KeyMap {
    pub(super) fn get_for(&self, target: &V2Target) -> Option<&Arc<GraphKey>> {
        self.by_instance.get(&target.instance_id)
    }

    pub(super) fn get_for_dependency(
        &self,
        target: &V2Target,
        dep: &LinkDependency,
    ) -> Option<&Arc<GraphKey>> {
        target
            .dependency_targets
            .get(&dep.local)
            .and_then(|instance_id| self.by_instance.get(instance_id))
    }

    pub(super) fn get_peer(
        &self,
        target: &V2Target,
        peer: &lpm_common::PeerEdge,
    ) -> Option<&Arc<GraphKey>> {
        target
            .peer_targets
            .get(&peer.local_name)
            .and_then(|instance_id| self.by_instance.get(instance_id))
    }
}

fn targets_with_patch_context(targets: &[Arc<V2Target>]) -> Option<Vec<Arc<V2Target>>> {
    let mut patched: Vec<_> = targets
        .iter()
        .enumerate()
        .filter(|(_, target)| target.target.patch_fingerprint.is_some())
        .collect();
    if patched.is_empty() {
        return None;
    }
    patched.sort_by(|(_, left), (_, right)| {
        (
            &left.target.name,
            &left.target.version,
            &left.target.patch_fingerprint,
        )
            .cmp(&(
                &right.target.name,
                &right.target.version,
                &right.target.patch_fingerprint,
            ))
    });
    let by_instance: HashMap<_, _> = targets
        .iter()
        .enumerate()
        .map(|(index, target)| (target.instance_id, index))
        .collect();
    let mut parents = vec![Vec::new(); targets.len()];
    for (index, target) in targets.iter().enumerate() {
        for child in target
            .dependency_targets
            .values()
            .chain(target.peer_targets.values())
        {
            if let Some(&child_index) = by_instance.get(child) {
                parents[child_index].push(index);
            }
        }
    }
    let mut contexts: Vec<Option<Sha256>> = vec![None; targets.len()];
    let mut patch_counts = vec![0usize; targets.len()];
    let mut visited = vec![0usize; targets.len()];
    let mut pending = Vec::new();
    for (patch_index, (target_index, patch)) in patched.iter().enumerate() {
        let patch = &patch.target;
        let mut descriptor = Sha256::new();
        for value in [
            patch.name.as_str(),
            patch.version.as_str(),
            patch.patch_fingerprint.as_deref().unwrap_or_default(),
        ] {
            descriptor.update((value.len() as u64).to_le_bytes());
            descriptor.update(value.as_bytes());
        }
        let descriptor = descriptor.finalize();
        pending.push(*target_index);
        while let Some(index) = pending.pop() {
            if visited[index] == patch_index + 1 {
                continue;
            }
            visited[index] = patch_index + 1;
            contexts[index]
                .get_or_insert_with(Sha256::new)
                .update(descriptor);
            patch_counts[index] += 1;
            pending.extend(parents[index].iter().copied());
        }
    }
    Some(
        targets
            .iter()
            .enumerate()
            .zip(contexts)
            .map(|((index, target), context)| {
                let Some(context) = context else {
                    return Arc::clone(target);
                };
                if patch_counts[index] == 1 && target.target.patch_fingerprint.is_some() {
                    return Arc::clone(target);
                }
                let fingerprint =
                    format!("patch-dependencies-v1:{}", hex::encode(context.finalize()));
                let mut contextual = target.as_ref().clone();
                Arc::make_mut(&mut contextual.target).patch_fingerprint = Some(fingerprint);
                Arc::new(contextual)
            })
            .collect(),
    )
}

pub(super) fn derive_graph_keys(
    targets: &[Arc<V2Target>],
    platform: &PlatformTuple,
    linker_tag: LinkerModeTag,
    cache: Option<&GraphKeyCache>,
) -> Result<KeyMap, LpmError> {
    let mut by_instance: HashMap<PackageInstanceId, Arc<GraphKey>> =
        HashMap::with_capacity(targets.len());

    // A parent's links must remain private to its reachable patch set, including cycles and peers.
    let contextual_targets = targets_with_patch_context(targets);
    let key_targets = contextual_targets.as_deref().unwrap_or(targets);
    let graph_keys = cache.map_or_else(
        || {
            let mut scratch: Vec<(&str, &str)> = Vec::new();
            let own_digests: Vec<_> = key_targets
                .iter()
                .map(|target| own_digest_with_scratch(target, platform, linker_tag, &mut scratch))
                .collect();
            key_targets
                .iter()
                .zip(linked_digests(key_targets, &own_digests))
                .map(|(target, digest)| graph_key(target, digest))
                .collect()
        },
        |cache| cache.derive_many(key_targets, platform, linker_tag),
    );

    for (v2t, key) in targets.iter().zip(graph_keys) {
        if by_instance.insert(v2t.instance_id, key).is_some() {
            return Err(LpmError::Store(format!(
                "virtual-store linker: duplicate package instance {} for {}@{}",
                v2t.instance_id, v2t.target.name, v2t.target.version
            )));
        }
    }
    Ok(KeyMap { by_instance })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::{LinkTarget, Materialization};

    fn target() -> V2Target {
        let child_id = PackageInstanceId::derive("child", "2.0.0", "registry+npm", "child");
        let peer_id = PackageInstanceId::derive("peer", "3.0.0", "registry+npm", "peer");
        V2Target {
            instance_id: PackageInstanceId::derive("shared", "1.0.0", "registry+npm", "shared"),
            target: Arc::new(LinkTarget {
                name: "shared".to_string(),
                version: "1.0.0".to_string(),
                store_path: PathBuf::new(),
                dependencies: vec![LinkDependency::registry("child", "2.0.0")],
                aliases: HashMap::new(),
                is_direct: false,
                root_link_names: Some(Vec::new()),
                wrapper_id: None,
                materialization: Materialization::CasBacked,
                peers: vec![lpm_common::PeerEdge::registry("peer", "peer", "3.0.0")],
                patch_fingerprint: None,
            }),
            dependency_targets: HashMap::from([("child".to_string(), child_id)]),
            peer_targets: HashMap::from([("peer".to_string(), peer_id)]),
            source_sri: "sha512-shared".to_string(),
            runtime_abi: None,
            script_scope: None,
            project_scope: None,
            project_scope_writes_beside_only: false,
            verified_object_integrity: None,
            fresh_object: None,
            warm_object_hints: None,
        }
    }

    #[test]
    fn graph_key_cache_normalizes_empty_transitive_root_names() {
        let cache = GraphKeyCache::default();
        let platform = PlatformTuple::new("darwin", "arm64", None);
        let explicit = target();
        let mut implicit = explicit.clone();
        Arc::make_mut(&mut implicit.target).root_link_names = None;
        let isolated = cache.derive_many(
            &[Arc::new(explicit.clone()), Arc::new(implicit.clone())],
            &platform,
            LinkerModeTag::Isolated,
        );
        let hoisted = cache.derive_many(
            &[Arc::new(explicit), Arc::new(implicit)],
            &platform,
            LinkerModeTag::Hoisted,
        );
        assert!(Arc::ptr_eq(&isolated[0], &isolated[1]));
        assert!(Arc::ptr_eq(&hoisted[0], &hoisted[1]));
        assert!(Arc::ptr_eq(&isolated[0], &hoisted[0]));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn graph_key_cache_shares_keys_across_root_link_names_and_non_cycle_dep_instance_ids() {
        let cache = GraphKeyCache::default();
        let platform = PlatformTuple::new("darwin", "arm64", None);
        let transitive = target();
        let mut direct = transitive.clone();
        Arc::make_mut(&mut direct.target).is_direct = true;
        let mut alias = direct.clone();
        Arc::make_mut(&mut alias.target).root_link_names = Some(vec!["alias".into()]);
        let keys = cache.derive_many(
            &[Arc::new(transitive), Arc::new(direct), Arc::new(alias)],
            &platform,
            LinkerModeTag::Isolated,
        );
        assert_eq!(cache.len(), 1);
        assert_eq!(keys[0], keys[1]);
        assert_eq!(keys[1], keys[2]);

        let child_a = graph_node("child");
        let mut child_b = graph_node("child");
        child_b.instance_id =
            PackageInstanceId::derive("child", "1.0.0", "registry+npm", "other-importer-path");
        let mut parent_a = graph_node("parent");
        parent_a
            .dependency_targets
            .insert("child".to_owned(), child_a.instance_id);
        let mut parent_b = graph_node("parent");
        parent_b.instance_id =
            PackageInstanceId::derive("parent", "1.0.0", "registry+npm", "other-importer-path");
        parent_b
            .dependency_targets
            .insert("child".to_owned(), child_b.instance_id);
        let graph = [
            Arc::new(parent_a),
            Arc::new(child_a),
            Arc::new(parent_b),
            Arc::new(child_b),
        ];
        let map = keys_of(&graph, None);
        assert_eq!(map.get_for(&graph[1]), map.get_for(&graph[3]));
        assert_eq!(map.get_for(&graph[0]), map.get_for(&graph[2]));
    }

    #[test]
    fn graph_key_cache_reuses_identical_derivation_inputs() {
        let cache = GraphKeyCache::default();
        let platform = PlatformTuple::new("darwin", "arm64", None);
        let target = target();

        cache.derive_many(
            &[Arc::new(target.clone())],
            &platform,
            LinkerModeTag::Isolated,
        );
        let cap_after_first = cache.lock().by_digest.capacity();
        cache.derive_many(&[Arc::new(target)], &platform, LinkerModeTag::Isolated);

        assert_eq!(cache.len(), 1);
        assert_eq!(
            cache.lock().by_digest.capacity(),
            cap_after_first,
            "fully cached second derivation must not grow by_digest capacity"
        );
    }

    #[test]
    fn graph_key_cache_reuses_a_derivation_whose_peer_edges_differ_only_in_optionality() {
        let cache = GraphKeyCache::default();
        let platform = PlatformTuple::new("darwin", "arm64", None);
        let required = target();
        let mut optional = required.clone();
        for edge in &mut Arc::make_mut(&mut optional.target).peers {
            edge.optional = true;
        }

        let keys = [required, optional].map(|target| {
            cache.derive_many(&[Arc::new(target)], &platform, LinkerModeTag::Isolated)
        });
        assert_eq!(keys[0], keys[1]);
        assert!(
            Arc::ptr_eq(&keys[0][0], &keys[1][0]),
            "an optional edge links the same provider, so the cached GraphKey Arc is shared"
        );
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn graph_key_cache_keeps_all_derivation_contexts_distinct() {
        let cache = GraphKeyCache::default();
        let platform = PlatformTuple::new("darwin", "arm64", None);
        let base = target();
        let mut dependency = base.clone();
        Arc::make_mut(&mut dependency.target).dependencies =
            vec![LinkDependency::registry("other-child", "2.0.0")];
        let mut alias = base.clone();
        Arc::make_mut(&mut alias.target)
            .aliases
            .insert("child".to_string(), "canonical-child".to_string());
        let mut peer = base.clone();
        Arc::make_mut(&mut peer.target).peers = vec![lpm_common::PeerEdge::registry(
            "other-peer",
            "other-peer",
            "3.0.0",
        )];
        let mut direct = base.clone();
        Arc::make_mut(&mut direct.target).root_link_names = Some(vec!["shared".to_string()]);
        let mut wrapped = base.clone();
        Arc::make_mut(&mut wrapped.target).wrapper_id = Some("t-source".to_string());
        let mut patched = base.clone();
        Arc::make_mut(&mut patched.target).patch_fingerprint = Some("p-content".to_string());

        cache.derive_many(
            &[Arc::new(base.clone())],
            &platform,
            LinkerModeTag::Isolated,
        );
        cache.derive_many(&[Arc::new(dependency)], &platform, LinkerModeTag::Isolated);
        cache.derive_many(&[Arc::new(alias)], &platform, LinkerModeTag::Isolated);
        cache.derive_many(&[Arc::new(peer)], &platform, LinkerModeTag::Isolated);
        cache.derive_many(&[Arc::new(direct)], &platform, LinkerModeTag::Isolated);
        cache.derive_many(&[Arc::new(wrapped)], &platform, LinkerModeTag::Isolated);
        cache.derive_many(&[Arc::new(patched)], &platform, LinkerModeTag::Isolated);
        cache.derive_many(&[Arc::new(base)], &platform, LinkerModeTag::Hoisted);
        cache.derive_many(
            &[Arc::new(target())],
            &PlatformTuple::new("linux", "arm64", Some("musl".to_string())),
            LinkerModeTag::Isolated,
        );

        assert_eq!(cache.len(), 7);
    }

    #[test]
    fn a_project_scope_changes_only_the_keys_of_the_package_and_what_loads_it() {
        let keys = |scope: Option<&str>| {
            let mut owned = target();
            owned.target = Arc::new(LinkTarget {
                name: "owned".to_string(),
                dependencies: Vec::new(),
                peers: Vec::new(),
                ..(*owned.target).clone()
            });
            owned.instance_id = PackageInstanceId::derive("owned", "1.0.0", "registry+npm", "");
            owned.dependency_targets.clear();
            owned.peer_targets.clear();
            owned.project_scope = scope.map(Arc::from);
            let mut unrelated = owned.clone();
            Arc::make_mut(&mut unrelated.target).name = "unrelated".to_string();
            unrelated.instance_id =
                PackageInstanceId::derive("unrelated", "1.0.0", "registry+npm", "");
            unrelated.project_scope = None;
            let mut dependent = unrelated.clone();
            Arc::make_mut(&mut dependent.target).name = "dependent".to_string();
            dependent.instance_id =
                PackageInstanceId::derive("dependent", "1.0.0", "registry+npm", "");
            dependent
                .peer_targets
                .insert("owned".to_string(), owned.instance_id);
            GraphKeyCache::default().derive_many(
                &[owned, dependent, unrelated].map(Arc::new),
                &PlatformTuple::new("darwin", "arm64", None),
                LinkerModeTag::Hoisted,
            )
        };
        let (shared, first, second) = (keys(None), keys(Some("first")), keys(Some("second")));

        for (left, right) in [(&shared, &first), (&first, &second)] {
            assert_ne!(left[0], right[0], "the package's own key");
            assert_ne!(left[1], right[1], "the key of a package that loads it");
            assert_eq!(left[2], right[2], "the key of any other package");
        }
        assert_eq!(first, keys(Some("first")));
        assert!(first[0].is_unshared());
        assert!(!shared[0].is_unshared() && !first[1].is_unshared());
    }

    #[test]
    fn graph_key_cache_does_not_retain_v2_target_arcs() {
        let cache = GraphKeyCache::default();
        let platform = PlatformTuple::new("darwin", "arm64", None);
        let owned = Arc::new(target());
        let weak = Arc::downgrade(&owned);
        let _keys = cache.derive_many(&[owned], &platform, LinkerModeTag::Isolated);
        assert!(
            weak.upgrade().is_none(),
            "GraphKeyCache must not retain Arc<V2Target> across workspace lifetime"
        );
    }

    #[test]
    fn same_coordinate_contextual_targets_get_distinct_key_map_entries() {
        let platform = PlatformTuple::new("darwin", "arm64", None);
        let first = target();
        let mut second = target();
        second.instance_id =
            PackageInstanceId::derive("shared", "1.0.0", "registry+npm", "second-context");
        second.source_sri = "sha512-other-context".to_string();
        Arc::make_mut(&mut second.target).dependencies =
            vec![LinkDependency::registry("other-child", "2.0.0")];

        let result = derive_graph_keys(
            &[Arc::new(first), Arc::new(second)],
            &platform,
            LinkerModeTag::Isolated,
            None,
        );

        assert!(
            result.is_ok(),
            "same-coordinate package instances with different materialization contexts must not collapse"
        );
    }

    #[test]
    fn consumer_instance_id_does_not_split_identical_materialization() {
        let platform = PlatformTuple::new("darwin", "arm64", None);
        let first = target();
        let mut second = first.clone();
        second.instance_id =
            PackageInstanceId::derive("shared", "1.0.0", "registry+npm", "second-consumer");
        let targets = [Arc::new(first), Arc::new(second)];

        let key_map = derive_graph_keys(&targets, &platform, LinkerModeTag::Isolated, None)
            .expect("distinct row IDs with identical context must remain addressable");

        assert_eq!(key_map.get_for(&targets[0]), key_map.get_for(&targets[1]));
    }
    fn graph_node(name: &str) -> V2Target {
        let mut node = target();
        node.instance_id = PackageInstanceId::derive(name, "1.0.0", "registry+npm", name);
        node.dependency_targets.clear();
        node.peer_targets.clear();
        let link = Arc::make_mut(&mut node.target);
        link.name = name.to_owned();
        link.dependencies.clear();
        link.peers.clear();
        node
    }

    fn keys_of(targets: &[Arc<V2Target>], cache: Option<&GraphKeyCache>) -> KeyMap {
        let platform = PlatformTuple::new("linux", "x64", None);
        derive_graph_keys(targets, &platform, LinkerModeTag::Isolated, cache).unwrap()
    }

    fn with_source(
        targets: &[Arc<V2Target>],
        index: usize,
        source_sri: &str,
    ) -> Vec<Arc<V2Target>> {
        let mut changed = targets.to_vec();
        Arc::make_mut(&mut changed[index]).source_sri = source_sri.to_owned();
        changed
    }

    #[test]
    fn other_bytes_for_the_same_package_get_their_own_key() {
        let original = [Arc::new(graph_node("package"))];
        let other = with_source(&original, 0, "sha512-other-bytes");
        let cache = GraphKeyCache::default();

        assert_ne!(
            keys_of(&original, Some(&cache)).get_for(&original[0]),
            keys_of(&other, Some(&cache)).get_for(&other[0]),
        );
        assert_ne!(
            keys_of(&original, None).get_for(&original[0]),
            keys_of(&other, None).get_for(&other[0]),
        );
    }

    #[test]
    fn other_bytes_reach_the_key_of_every_package_that_links_to_them() {
        let mut parent = graph_node("parent");
        let mut middle = graph_node("middle");
        let leaf = graph_node("leaf");
        let unrelated = graph_node("unrelated");
        parent
            .dependency_targets
            .insert("middle".to_owned(), middle.instance_id);
        middle
            .peer_targets
            .insert("leaf".to_owned(), leaf.instance_id);
        let original: Vec<_> = [parent, middle, leaf, unrelated]
            .into_iter()
            .map(Arc::new)
            .collect();
        let cache = GraphKeyCache::default();
        let before = keys_of(&original, Some(&cache));

        let mut changed = with_source(&original, 2, "sha512-other-leaf");
        let after = keys_of(&changed, Some(&cache));
        for node in &original[..3] {
            assert_ne!(before.get_for(node), after.get_for(node));
        }
        assert_eq!(before.get_for(&original[3]), after.get_for(&original[3]));

        let middle_only = keys_of(&with_source(&original, 1, "sha512-other-middle"), None);
        assert_ne!(
            before.get_for(&original[0]),
            middle_only.get_for(&original[0])
        );
        assert_eq!(
            before.get_for(&original[2]),
            middle_only.get_for(&original[2])
        );

        changed.reverse();
        let reordered = keys_of(&changed, None);
        for node in &original {
            assert_eq!(after.get_for(node), reordered.get_for(node));
        }
    }

    #[test]
    fn a_dependency_with_different_patch_changes_the_key_of_what_links_to_it() {
        let mut parent = graph_node("parent");
        let child = graph_node("child");
        parent
            .dependency_targets
            .insert("child".to_owned(), child.instance_id);
        let original: Vec<_> = [parent, child].into_iter().map(Arc::new).collect();
        let mut patched = original.clone();
        Arc::make_mut(&mut Arc::make_mut(&mut patched[1]).target).patch_fingerprint =
            Some("p-patched".to_owned());
        let cache = GraphKeyCache::default();

        let before = keys_of(&original, Some(&cache));
        let after = keys_of(&patched, Some(&cache));

        assert_ne!(before.get_for(&original[1]), after.get_for(&patched[1]));
        assert_ne!(before.get_for(&original[0]), after.get_for(&patched[0]));
    }

    #[test]
    fn other_bytes_reach_every_package_on_a_cycle_and_none_below_it() {
        let mut first = graph_node("first");
        let mut second = graph_node("second");
        let mut third = graph_node("third");
        let below = graph_node("below");
        first
            .dependency_targets
            .insert("second".to_owned(), second.instance_id);
        second
            .dependency_targets
            .insert("third".to_owned(), third.instance_id);
        third
            .dependency_targets
            .insert("first".to_owned(), first.instance_id);
        third
            .dependency_targets
            .insert("below".to_owned(), below.instance_id);
        let original: Vec<_> = [first, second, third, below]
            .into_iter()
            .map(Arc::new)
            .collect();
        let before = keys_of(&original, None);

        for changed_index in 0..3 {
            let after = keys_of(&with_source(&original, changed_index, "sha512-other"), None);
            for node in &original[..3] {
                assert_ne!(before.get_for(node), after.get_for(node));
            }
            assert_eq!(before.get_for(&original[3]), after.get_for(&original[3]));
        }

        let after = keys_of(&with_source(&original, 3, "sha512-other"), None);
        for node in &original {
            assert_ne!(before.get_for(node), after.get_for(node));
        }
    }

    #[test]
    fn a_long_dependency_chain_gets_its_keys() {
        let mut targets: Vec<V2Target> = (0..50_000)
            .map(|index| graph_node(&format!("link-{index}")))
            .collect();
        for index in 1..targets.len() {
            let next = targets[index].instance_id;
            targets[index - 1]
                .dependency_targets
                .insert("next".to_owned(), next);
        }
        let targets: Vec<_> = targets.into_iter().map(Arc::new).collect();
        let before = keys_of(&targets, None);

        let last = targets.len() - 1;
        let after = keys_of(&with_source(&targets, last, "sha512-other"), None);

        assert_ne!(before.get_for(&targets[0]), after.get_for(&targets[0]));
    }

    #[test]
    fn descendant_patch_keys_propagate_through_cycles_and_peers_and_restore_on_removal() {
        let mut parent = graph_node("parent");
        let mut middle = graph_node("middle");
        let mut leaf = graph_node("leaf");
        let unrelated = graph_node("unrelated");
        parent
            .dependency_targets
            .insert("middle".to_owned(), middle.instance_id);
        middle
            .peer_targets
            .insert("leaf".to_owned(), leaf.instance_id);
        leaf.dependency_targets
            .insert("parent".to_owned(), parent.instance_id);
        let platform = PlatformTuple::new("linux", "x64", None);
        let cache = GraphKeyCache::default();
        let original: Vec<_> = [parent, middle, leaf, unrelated]
            .into_iter()
            .map(Arc::new)
            .collect();
        let before =
            derive_graph_keys(&original, &platform, LinkerModeTag::Isolated, Some(&cache)).unwrap();
        let mut patched = original.clone();
        Arc::make_mut(&mut Arc::make_mut(&mut patched[2]).target).patch_fingerprint =
            Some("p-first".to_owned());
        let after =
            derive_graph_keys(&patched, &platform, LinkerModeTag::Isolated, Some(&cache)).unwrap();
        for node in &original[..3] {
            assert_ne!(before.get_for(node), after.get_for(node));
        }
        assert_eq!(before.get_for(&original[3]), after.get_for(&original[3]));
        patched.reverse();
        let reordered =
            derive_graph_keys(&patched, &platform, LinkerModeTag::Isolated, Some(&cache)).unwrap();
        for node in &original {
            assert_eq!(after.get_for(node), reordered.get_for(node));
        }
        let restored =
            derive_graph_keys(&original, &platform, LinkerModeTag::Isolated, Some(&cache)).unwrap();
        for node in &original {
            assert_eq!(before.get_for(node), restored.get_for(node));
        }
    }

    #[test]
    fn isomorphic_cycles_with_different_instance_ids_share_graph_keys() {
        let build_member_graph = |tag: &str| {
            let mut root = graph_node("consumer");
            root.instance_id = PackageInstanceId::derive("consumer", "1.0.0", "registry+npm", tag);
            let mut a = graph_node("readable-stream");
            a.instance_id =
                PackageInstanceId::derive("readable-stream", "1.0.0", "registry+npm", tag);
            let mut b = graph_node("string-decoder");
            b.instance_id =
                PackageInstanceId::derive("string-decoder", "1.0.0", "registry+npm", tag);
            root.dependency_targets
                .insert("readable-stream".to_owned(), a.instance_id);
            a.dependency_targets
                .insert("string-decoder".to_owned(), b.instance_id);
            b.dependency_targets
                .insert("readable-stream".to_owned(), a.instance_id);
            [Arc::new(root), Arc::new(a), Arc::new(b)]
        };

        let member_one = build_member_graph("apps/nextjs");
        let member_two = build_member_graph("apps/expo");
        let keys_one = keys_of(&member_one, None);
        let keys_two = keys_of(&member_two, None);

        for i in 0..3 {
            assert_eq!(
                keys_one.get_for(&member_one[i]),
                keys_two.get_for(&member_two[i]),
                "member {i} of isomorphic cycle must share the same GraphKey across workspace members"
            );
        }
    }

    #[test]
    fn asymmetric_same_package_nodes_in_one_cycle_keep_distinct_keys() {
        let mut a1 = graph_node("shared");
        a1.instance_id = PackageInstanceId::derive("shared", "1.0.0", "registry+npm", "slot-1");
        let mut a2 = graph_node("shared");
        a2.instance_id = PackageInstanceId::derive("shared", "1.0.0", "registry+npm", "slot-2");
        let mut b = graph_node("helper");
        b.instance_id = PackageInstanceId::derive("helper", "1.0.0", "registry+npm", "b");
        b.source_sri = "sha512-helper-b".to_owned();
        let mut c = graph_node("helper");
        c.instance_id = PackageInstanceId::derive("helper", "1.0.0", "registry+npm", "c");
        c.source_sri = "sha512-helper-c".to_owned();

        // Cycle: a1 -> b -> a2 -> c -> a1
        // a1 and a2 have identical own_digest and encoded_source, but link to different helpers.
        a1.dependency_targets
            .insert("helper".to_owned(), b.instance_id);
        b.dependency_targets
            .insert("shared".to_owned(), a2.instance_id);
        a2.dependency_targets
            .insert("helper".to_owned(), c.instance_id);
        c.dependency_targets
            .insert("shared".to_owned(), a1.instance_id);

        let graph = [Arc::new(a1), Arc::new(a2), Arc::new(b), Arc::new(c)];
        let map = keys_of(&graph, None);
        assert_ne!(
            map.get_for(&graph[0]),
            map.get_for(&graph[1]),
            "asymmetric duplicate-coordinate nodes inside one SCC must not collide"
        );
    }

    #[test]
    fn graph_key_cache_memoizes_leaf_digests_identically_to_uncached() {
        let mut leaf_a = graph_node("ms");
        leaf_a.instance_id = PackageInstanceId::derive("ms", "1.0.0", "registry+npm", "app-a");
        let mut leaf_b = graph_node("ms");
        leaf_b.instance_id = PackageInstanceId::derive("ms", "1.0.0", "registry+npm", "app-b");

        let cache = GraphKeyCache::default();
        let first = keys_of(&[Arc::new(leaf_a.clone())], Some(&cache));
        let second = keys_of(&[Arc::new(leaf_b.clone())], Some(&cache));
        let uncached = keys_of(&[Arc::new(leaf_b.clone())], None);

        assert_eq!(first.get_for(&leaf_a), second.get_for(&leaf_b));
        assert_eq!(
            second.get_for(&leaf_b),
            uncached.get_for(&leaf_b),
            "memoized leaf GraphKey must match uncached derivation bit-for-bit"
        );
    }

    #[test]
    fn runtime_abi_on_native_dependency_isolates_both_leaf_and_parent_closure() {
        let mut addon_22 = graph_node("better-sqlite3");
        addon_22.instance_id =
            PackageInstanceId::derive("better-sqlite3", "12.4.1", "registry+npm", "m-22");
        addon_22.runtime_abi = Some(Arc::from("node-abi-127-arm64"));

        let mut addon_24 = graph_node("better-sqlite3");
        addon_24.instance_id =
            PackageInstanceId::derive("better-sqlite3", "12.4.1", "registry+npm", "m-24");
        addon_24.runtime_abi = Some(Arc::from("node-abi-137-arm64"));

        let mut parent_22 = graph_node("db-wrapper");
        parent_22.instance_id =
            PackageInstanceId::derive("db-wrapper", "1.0.0", "registry+npm", "p-22");
        Arc::make_mut(&mut parent_22.target)
            .dependencies
            .push(LinkDependency::registry("better-sqlite3", "12.4.1"));
        parent_22
            .dependency_targets
            .insert("better-sqlite3".into(), addon_22.instance_id);

        let mut parent_24 = graph_node("db-wrapper");
        parent_24.instance_id =
            PackageInstanceId::derive("db-wrapper", "1.0.0", "registry+npm", "p-24");
        Arc::make_mut(&mut parent_24.target)
            .dependencies
            .push(LinkDependency::registry("better-sqlite3", "12.4.1"));
        parent_24
            .dependency_targets
            .insert("better-sqlite3".into(), addon_24.instance_id);

        let cache = GraphKeyCache::default();
        let map_22 = keys_of(
            &[Arc::new(addon_22.clone()), Arc::new(parent_22.clone())],
            Some(&cache),
        );
        let map_24 = keys_of(
            &[Arc::new(addon_24.clone()), Arc::new(parent_24.clone())],
            Some(&cache),
        );

        assert_ne!(
            map_22.get_for(&addon_22),
            map_24.get_for(&addon_24),
            "different Node ABIs must isolate native leaf link entries"
        );
        assert_ne!(
            map_22.get_for(&parent_22),
            map_24.get_for(&parent_24),
            "parent closure depending on ABI-isolated native addon must also split"
        );
    }
}
