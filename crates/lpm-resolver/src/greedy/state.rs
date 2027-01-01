use super::peer::{CachedPeerResolution, PeerResolutionCacheKey};
use super::prelude::*;
use super::types::{DepBehavior, Edge, NodeId, PeerConflictReport, PeerRequirement};
use super::version::is_workspace_specifier;
use super::version::{VersionPick, find_best_version_with_policy_unprofiled};
use crate::resolve::SelectedPackageEvent;

#[derive(Debug, Default)]
pub(super) struct PeerWorkStats {
    non_empty_pass_count: u64,
    requirement_count: u64,
    seen_requirements: AHashSet<(NodeId, String)>,
    group_count: u64,
    already_satisfied_group_count: u64,
    classified_group_count: u64,
    skipped_opt_out_group_count: u64,
    resolution_cache_hit_count: u64,
    resolution_cache_miss_count: u64,
    manifest_lookup_count: u64,
    manifest_wait_ns: u64,
    processing_ns: u64,
    synthesized_edge_count: u64,
}

pub(super) struct PeerPassMeasurement {
    started: std::time::Instant,
    manifest_wait_ns_before: u64,
}

impl PeerWorkStats {
    pub(super) fn begin_pass(&mut self, pending: &[PeerRequirement]) -> PeerPassMeasurement {
        self.non_empty_pass_count = self.non_empty_pass_count.saturating_add(1);
        self.requirement_count = self
            .requirement_count
            .saturating_add(u64::try_from(pending.len()).unwrap_or(u64::MAX));
        for requirement in pending {
            self.seen_requirements
                .insert((requirement.consumer, requirement.peer_name.clone()));
        }
        PeerPassMeasurement {
            started: std::time::Instant::now(),
            manifest_wait_ns_before: self.manifest_wait_ns,
        }
    }

    pub(super) fn finish_pass(&mut self, measurement: PeerPassMeasurement) {
        let total_ns = duration_ns(measurement.started.elapsed());
        let manifest_wait_ns = self
            .manifest_wait_ns
            .saturating_sub(measurement.manifest_wait_ns_before);
        self.processing_ns = self
            .processing_ns
            .saturating_add(total_ns.saturating_sub(manifest_wait_ns));
    }

    pub(super) fn record_group(&mut self) {
        self.group_count = self.group_count.saturating_add(1);
    }

    pub(super) fn record_already_satisfied_group(&mut self) {
        self.already_satisfied_group_count = self.already_satisfied_group_count.saturating_add(1);
    }

    pub(super) fn record_classified_group(&mut self) {
        self.classified_group_count = self.classified_group_count.saturating_add(1);
    }

    pub(super) fn record_skipped_opt_out_group(&mut self) {
        self.skipped_opt_out_group_count = self.skipped_opt_out_group_count.saturating_add(1);
    }

    pub(super) fn record_resolution_cache_hit(&mut self) {
        self.resolution_cache_hit_count = self.resolution_cache_hit_count.saturating_add(1);
    }

    pub(super) fn record_resolution_cache_miss(&mut self) {
        self.resolution_cache_miss_count = self.resolution_cache_miss_count.saturating_add(1);
    }

    pub(super) fn record_manifest_wait(&mut self, elapsed: std::time::Duration) {
        self.manifest_lookup_count = self.manifest_lookup_count.saturating_add(1);
        self.manifest_wait_ns = self.manifest_wait_ns.saturating_add(duration_ns(elapsed));
    }

    pub(super) fn record_synthesized_edge(&mut self) {
        self.synthesized_edge_count = self.synthesized_edge_count.saturating_add(1);
    }

    pub(super) fn snapshot(&self) -> crate::resolve::PeerStageTiming {
        crate::resolve::PeerStageTiming {
            non_empty_pass_count: self.non_empty_pass_count,
            requirement_count: self.requirement_count,
            unique_requirement_count: u64::try_from(self.seen_requirements.len())
                .unwrap_or(u64::MAX),
            group_count: self.group_count,
            already_satisfied_group_count: self.already_satisfied_group_count,
            classified_group_count: self.classified_group_count,
            skipped_opt_out_group_count: self.skipped_opt_out_group_count,
            resolution_cache_hit_count: self.resolution_cache_hit_count,
            resolution_cache_miss_count: self.resolution_cache_miss_count,
            manifest_lookup_count: self.manifest_lookup_count,
            manifest_wait_ns: self.manifest_wait_ns,
            processing_ns: self.processing_ns,
            synthesized_edge_count: self.synthesized_edge_count,
        }
    }
}

fn duration_ns(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct ResolveWorkStats {
    pub(super) edge_process_count: u64,
    pub(super) edge_reuse_count: u64,
    pub(super) edge_reuse_range_count: u64,
    pub(super) edge_reuse_exact_count: u64,
    pub(super) node_allocated_count: u64,
    pub(super) child_edge_enqueued_count: u64,
    pub(super) peer_requirement_count: u64,
    pub(super) metadata_edge_miss_count: u64,
    pub(super) metadata_edge_miss_direct_count: u64,
    pub(super) metadata_edge_miss_latest_known_count: u64,
    pub(super) metadata_edge_miss_latest_known_direct_count: u64,
    pub(super) metadata_edge_miss_latest_satisfies_count: u64,
    pub(super) metadata_edge_miss_latest_satisfies_direct_count: u64,
    pub(super) metadata_edge_miss_latest_matches_pick_count: u64,
    pub(super) metadata_edge_miss_latest_matches_pick_direct_count: u64,
    pub(super) metadata_edge_miss_version_doc_policy_eligible_count: u64,
    pub(super) metadata_edge_miss_version_doc_policy_eligible_direct_count: u64,
    pub(super) metadata_edge_miss_latest_matches_pick_version_doc_policy_eligible_count: u64,
    pub(super) metadata_edge_miss_latest_matches_pick_version_doc_policy_eligible_direct_count: u64,
    pub(super) metadata_edge_miss_exact_count: u64,
    pub(super) metadata_edge_miss_star_count: u64,
    pub(super) metadata_edge_miss_caret_count: u64,
    pub(super) metadata_edge_miss_tilde_count: u64,
    pub(super) metadata_edge_miss_comparator_count: u64,
    pub(super) metadata_edge_miss_complex_count: u64,
    pub(super) metadata_edge_miss_other_count: u64,
}

impl ResolveWorkStats {
    pub(super) fn record_metadata_edge_miss(&mut self, range: &NpmRange, public_npm: bool) {
        self.metadata_edge_miss_count = self.metadata_edge_miss_count.saturating_add(1);
        if public_npm {
            self.metadata_edge_miss_direct_count =
                self.metadata_edge_miss_direct_count.saturating_add(1);
        }

        match metadata_edge_miss_range_shape(range) {
            MetadataEdgeMissRangeShape::Exact => {
                self.metadata_edge_miss_exact_count =
                    self.metadata_edge_miss_exact_count.saturating_add(1);
            }
            MetadataEdgeMissRangeShape::Star => {
                self.metadata_edge_miss_star_count =
                    self.metadata_edge_miss_star_count.saturating_add(1);
            }
            MetadataEdgeMissRangeShape::Caret => {
                self.metadata_edge_miss_caret_count =
                    self.metadata_edge_miss_caret_count.saturating_add(1);
            }
            MetadataEdgeMissRangeShape::Tilde => {
                self.metadata_edge_miss_tilde_count =
                    self.metadata_edge_miss_tilde_count.saturating_add(1);
            }
            MetadataEdgeMissRangeShape::Comparator => {
                self.metadata_edge_miss_comparator_count =
                    self.metadata_edge_miss_comparator_count.saturating_add(1);
            }
            MetadataEdgeMissRangeShape::Complex => {
                self.metadata_edge_miss_complex_count =
                    self.metadata_edge_miss_complex_count.saturating_add(1);
            }
            MetadataEdgeMissRangeShape::Other => {
                self.metadata_edge_miss_other_count =
                    self.metadata_edge_miss_other_count.saturating_add(1);
            }
        }
    }

    pub(super) fn record_metadata_edge_miss_latest(&mut self, miss: MetadataEdgeMissLatest<'_>) {
        let direct = miss.public_npm;
        let version_doc_policy_eligible =
            !miss.policy.release_times_needed_for_package(miss.canonical)
                && !miss.policy.trust_policy_applies_to_package(miss.canonical);
        if version_doc_policy_eligible {
            self.metadata_edge_miss_version_doc_policy_eligible_count = self
                .metadata_edge_miss_version_doc_policy_eligible_count
                .saturating_add(1);
            if direct {
                self.metadata_edge_miss_version_doc_policy_eligible_direct_count = self
                    .metadata_edge_miss_version_doc_policy_eligible_direct_count
                    .saturating_add(1);
            }
        }

        let Some(latest_version) = miss.latest_version else {
            return;
        };
        self.metadata_edge_miss_latest_known_count =
            self.metadata_edge_miss_latest_known_count.saturating_add(1);
        if direct {
            self.metadata_edge_miss_latest_known_direct_count = self
                .metadata_edge_miss_latest_known_direct_count
                .saturating_add(1);
        }
        if miss.range.satisfies(latest_version) {
            self.metadata_edge_miss_latest_satisfies_count = self
                .metadata_edge_miss_latest_satisfies_count
                .saturating_add(1);
            if direct {
                self.metadata_edge_miss_latest_satisfies_direct_count = self
                    .metadata_edge_miss_latest_satisfies_direct_count
                    .saturating_add(1);
            }
        }
        if miss.compare_policy_pick
            && matches!(
                find_best_version_with_policy_unprofiled(
                    miss.canonical,
                    miss.info,
                    miss.range,
                    miss.policy
                ),
                VersionPick::Picked(best) if &best == latest_version
            )
        {
            self.metadata_edge_miss_latest_matches_pick_count = self
                .metadata_edge_miss_latest_matches_pick_count
                .saturating_add(1);
            if direct {
                self.metadata_edge_miss_latest_matches_pick_direct_count = self
                    .metadata_edge_miss_latest_matches_pick_direct_count
                    .saturating_add(1);
            }
            if version_doc_policy_eligible {
                self.metadata_edge_miss_latest_matches_pick_version_doc_policy_eligible_count =
                    self.metadata_edge_miss_latest_matches_pick_version_doc_policy_eligible_count
                        .saturating_add(1);
                if direct {
                    self.metadata_edge_miss_latest_matches_pick_version_doc_policy_eligible_direct_count =
                        self.metadata_edge_miss_latest_matches_pick_version_doc_policy_eligible_direct_count
                            .saturating_add(1);
                }
            }
        }
    }
}

pub(super) struct MetadataEdgeMissLatest<'a> {
    pub(super) canonical: &'a CanonicalKey,
    pub(super) range: &'a NpmRange,
    pub(super) info: &'a CachedPackageInfo,
    pub(super) latest_version: Option<&'a NpmVersion>,
    /// The package is read from the public npm registry.
    pub(super) public_npm: bool,
    pub(super) policy: &'a ResolverPolicy,
    pub(super) compare_policy_pick: bool,
}

pub(super) struct PendingRootConstraints {
    remaining: AHashMap<CanonicalKey, usize>,
    deferred: AHashMap<CanonicalKey, Vec<Edge>>,
    undeclared_root_names: HashSet<String>,
}

impl PendingRootConstraints {
    pub(super) fn from_task_queue(
        task_queue: &VecDeque<Edge>,
        undeclared_root_names: &HashSet<String>,
    ) -> Self {
        let mut remaining = AHashMap::with_capacity(task_queue.len());
        for edge in task_queue
            .iter()
            .filter(|edge| edge.parent == 0 && !undeclared_root_names.contains(&edge.local_name))
        {
            *remaining.entry(edge.canonical.clone()).or_insert(0) += 1;
        }
        Self {
            remaining,
            deferred: AHashMap::new(),
            undeclared_root_names: undeclared_root_names.clone(),
        }
    }

    fn is_declared_root(&self, edge: &Edge) -> bool {
        edge.parent == 0 && !self.undeclared_root_names.contains(&edge.local_name)
    }

    pub(super) fn defer_if_root_pending(&mut self, edge: Edge) -> Option<Edge> {
        if self.is_declared_root(&edge)
            || self.remaining.is_empty()
            || !self.remaining.contains_key(&edge.canonical)
        {
            return Some(edge);
        }
        self.deferred
            .entry(edge.canonical.clone())
            .or_default()
            .push(edge);
        None
    }

    pub(super) fn complete_root_edge(&mut self, edge: &Edge, task_queue: &mut VecDeque<Edge>) {
        if !self.is_declared_root(edge) {
            return;
        }
        let Some(count) = self.remaining.get_mut(&edge.canonical) else {
            return;
        };
        *count -= 1;
        if *count != 0 {
            return;
        }
        self.remaining.remove(&edge.canonical);
        if let Some(edges) = self.deferred.remove(&edge.canonical) {
            for deferred in edges.into_iter().rev() {
                task_queue.push_front(deferred);
            }
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.remaining.is_empty() && self.deferred.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MetadataEdgeMissRangeShape {
    Exact,
    Star,
    Caret,
    Tilde,
    Comparator,
    Complex,
    Other,
}

fn metadata_edge_miss_range_shape(range: &NpmRange) -> MetadataEdgeMissRangeShape {
    let raw = range.raw().trim();
    if raw == "*" || raw == "latest" {
        return MetadataEdgeMissRangeShape::Star;
    }
    if NpmVersion::parse(raw).is_ok() {
        return MetadataEdgeMissRangeShape::Exact;
    }
    if raw.contains("||") || raw.contains(" - ") {
        return MetadataEdgeMissRangeShape::Complex;
    }
    if raw.contains(' ') || raw.contains(',') {
        return MetadataEdgeMissRangeShape::Complex;
    }
    if raw.starts_with('^') {
        return MetadataEdgeMissRangeShape::Caret;
    }
    if raw.starts_with('~') {
        return MetadataEdgeMissRangeShape::Tilde;
    }
    if raw.starts_with('<') || raw.starts_with('>') || raw.starts_with('=') {
        return MetadataEdgeMissRangeShape::Comparator;
    }
    MetadataEdgeMissRangeShape::Other
}

/// Carrier for the per-pass mutable state. Keeps the dispatch loop
/// readable by bundling the four coupled collections into one place.
pub(super) struct ResolveState {
    /// Root deps from `package.json`. Stored so we can reconstruct
    /// each root edge's range when seeding.
    pub(super) root_deps: HashMap<String, String>,
    pub(super) own_peers: std::collections::BTreeMap<String, Vec<String>>,
    pub(super) optional_root_names: HashSet<String>,
    pub(super) root_package: Option<(String, NpmVersion)>,
    /// Edge work queue. Drained by the main loop.
    pub(super) task_queue: VecDeque<Edge>,
    /// Resolved nodes indexed by canonical → list of `(version,
    /// node_id)` pairs. When an edge wants the same
    /// canonical, we walk this list looking for an existing version
    /// whose range satisfies; reuse if found, else allocate a new
    /// node and append. Per-canonical lists are tiny in practice
    /// (1-2 entries even on big trees), so the linear scan is cheap.
    pub(super) resolved: AHashMap<CanonicalKey, Vec<(NpmVersion, NodeId)>>,
    /// Declared root-dependency nodes indexed by canonical for O(1) lookup in
    /// `newest_satisfying_root_node` instead of scanning all root children.
    pub(super) declared_root_nodes: AHashMap<CanonicalKey, Vec<NodeId>>,
    /// Set of child node IDs already linked from the root node (node 0) so
    /// optional-edge deduplication stays O(1) on large workspaces.
    pub(super) root_children_set: AHashSet<NodeId>,
    /// Resolved nodes in declaration order. `nodes[i].id == i`.
    pub(super) nodes: Vec<ResolvedNodeBuilder>,
    /// Set of `(canonical, version, from_local_override)` triples whose declared
    /// deps have already been enqueued as edges.
    pub(super) children_enqueued: AHashSet<(CanonicalKey, NpmVersion, bool)>,
    /// Nodes selected from `CachedPackageInfo::local_override_manifests` via a
    /// matching local (`link:`/`file:`) override.
    pub(super) local_override_nodes: AHashSet<NodeId>,
    /// Redirected alias edges (`(parent, local_name)`) targeting a
    /// `LocalVersion` that should resolve from `local_override_manifests`
    /// when present.
    pub(super) local_override_alias_edges: AHashSet<(NodeId, String)>,
    /// Transitive edges redirected by an `npm:` alias override (either
    /// unconditionally in `enqueue_children` or conditionally in `process_edge`),
    /// indexed by parent node for O(1) membership checks.
    pub(super) alias_override_edges: AHashMap<NodeId, AHashSet<String>>,
    /// Exact sequence of pre-redirect canonical names (and optional natural
    /// versions evaluated on conditional alias hops) actually traversed for
    /// transitive edges redirected by manifest `npm:` aliases or alias overrides.
    pub(super) edge_canonical_hops:
        AHashMap<NodeId, AHashMap<String, Vec<crate::policy::EdgeCanonicalHop>>>,
    /// Count of optional deps skipped because no platform-compatible version
    /// satisfied the declared range. Surfaced in `ResolveResult.platform_skipped`
    /// for the install pipeline's `--json` output.
    pub(super) platform_skipped: usize,
    /// Root-level npm alias map. Populated during [`Self::seed_root_edges`]
    /// when a root dep declares `"local": "npm:target@range"`: keyed by
    /// `local` (the alias name the consumer wrote), valued by `target` (the
    /// real registry identity). Drained into `ResolveResult.root_aliases` at
    /// the end of each resolver arm so the install pipeline can build
    /// `node_modules/<local>/` symlinks pointing at the target's content.
    pub(super) root_aliases: HashMap<String, String>,
    pub(super) alias_redirect_counts: Option<Box<AHashMap<(NodeId, String), u8>>>,
    /// Parsed override set. [`process_edge`] consults
    /// `overrides.find_match` against (canonical, natural_version,
    /// parent_ctx) for every edge with a natural selection; on hit,
    /// [`apply_override_target_greedy`] produces the forced version and an
    /// [`OverrideHit`] is recorded if that version changed. `take_hits()`
    /// drains the trace into `ResolveResult.applied_overrides` at the tail of
    /// each resolver arm.
    pub(super) overrides: OverrideSet,
    /// Overrides matched while rescuing a non-registry exotic subdep so
    /// [`process_edge_with_preferred`] applies them once with `from_version: None`.
    pub(super) rescued_exotic_overrides:
        HashMap<NodeId, Vec<(String, crate::overrides::OverrideEntry)>>,
    /// Reverse parent adjacency indexed by child `NodeId` for upward BFS peer
    /// scope lookup.
    pub(super) node_parents: Vec<Vec<NodeId>>,
    /// Ambient peer providers already selected in earlier drain passes, keyed
    /// by `(canonical, from_local_override)`. Acts as a singleton guard so
    /// conflicting required peer majors reuse the established provider and
    /// emit a `PeerConflictReport` rather than silently synthesizing a second
    /// major version.
    pub(super) ambient_peer_providers: AHashMap<(CanonicalKey, bool), (NpmVersion, Option<NodeId>)>,
    /// Optional peer requirements left unbound during earlier drain passes,
    /// re-checked after the fixed-point loop against providers that entered the graph later.
    pub(super) deferred_optional_peers: Vec<PeerRequirement>,
    /// Post-override peer requirements observed during peer drain, retained
    /// for post-fixed-point peer-context node splitting when multi-version peers exist.
    pub(super) recorded_peer_requirements: Vec<PeerRequirement>,
    /// Reusable generation-stamped BFS buffers for upward ancestor peer search.
    pub(super) ancestor_bfs_scratch: super::peer_scope::PeerAncestorScratch,
    /// Per-consumer record of every `peerDependencies` entry observed during
    /// the walk. **Collected here, never enqueued onto [`Self::task_queue`].**
    /// Peers are intentionally distinct from regular deps: they map to
    /// `ResolvedPackage.peers` (not `dependencies`), and the v2 store's
    /// graph-key derivation depends on that separation — peer pinning is
    /// folded into the graph key so two installs with the same dep tree but
    /// different peer ranges produce distinct `links/<key>/` entries. If we
    /// silently smuggled peers in as `n.children` edges, peer-divergent
    /// installs would share a single link entry and contaminate each other's
    /// `node_modules/`.
    pub(super) peer_requirements: Vec<PeerRequirement>,
    pub(super) removed_peers: HashSet<(lpm_common::ResolutionNodeId, String)>,
    pub(super) peer_bindings: AHashMap<NodeId, AHashMap<String, NodeId>>,
    pub(super) pending_peer_bindings:
        AHashMap<(CanonicalKey, NpmVersion, bool), Vec<(NodeId, String)>>,
    /// Canonical names of packages the peer-drain pass synthesized as
    /// ambient root-scoped installs. Drained into
    /// `ResolveResult.ambient_peer_installs` at each arm's tail. The install
    /// pipeline reads this set to surface ambient peers at the project's
    /// `node_modules/<name>/` top level — without it, the auto-installed peer
    /// extracts into the global store but never gets a project-side symlink.
    ///
    /// Sorted alphabetically before drain for deterministic output.
    pub(super) ambient_peer_installs: Vec<String>,
    pub(super) synthesized_ambient_peer_roots: AHashSet<String>,
    /// Tracks canonical packages whose public root slot was claimed only by a
    /// consumer-scoped peer override in an earlier pass, so a later normal peer
    /// provider (whether registry or local override) can reclaim the public root
    /// slot while a second scoped override uses an internal secondary slot.
    pub(super) scoped_override_root_claims: AHashSet<CanonicalKey>,
    pub(super) ambient_only_root_names: HashSet<String>,
    pub(super) non_materializable_ambient_roots: AHashSet<String>,
    pub(super) optional_edges: AHashSet<(NodeId, NodeId)>,
    /// Peer-group conflicts the drain resolved best-effort. Each entry
    /// corresponds to one canonical whose required consumer ranges were
    /// pairwise-incompatible: lpm picked the version satisfying the most
    /// consumers, recorded the unsatisfied ones here, and continued. Drained
    /// into `ResolveResult.peer_conflicts` at the arm tail; install pipeline
    /// prints a single warning per entry. Empty when no peer group needed
    /// best-effort fallback.
    pub(super) peer_conflicts: Vec<PeerConflictReport>,
    /// Failures on edges that were optional only through their parent,
    /// held until the graph is complete because a required path can still
    /// reach that parent.
    deferred_optional_failures: Vec<DeferredOptionalFailure>,
    /// Per-run peer resolution cache. Keyed by peer canonical plus a
    /// stable hash of the sorted parent peer context so repeated peer-drain
    /// passes don't recompute the same manifest decision.
    pub(super) peer_resolution_cache:
        dashmap::DashMap<PeerResolutionCacheKey, CachedPeerResolution>,
    /// Per-run memoization for parsed npm semver ranges (e.g. `^18.0.0`, `*`,
    /// `^1.0.0`) that recur hundreds of times across a dependency graph.
    range_parse_cache: AHashMap<String, NpmRange>,
    pub(super) include_optional_dependencies: bool,
    pub(super) policy: ResolverPolicy,
    /// The version ranges the workspace's packages declare, preferred for a
    /// peer the resolution installs.
    pub(super) workspace_specs: Option<Arc<crate::resolve::WorkspaceSpecs>>,
    /// See [`crate::resolve::RootDependencies::with_undeclared_names`].
    pub(super) undeclared_root_names: HashSet<String>,
    /// Registry dependencies promoted from `file:`/`git:`/`tarball:` packages
    /// alongside their immediate source parent `(name, version)` contexts.
    pub(super) promoted_source_parents: HashMap<String, Vec<(String, Option<NpmVersion>)>>,
    pub(super) promoted_non_direct_names: HashSet<String>,
    pub(super) union_declarations: Option<crate::resolve::UnionDeclarations>,
    pub(super) work_stats: ResolveWorkStats,
    pub(super) peer_work_stats: PeerWorkStats,
    selected_package_tx: Option<tokio::sync::mpsc::Sender<SelectedPackageEvent>>,
    pub(super) pending_selected_packages: VecDeque<SelectedPackageEvent>,
}

fn parse_registry_spec_in(
    cache: &mut AHashMap<String, NpmRange>,
    raw: &str,
) -> Result<NpmRange, String> {
    if let Some(cached) = cache.get(raw) {
        return Ok(cached.clone());
    }
    let parsed = NpmRange::parse_registry_spec(raw)?;
    if cache.len() < 4096 {
        cache.insert(raw.to_owned(), parsed.clone());
    }
    Ok(parsed)
}

/// In-flight resolved node — accumulated during the loop, finalized
/// at `into_resolved_packages` time.
#[derive(Debug)]
pub(super) struct ResolvedNodeBuilder {
    pub(super) canonical: CanonicalKey,
    pub(super) version: NpmVersion,
    pub(super) optional: bool,
    pub(super) self_platform_compatible: bool,
    pub(super) host_materializable: bool,
    pub(super) deferred_selected_event: Option<Box<SelectedPackageEvent>>,
    /// Edges going OUT of this node: (local_name, child_node_id).
    pub(super) children: Vec<(String, NodeId)>,
}

impl ResolveState {
    #[inline]
    pub(super) fn is_alias_override_edge(&self, edge: &Edge) -> bool {
        self.alias_override_edges
            .get(&edge.parent)
            .is_some_and(|names| names.contains(&edge.local_name))
    }

    #[inline]
    pub(super) fn record_edge_canonical_hop(
        &mut self,
        parent: NodeId,
        local_name: &str,
        hop: CanonicalKey,
        natural_version: Option<NpmVersion>,
    ) {
        let hop_entry = (hop, natural_version);
        let hops = self
            .edge_canonical_hops
            .entry(parent)
            .or_default()
            .entry(local_name.to_owned())
            .or_default();
        if let Some(slot) = hops
            .iter_mut()
            .find(|(c, nat)| c == &hop_entry.0 && nat.is_none())
        {
            slot.1 = hop_entry.1;
        } else if !hops.contains(&hop_entry) {
            hops.push(hop_entry);
        }
    }

    #[inline]
    pub(super) fn edge_canonical_hops_for(
        &self,
        edge: &Edge,
    ) -> &[crate::policy::EdgeCanonicalHop] {
        if self.edge_canonical_hops.is_empty() {
            return &[];
        }
        self.edge_canonical_hops
            .get(&edge.parent)
            .and_then(|names| names.get(&edge.local_name))
            .map_or(&[], Vec::as_slice)
    }

    #[cfg(test)]
    pub(super) fn new(root_deps: HashMap<String, String>, overrides: OverrideSet) -> Self {
        Self::new_with_options(root_deps, overrides, true)
    }

    #[cfg(test)]
    pub(super) fn new_with_options(
        root_deps: HashMap<String, String>,
        overrides: OverrideSet,
        include_optional_dependencies: bool,
    ) -> Self {
        Self::new_with_options_and_policy(
            root_deps,
            overrides,
            include_optional_dependencies,
            ResolverPolicy::default(),
        )
    }

    #[cfg(test)]
    pub(super) fn new_with_options_and_policy(
        root_deps: HashMap<String, String>,
        overrides: OverrideSet,
        include_optional_dependencies: bool,
        policy: ResolverPolicy,
    ) -> Self {
        Self::new_with_root_dependencies_and_policy(
            crate::resolve::RootDependencies::required(root_deps),
            overrides,
            include_optional_dependencies,
            policy,
        )
    }

    pub(super) fn new_with_root_dependencies_and_policy(
        root_dependencies: crate::resolve::RootDependencies,
        overrides: OverrideSet,
        include_optional_dependencies: bool,
        policy: ResolverPolicy,
    ) -> Self {
        let crate::resolve::RootDependencies {
            dependencies: root_deps,
            optional_names: optional_root_names,
            workspace_specs,
            undeclared_names: undeclared_root_names,
            promoted_source_parents,
            promoted_non_direct_names,
            union_declarations,
            root_package,
            external_peer_providers: _,
            own_peers,
        } = root_dependencies;
        ResolveState {
            root_deps,
            own_peers,
            optional_root_names,
            root_package,
            task_queue: VecDeque::with_capacity(256),
            resolved: AHashMap::with_capacity(512),
            declared_root_nodes: AHashMap::with_capacity(64),
            root_children_set: AHashSet::with_capacity(64),
            nodes: Vec::with_capacity(512),
            children_enqueued: AHashSet::with_capacity(512),
            local_override_nodes: AHashSet::new(),
            local_override_alias_edges: AHashSet::new(),
            alias_override_edges: AHashMap::new(),
            edge_canonical_hops: AHashMap::new(),
            platform_skipped: 0,
            root_aliases: HashMap::new(),
            alias_redirect_counts: None,
            overrides,
            rescued_exotic_overrides: HashMap::new(),
            // Most installs declare zero peers at any given level. Even
            // bench/fixture-large produces ~10s of total peer entries
            // across 250+ packages. Start small; Vec::push amortizes.
            node_parents: Vec::with_capacity(512),
            ambient_peer_providers: AHashMap::new(),
            deferred_optional_peers: Vec::new(),
            recorded_peer_requirements: Vec::new(),
            ancestor_bfs_scratch: super::peer_scope::PeerAncestorScratch::default(),
            peer_requirements: Vec::new(),
            removed_peers: HashSet::new(),
            peer_bindings: AHashMap::new(),
            pending_peer_bindings: AHashMap::new(),
            // Typically 0 (most installs don't need ambient peer
            // synthesis). Allocated lazily on first push.
            ambient_peer_installs: Vec::new(),
            synthesized_ambient_peer_roots: AHashSet::new(),
            scoped_override_root_claims: AHashSet::new(),
            ambient_only_root_names: HashSet::new(),
            non_materializable_ambient_roots: AHashSet::new(),
            optional_edges: AHashSet::new(),
            // Typically 0 (most installs have a clean peer graph).
            // Allocated lazily on first conflict.
            peer_conflicts: Vec::new(),
            deferred_optional_failures: Vec::new(),
            peer_resolution_cache: dashmap::DashMap::with_capacity(64),
            range_parse_cache: AHashMap::with_capacity(128),
            include_optional_dependencies,
            policy,
            workspace_specs,
            undeclared_root_names,
            promoted_source_parents,
            promoted_non_direct_names,
            union_declarations,
            work_stats: ResolveWorkStats::default(),
            peer_work_stats: PeerWorkStats::default(),
            selected_package_tx: None,
            pending_selected_packages: VecDeque::new(),
        }
    }

    pub(super) fn parse_registry_spec_cached(&mut self, raw: &str) -> Result<NpmRange, String> {
        parse_registry_spec_in(&mut self.range_parse_cache, raw)
    }

    pub(super) fn set_selected_package_tx(
        &mut self,
        tx: Option<tokio::sync::mpsc::Sender<SelectedPackageEvent>>,
    ) {
        self.selected_package_tx = tx;
    }

    pub(super) fn record_exact_peer_binding(
        &mut self,
        consumer: NodeId,
        local_name: String,
        target: NodeId,
    ) {
        if consumer == 0 && self.union_declarations.is_none() {
            if let Some(root) = self.nodes.first_mut() {
                if let Some(slot) = root.children.iter_mut().find(|(k, _)| k == &local_name) {
                    slot.1 = target;
                } else {
                    root.children.push((local_name.clone(), target));
                }
            }
            self.record_parent_edge(0, target);
            if !self.root_deps.contains_key(&local_name) {
                if !self.ambient_peer_installs.iter().any(|n| n == &local_name) {
                    self.ambient_peer_installs.push(local_name.clone());
                }
                if let Some(target_node) = self.nodes.get(target as usize) {
                    let target_canonical = target_node.canonical.as_canonical_cow().into_owned();
                    if local_name != target_canonical {
                        self.root_aliases
                            .entry(local_name.clone())
                            .or_insert(target_canonical);
                    }
                }
            }
        }
        self.peer_bindings
            .entry(consumer)
            .or_default()
            .insert(local_name, target);
    }

    pub(super) fn record_pending_peer_binding(
        &mut self,
        consumer: NodeId,
        local_name: String,
        canonical: CanonicalKey,
        version: NpmVersion,
        from_local_override: bool,
    ) {
        self.pending_peer_bindings
            .entry((canonical, version, from_local_override))
            .or_default()
            .push((consumer, local_name));
    }

    pub(super) fn record_parent_edge(&mut self, parent: NodeId, child: NodeId) {
        let idx = child as usize;
        if self.node_parents.len() <= idx {
            self.node_parents.resize_with(idx + 1, Vec::new);
        }
        let parents = &mut self.node_parents[idx];
        if !parents.contains(&parent) {
            parents.push(parent);
        }
    }

    pub(super) fn resolve_pending_peer_bindings(
        &mut self,
        canonical: &CanonicalKey,
        version: &NpmVersion,
        from_local_override: bool,
        target: NodeId,
    ) {
        if let Some((ambient_ver, slot)) = self
            .ambient_peer_providers
            .get_mut(&(canonical.clone(), from_local_override))
            && ambient_ver == version
        {
            *slot = Some(target);
        }
        let Some(bindings) = self.pending_peer_bindings.remove(&(
            canonical.clone(),
            version.clone(),
            from_local_override,
        )) else {
            return;
        };
        for (consumer, local_name) in bindings {
            self.record_exact_peer_binding(consumer, local_name, target);
        }
    }

    pub(super) fn build_selected_package_event(
        canonical: &CanonicalKey,
        version: &NpmVersion,
        info: &CachedPackageInfo,
        optional: bool,
    ) -> SelectedPackageEvent {
        let version = version.to_string();
        SelectedPackageEvent {
            name: canonical.to_string(),
            version: version.clone(),
            is_lpm: matches!(canonical, CanonicalKey::Lpm { .. }),
            tarball_url: info.tarball_url(&version).map(str::to_owned),
            integrity: info.integrity(&version).map(str::to_owned),
            unpacked_size: info.unpacked_size(&version),
            platform: info.platform(&version),
            node_engine: info.node_engine(&version).map(str::to_owned),
            optional,
        }
    }

    pub(super) fn send_selected_event(&mut self, event: SelectedPackageEvent) {
        let Some(tx) = &self.selected_package_tx else {
            return;
        };
        if !self.pending_selected_packages.is_empty() {
            self.pending_selected_packages.push_back(event);
            return;
        }
        match tx.try_send(event) {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(event)) => {
                self.pending_selected_packages.push_back(event);
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {}
        }
    }

    pub(super) fn has_selected_package_tx(&self) -> bool {
        self.selected_package_tx.is_some()
    }

    pub(super) fn emit_selected_package(
        &mut self,
        canonical: &CanonicalKey,
        version: &NpmVersion,
        info: &CachedPackageInfo,
        optional: bool,
    ) {
        if self.selected_package_tx.is_none() {
            return;
        }
        let event = Self::build_selected_package_event(canonical, version, info, optional);
        self.send_selected_event(event);
    }

    pub(super) async fn flush_selected_packages(&mut self) {
        let Some(tx) = self.selected_package_tx.as_ref() else {
            self.pending_selected_packages.clear();
            return;
        };
        while let Some(event) = self.pending_selected_packages.pop_front() {
            if tx.send(event).await.is_err() {
                self.pending_selected_packages.clear();
                break;
            }
        }
    }

    /// Seed the queue with one Edge per root dependency. The pseudo-node
    /// with id=0 represents the project root; its children are tracked
    /// in the resolved-tree edges but it has no version of its own and
    /// is filtered out at `into_resolved_packages` time, matching
    /// PubGrub's `format_solution` (which filters `pkg.is_root()`).
    pub(super) fn seed_root_edges(&mut self) -> Result<(), ResolveError> {
        // Insert the root pseudo-node so child edges have a parent id.
        // It carries a sentinel canonical (`Root`) and a placeholder
        // version. Filtered out at `into_resolved_packages`.
        self.nodes.push(ResolvedNodeBuilder {
            canonical: CanonicalKey::Root,
            version: NpmVersion::new(0, 0, 0),
            optional: false,
            self_platform_compatible: true,
            host_materializable: true,
            deferred_selected_event: None,
            children: Vec::new(),
        });
        // Root carries a sentinel canonical; it's never queried by an
        // edge's `process_edge` (no edge has CanonicalKey::Root as its
        // target). Kept in the map for symmetry with the rest of the
        // resolved-tree shape.
        self.resolved
            .insert(CanonicalKey::Root, vec![(NpmVersion::new(0, 0, 0), 0)]);
        // Root-level alias rewrite: if the consumer's package.json declares
        // `"local": "npm:target@range"`, the resolver must (a) key the
        // canonical on `target` (the real registry identity) so metadata
        // fetch + version resolution hit the right package, (b) parse the
        // inner range, and (c) record `local → target` in
        // `self.root_aliases` so the install pipeline can build
        // `node_modules/<local>/` from the target's content.
        let mut entries: Vec<_> = self.root_deps.iter().collect();
        entries.sort_by_key(|(name, _)| (self.undeclared_root_names.contains(*name), *name));
        for (name, range_str) in entries {
            let optional = self.optional_root_names.contains(name);
            if optional && !self.include_optional_dependencies {
                continue;
            }
            let (mut canonical_name, mut effective_range) =
                match crate::ranges::parse_npm_alias(range_str) {
                    Some(alias) => {
                        self.root_aliases.insert(name.clone(), alias.target.clone());
                        (alias.target, alias.range)
                    }
                    None => (name.clone(), range_str.clone()),
                };
            if self.overrides.has_aliases()
                && !self.promoted_source_parents.contains_key(name)
                && let Some(entry) =
                    self.overrides
                        .find_unconditional_alias(&canonical_name, None, None)
                && let Some((alias_pkg, alias_target)) = entry.target.as_alias()
            {
                let hit = OverrideHit::aliased(entry, canonical_name.clone(), None, None);
                self.overrides.record_hit(hit);
                if alias_pkg != name {
                    self.root_aliases
                        .insert(name.clone(), alias_pkg.to_string());
                } else {
                    self.root_aliases.remove(name);
                }
                canonical_name = alias_pkg.to_string();
                effective_range = match alias_target.as_workspace_or_local_version() {
                    Some(version) => {
                        if alias_target.is_local_version() {
                            self.local_override_alias_edges.insert((0, name.clone()));
                        }
                        version.to_string()
                    }
                    None => alias_target.raw().to_string(),
                };
            }
            let canonical = CanonicalKey::from_dep_name(&canonical_name);
            // `workspace:<rest>` must be rewritten upstream by
            // `lpm-workspace` before reaching the resolver.
            // If a raw `workspace:` slips through (e.g., a future
            // refactor drops the upstream layer or a manifest is
            // hand-edited), `NpmRange::parse` would fail with an
            // opaque semver error. This guard surfaces the actual
            // diagnosis to the maintainer.
            if is_workspace_specifier(&effective_range) {
                return Err(ResolveError::Internal(format!(
                    "root dep {name}: range '{}' uses the \
                     `workspace:` protocol, which must be resolved by \
                     `lpm-workspace` before reaching the resolver. This is \
                     an internal bug — please file an issue at \
                     https://github.com/lpm-dev/rust-client/issues",
                    crate::spec_without_url_secrets(&effective_range)
                )));
            }
            let range = parse_registry_spec_in(&mut self.range_parse_cache, &effective_range)
                .map_err(|e| {
                    ResolveError::Internal(format!(
                        "failed to parse range for root dep {name}: {e}"
                    ))
                })?;
            if self.overrides.has_removals() {
                let canonical_name = canonical.as_canonical_cow();
                if let Some(parents) = self.promoted_source_parents.get(name) {
                    if let Some((entry, parent_name)) = Self::match_promoted_unconditional_removal(
                        &self.overrides,
                        &canonical_name,
                        parents,
                    ) {
                        if parents.is_empty() {
                            let hit = OverrideHit::removed(
                                entry,
                                canonical_name.into_owned(),
                                None,
                                parent_name,
                            );
                            self.overrides.record_hit(hit);
                        } else {
                            for (p_name, p_ver) in parents {
                                if let Some(p_entry) = self.overrides.find_unconditional_removal(
                                    &canonical_name,
                                    Some(p_name.as_str()),
                                    p_ver.as_ref(),
                                ) {
                                    let hit = OverrideHit::removed(
                                        p_entry,
                                        canonical_name.as_ref().to_owned(),
                                        None,
                                        Some(p_name.as_str()),
                                    )
                                    .with_parent_version(p_ver.as_ref());
                                    self.overrides.record_hit(hit);
                                }
                            }
                        }
                        continue;
                    }
                } else if self.undeclared_root_names.contains(name) {
                    if let Some(entry) =
                        self.overrides
                            .find_unconditional_removal(&canonical_name, None, None)
                    {
                        let hit =
                            OverrideHit::removed(entry, canonical_name.into_owned(), None, None)
                                .with_root_slot(Some(name.as_str()));
                        self.overrides.record_hit(hit);
                        continue;
                    }
                } else if let Some(entry) =
                    self.overrides
                        .find_unconditional_removal(&canonical_name, None, None)
                {
                    return Err(ResolveError::Resolution(Box::new(ResolutionErrorContext {
                        package: canonical_name.into_owned(),
                        requested: range.to_string(),
                        dependency: name.clone(),
                        required_by: Some("project root".to_string()),
                        kind: ResolutionFailureKind::PolicyBlocked,
                        reason: format!(
                            "cannot remove direct dependency `{name}` via override `{}` (`\"-\"`); remove it from package.json instead",
                            entry.raw_key,
                        ),
                        available_versions: None,
                        newest_version: None,
                        derivation: None,
                    })));
                }
            }
            self.task_queue.push_back(Edge {
                parent: 0,
                local_name: name.clone(),
                canonical,
                range,
                behavior: DepBehavior {
                    peer: false,
                    optional,
                    from_local_override: false,
                },
            });
        }

        // Seed project-owned required peerDependencies as consumer-0 peer
        // requirements so they participate in ambient peer resolution and
        // version intersection without becoming `is_direct = true` roots.
        for (peer_name, specs) in &self.own_peers {
            for raw_spec in specs {
                let (canonical_name, effective_range) =
                    match crate::ranges::parse_npm_alias(raw_spec) {
                        Some(alias) => (alias.target, alias.range),
                        None => (peer_name.clone(), raw_spec.clone()),
                    };
                if is_workspace_specifier(&effective_range) {
                    continue;
                }
                let Ok(range) =
                    parse_registry_spec_in(&mut self.range_parse_cache, &effective_range)
                else {
                    continue;
                };
                self.peer_requirements.push(PeerRequirement {
                    consumer: 0,
                    peer_name: peer_name.clone(),
                    canonical: CanonicalKey::from_dep_name(&canonical_name),
                    range,
                    optional: false,
                    range_overridden: false,
                    from_local_override: false,
                });
            }
        }
        Ok(())
    }

    fn match_promoted_unconditional_removal<'a>(
        overrides: &'a OverrideSet,
        canonical_name: &str,
        parents: &'a [(String, Option<NpmVersion>)],
    ) -> Option<(&'a crate::overrides::OverrideEntry, Option<&'a str>)> {
        if parents.is_empty() {
            return overrides
                .find_unconditional_removal(canonical_name, None, None)
                .map(|entry| (entry, None));
        }
        let mut best: Option<((bool, u8, u8), &'a crate::overrides::OverrideEntry, &'a str)> = None;
        for (parent_name, parent_version) in parents {
            let entry = overrides.find_unconditional_removal(
                canonical_name,
                Some(parent_name.as_str()),
                parent_version.as_ref(),
            )?;
            let key = entry.precedence_key();
            if best.is_none_or(|(best_key, _, _)| key > best_key) {
                best = Some((key, entry, parent_name.as_str()));
            }
        }
        best.map(|(_, entry, parent)| (entry, Some(parent)))
    }

    pub(super) fn root_resolutions(&self) -> HashMap<String, RootResolution> {
        let Some(root) = self.nodes.first() else {
            return HashMap::new();
        };
        let ambient_set: Option<AHashSet<&str>> =
            (!self.ambient_peer_installs.is_empty()).then(|| {
                self.ambient_peer_installs
                    .iter()
                    .map(String::as_str)
                    .collect()
            });
        let mut resolutions = HashMap::with_capacity(self.root_deps.len());
        for (local_name, node_id) in &root.children {
            let is_manifest_root = self.root_deps.contains_key(local_name);
            let is_ambient_peer = ambient_set
                .as_ref()
                .is_some_and(|set| set.contains(local_name.as_str()));
            if (!is_manifest_root && !is_ambient_peer)
                || resolutions.contains_key(local_name)
                || self.ambient_only_root_names.contains(local_name)
            {
                continue;
            }
            let Some(selected) = self.nodes.get(*node_id as usize) else {
                continue;
            };
            resolutions.insert(
                local_name.clone(),
                RootResolution {
                    target: lpm_common::ResolutionNodeId::new(*node_id),
                    package: selected.canonical.to_string(),
                    version: selected.version.to_string(),
                },
            );
        }
        resolutions
    }

    /// Convert the in-flight builders into the public
    /// `Vec<ResolvedPackage>`. Mirrors `format_solution`.
    pub(super) fn into_resolved_packages(
        self,
        cache: &HashMap<CanonicalKey, Arc<CachedPackageInfo>>,
        _root_aliases: &HashMap<String, String>,
    ) -> Vec<ResolvedPackage> {
        let root_resolutions = self.root_resolutions();
        let root_dependencies = crate::resolve::RootDependencies::with_optional_names(
            self.root_deps,
            self.optional_root_names,
        )
        .with_own_peers(self.own_peers);
        let has_override_aliases = self.overrides.has_aliases();
        let peer_bindings = self.peer_bindings;
        let local_override_nodes = self.local_override_nodes;
        let policy = self.policy;
        let nodes = self.nodes;
        let id_to_version: Vec<String> = nodes.iter().map(|n| n.version.to_string()).collect();
        let id_to_canonical: Vec<String> = if has_override_aliases || !peer_bindings.is_empty() {
            nodes
                .iter()
                .map(|n| n.canonical.as_canonical_cow().into_owned())
                .collect()
        } else {
            Vec::new()
        };

        let mut out: Vec<ResolvedPackage> = nodes
            .into_iter()
            .enumerate()
            .filter(|(_, n)| !matches!(n.canonical, CanonicalKey::Root))
            .map(|(node_index, n)| {
                let pkg = canonical_to_resolver_package(&n.canonical);
                let ver_str = &id_to_version[node_index];
                let selected_peer_bindings = peer_bindings.get(&(node_index as NodeId));
                let resolution_id = lpm_common::ResolutionNodeId::new(node_index as NodeId);
                let is_local_override = local_override_nodes.contains(&(node_index as NodeId));
                let cached_info = cache.get(&n.canonical).map(|info| {
                    if is_local_override {
                        info.local_override_info().unwrap_or(info.as_ref())
                    } else {
                        info.as_ref()
                    }
                });
                let version_view = cached_info.and_then(|info| info.version_view(ver_str));

                // Sort each parent's dependency list by local_name for
                // byte-identical lockfile output across resolver arms.
                // On the walker arm, n.children is already alphabetic by
                // virtue of `enqueue_child_deps` pre-sorting + FIFO
                // task_queue + serial process_edge. Under fusion, parked
                // edges resume in manifest-arrival order so n.children's
                // insertion order is non-deterministic w.r.t. names. The
                // sort makes the alphabetic invariant explicit and
                // arm-independent.
                let mut dependencies: Vec<(String, String)> = n
                    .children
                    .iter()
                    .map(|(local, child_id)| {
                        let child_ver = id_to_version[*child_id as usize].clone();
                        (local.clone(), child_ver)
                    })
                    .collect();
                dependencies.sort_by(|a, b| a.0.cmp(&b.0));
                let dependency_targets = n
                    .children
                    .iter()
                    .map(|(local, child_id)| {
                        (local.clone(), lpm_common::ResolutionNodeId::new(*child_id))
                    })
                    .collect();

                let mut optional_dependencies = HashSet::new();
                let mut aliases = HashMap::new();
                if let Some(view) = version_view {
                    let has_aliases = view.has_dependency_aliases();
                    let alive_locals: Option<HashSet<&str>> =
                        has_aliases.then(|| dependencies.iter().map(|(l, _)| l.as_str()).collect());
                    for dep in view.dependencies() {
                        if dep.optional {
                            optional_dependencies.insert(dep.name.to_owned());
                        }
                        if let Some(alias) = dep.alias
                            && alive_locals
                                .as_ref()
                                .is_some_and(|alive| alive.contains(dep.name))
                        {
                            aliases.insert(dep.name.to_owned(), alias.to_owned());
                        }
                    }
                }
                if has_override_aliases {
                    for (local_name, child_id) in &n.children {
                        let child_canonical = &id_to_canonical[*child_id as usize];
                        if child_canonical != local_name {
                            aliases.insert(local_name.clone(), child_canonical.clone());
                        } else {
                            aliases.remove(local_name);
                        }
                    }
                }

                let (tarball_url, integrity, platform, node_engine) = version_view.map_or_else(
                    || (None, None, None, None),
                    |view| {
                        (
                            view.tarball_url().map(str::to_owned),
                            view.integrity().map(str::to_owned),
                            view.platform(),
                            view.node_engine().map(str::to_owned),
                        )
                    },
                );

                // Surface resolved peers per package so the v2 GraphKey
                // can fold them in. The resolved-versions lookup is built
                // from the same node table.
                let peers: Vec<lpm_common::PeerEdge> = version_view
                    .map(|view| {
                        let mut out: Vec<lpm_common::PeerEdge> = view
                            .peer_dependencies()
                            .filter_map(|peer| {
                                let peer_name = peer.name;
                                if let Some(&target_id) = selected_peer_bindings
                                    .and_then(|bindings| bindings.get(peer_name))
                                {
                                    let effective_target =
                                        id_to_canonical[target_id as usize].as_str();
                                    let version = &id_to_version[target_id as usize];
                                    return Some(
                                        lpm_common::PeerEdge::registry(
                                            peer_name,
                                            effective_target,
                                            version,
                                        )
                                        .optional(peer.optional),
                                    );
                                }
                                None
                            })
                            .collect();
                        out.sort_by(|a, b| a.local_name.cmp(&b.local_name));
                        out
                    })
                    .unwrap_or_default();
                let peer_targets = selected_peer_bindings
                    .into_iter()
                    .flat_map(|bindings| bindings.iter())
                    .map(|(local_name, target)| {
                        (
                            local_name.clone(),
                            lpm_common::ResolutionNodeId::new(*target),
                        )
                    })
                    .collect();

                let (publish_time_evidence, packument_modified) = cached_info
                    .map(|effective_info| {
                        (
                            policy.publish_time_evidence_for_cached(effective_info, ver_str),
                            effective_info.modified.clone(),
                        )
                    })
                    .unwrap_or_default();

                ResolvedPackage::from_parts(
                    resolution_id,
                    pkg,
                    n.version,
                    dependencies,
                    dependency_targets,
                    optional_dependencies,
                    aliases,
                    peers,
                    peer_targets,
                    tarball_url,
                    integrity,
                    platform,
                    node_engine,
                    n.optional,
                )
                .with_publish_time_evidence(publish_time_evidence)
                .with_packument_modified(packument_modified)
            })
            .collect();

        crate::resolve::mark_optional_reachability(&mut out, &root_dependencies, &root_resolutions);

        // Match `format_solution`'s deterministic order so lockfile
        // serialization is stable regardless of resolution order.
        //
        // Secondary sort by version. `ResolverPackage`'s `Display` impl
        // drops the version (Npm prints just `name`), so two distinct
        // ResolvedPackages for `debug@2.6.9` and `debug@4.4.3` tie under
        // the primary key. Without a tiebreaker, the stable sort preserves
        // the original Vec order — which depends on `state.resolved`'s
        // insertion order, which under fusion follows manifest-arrival order
        // rather than walker-arm alphabetic-BFS order. Sorting by version on
        // tie makes the total order deterministic and arm-independent.
        fn resolver_package_sort_cow(pkg: &ResolverPackage) -> std::borrow::Cow<'_, str> {
            match pkg {
                ResolverPackage::Root => std::borrow::Cow::Borrowed("<root>"),
                ResolverPackage::Npm {
                    name,
                    context: None,
                } => std::borrow::Cow::Borrowed(name.as_str()),
                other => std::borrow::Cow::Owned(other.to_string()),
            }
        }

        out.sort_by(|a, b| {
            resolver_package_sort_cow(&a.package)
                .as_ref()
                .cmp(resolver_package_sort_cow(&b.package).as_ref())
                .then_with(|| a.version.cmp(&b.version))
                .then_with(|| {
                    a.peers
                        .iter()
                        .map(|p| {
                            (
                                p.local_name.as_str(),
                                p.target_name.as_str(),
                                p.target_version.as_str(),
                            )
                        })
                        .cmp(b.peers.iter().map(|p| {
                            (
                                p.local_name.as_str(),
                                p.target_name.as_str(),
                                p.target_version.as_str(),
                            )
                        }))
                })
        });
        out
    }

    pub(super) fn edge_resolution_context(
        &self,
        edge: &Edge,
        kind: ResolutionFailureKind,
        reason: String,
        available_versions: Option<usize>,
        newest_version: Option<String>,
    ) -> ResolutionErrorContext {
        ResolutionErrorContext {
            package: edge.canonical.to_string(),
            requested: edge.range.to_string(),
            dependency: edge.local_name.clone(),
            required_by: self.edge_required_by(edge),
            kind,
            reason,
            available_versions,
            newest_version,
            derivation: None,
        }
    }

    fn edge_required_by(&self, edge: &Edge) -> Option<String> {
        let parent = self.nodes.get(edge.parent as usize)?;
        match &parent.canonical {
            CanonicalKey::Root => Some("project root".to_string()),
            _ => Some(format!("{}@{}", parent.canonical, parent.version)),
        }
    }
}

struct DeferredOptionalFailure {
    parent: NodeId,
    local_name: String,
    error: ResolveError,
}

impl ResolveState {
    /// Keeps the failure of a dependency that is optional only because
    /// `parent` was optional when it was queued.
    pub(super) fn defer_optional_failure(
        &mut self,
        parent: NodeId,
        local_name: String,
        error: ResolveError,
    ) {
        self.deferred_optional_failures
            .push(DeferredOptionalFailure {
                parent,
                local_name,
                error,
            });
    }

    /// The failure, first by parent and dependency name, of a deferred
    /// dependency whose parent the finished graph requires.
    pub(super) fn take_required_deferred_failure(&mut self) -> Option<ResolveError> {
        let nodes = &self.nodes;
        std::mem::take(&mut self.deferred_optional_failures)
            .into_iter()
            .filter(|failure| {
                nodes
                    .get(failure.parent as usize)
                    .is_some_and(|parent| !parent.optional)
            })
            .min_by(|left, right| {
                let left_parent = &nodes[left.parent as usize];
                let right_parent = &nodes[right.parent as usize];
                CanonicalKey::cmp_display(&left_parent.canonical, &right_parent.canonical)
                    .then_with(|| left_parent.version.cmp(&right_parent.version))
                    .then_with(|| left.local_name.cmp(&right.local_name))
            })
            .map(|failure| failure.error)
    }
}

pub(super) fn selected_package_cardinality(packages: &[ResolvedPackage]) -> (u64, u64, u64) {
    let mut unique = HashSet::with_capacity(packages.len());
    for package in packages {
        unique.insert(package.package.to_string());
    }
    let selected = packages.len() as u64;
    let unique_count = unique.len() as u64;
    (
        selected,
        unique_count,
        selected.saturating_sub(unique_count),
    )
}

/// Convert a `CanonicalKey` back to a `ResolverPackage` for the
/// public output. Greedy output currently emits non-split
/// (`context: None`) packages; duplicate canonicals remain distinct
/// by resolved version.
fn canonical_to_resolver_package(key: &CanonicalKey) -> ResolverPackage {
    match key {
        CanonicalKey::Root => ResolverPackage::Root,
        CanonicalKey::Lpm { owner, name } => ResolverPackage::Lpm {
            owner: owner.clone(),
            name: name.clone(),
            context: None,
        },
        CanonicalKey::Npm { name } => ResolverPackage::Npm {
            name: name.clone(),
            context: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_info() -> CachedPackageInfo {
        CachedPackageInfo::from_manifest_versions(
            None,
            false,
            true,
            HashSet::new(),
            HashSet::new(),
            true,
            None,
            vec![crate::provider::ManifestVersion {
                version: NpmVersion::parse("1.0.0").expect("valid version"),
                dependencies: Vec::new(),
                peer_dependencies: Vec::new(),
                node_engine: None,
                platform: None,
                dist: crate::provider::CachedDistInfo::default(),
            }],
        )
    }

    fn shape(raw: &str) -> MetadataEdgeMissRangeShape {
        metadata_edge_miss_range_shape(&NpmRange::parse(raw).expect("valid test range"))
    }

    fn root_edge(name: &str) -> Edge {
        Edge {
            parent: 0,
            local_name: name.to_string(),
            canonical: CanonicalKey::npm(name),
            range: NpmRange::parse("*").expect("valid range"),
            behavior: DepBehavior {
                peer: false,
                optional: false,
                from_local_override: false,
            },
        }
    }

    #[test]
    fn pending_root_constraints_ignore_synthetic_root_edges() {
        let initial = root_edge("initial-root");
        let mut queue = VecDeque::from([initial.clone()]);
        let mut pending = PendingRootConstraints::from_task_queue(&queue, &HashSet::new());

        pending.complete_root_edge(&root_edge("synthetic-peer"), &mut queue);
        assert!(
            !pending.is_empty(),
            "an unrelated synthetic root must not release the initial barrier"
        );

        pending.complete_root_edge(&initial, &mut queue);
        assert!(pending.is_empty());
    }

    #[test]
    fn root_resolutions_keep_manifest_selection_when_ambient_peer_uses_same_name() {
        let mut state = ResolveState::new(
            HashMap::from([("peer-host".to_string(), "^1.0.0".to_string())]),
            OverrideSet::empty(),
        );
        state.seed_root_edges().expect("seed root edge");
        state.nodes.push(ResolvedNodeBuilder {
            canonical: CanonicalKey::npm("peer-host"),
            version: NpmVersion::parse("1.0.0").expect("valid direct version"),
            optional: false,
            self_platform_compatible: true,
            host_materializable: true,
            deferred_selected_event: None,
            children: Vec::new(),
        });
        state.nodes.push(ResolvedNodeBuilder {
            canonical: CanonicalKey::npm("peer-host"),
            version: NpmVersion::parse("1.1.0").expect("valid ambient version"),
            optional: false,
            self_platform_compatible: true,
            host_materializable: true,
            deferred_selected_event: None,
            children: Vec::new(),
        });
        state.nodes[0].children = vec![("peer-host".to_string(), 1), ("peer-host".to_string(), 2)];

        assert_eq!(
            state.root_resolutions().get("peer-host"),
            Some(&RootResolution {
                target: lpm_common::ResolutionNodeId::new(1),
                package: "peer-host".to_string(),
                version: "1.0.0".to_string(),
            })
        );
    }

    #[test]
    fn metadata_edge_miss_range_shape_classifies_exact_versions() {
        assert_eq!(shape("1.2.3"), MetadataEdgeMissRangeShape::Exact);
    }

    #[test]
    fn metadata_edge_miss_range_shape_classifies_latest_as_star() {
        assert_eq!(shape("latest"), MetadataEdgeMissRangeShape::Star);
    }

    #[test]
    fn metadata_edge_miss_range_shape_classifies_common_range_operators() {
        assert_eq!(shape("^1.2.3"), MetadataEdgeMissRangeShape::Caret);
        assert_eq!(shape("~1.2.3"), MetadataEdgeMissRangeShape::Tilde);
        assert_eq!(shape(">=1.2.3"), MetadataEdgeMissRangeShape::Comparator);
        assert_eq!(shape(">=1.0.0 <2.0.0"), MetadataEdgeMissRangeShape::Complex);
        assert_eq!(
            shape("^1.0.0 || ^2.0.0"),
            MetadataEdgeMissRangeShape::Complex
        );
    }

    #[test]
    fn metadata_edge_miss_latest_records_version_doc_policy_eligibility_without_latest_tag() {
        let mut stats = ResolveWorkStats::default();
        let canonical = CanonicalKey::npm("left-pad");
        let range = NpmRange::parse("1.0.0").expect("valid range");
        let info = empty_info();

        let policy = ResolverPolicy::default();
        stats.record_metadata_edge_miss_latest(MetadataEdgeMissLatest {
            canonical: &canonical,
            range: &range,
            info: &info,
            latest_version: None,
            public_npm: true,
            policy: &policy,
            compare_policy_pick: true,
        });

        assert_eq!(
            stats.metadata_edge_miss_version_doc_policy_eligible_count,
            1
        );
        assert_eq!(
            stats.metadata_edge_miss_version_doc_policy_eligible_direct_count,
            1
        );
        assert_eq!(stats.metadata_edge_miss_latest_known_count, 0);
    }

    #[test]
    fn metadata_edge_miss_latest_skips_policy_pick_match_when_comparison_disabled() {
        let mut stats = ResolveWorkStats::default();
        let canonical = CanonicalKey::npm("left-pad");
        let range = NpmRange::parse("^1.0.0").expect("valid range");
        let info = empty_info();
        let latest = NpmVersion::parse("1.0.0").expect("valid version");

        let policy = ResolverPolicy::default();
        stats.record_metadata_edge_miss_latest(MetadataEdgeMissLatest {
            canonical: &canonical,
            range: &range,
            info: &info,
            latest_version: Some(&latest),
            public_npm: true,
            policy: &policy,
            compare_policy_pick: false,
        });

        assert_eq!(stats.metadata_edge_miss_latest_known_count, 1);
        assert_eq!(stats.metadata_edge_miss_latest_satisfies_count, 1);
        assert_eq!(stats.metadata_edge_miss_latest_matches_pick_count, 0);
    }
}
