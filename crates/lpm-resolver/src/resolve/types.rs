use super::prelude::*;

/// Resolver input for dependency edges attached to the resolver's synthetic root.
///
/// Optional names use the manifest's local dependency key, including npm aliases.
#[derive(Debug, Clone, Default)]
pub struct RootDependencies {
    pub(crate) dependencies: HashMap<String, String>,
    pub(crate) optional_names: HashSet<String>,
    pub(crate) workspace_specs: Option<Arc<WorkspaceSpecs>>,
    /// Root dependencies the importer's own manifest doesn't declare, such as
    /// a workspace dependency's registry dependencies resolved beside it.
    pub(crate) undeclared_names: HashSet<String>,
    /// Registry dependencies promoted from non-registry (`file:`/`git:`/`tarball:`)
    /// packages, mapped to their immediate source parent `(name, version)` pairs.
    /// Kept separate from `undeclared_names` so peer resolution semantics stay
    /// unchanged while `"-"` overrides can remove promoted transitives and match
    /// parent-scoped selectors like `local-pkg@1>dead`.
    pub(crate) promoted_source_parents: HashMap<String, Vec<(String, Option<NpmVersion>)>>,
    /// Registry roots promoted from non-registry sources (`file:`, `git:`,
    /// tarball URLs, injected workspace copies) that were not declared directly
    /// in the importer's own manifest. Kept separate from `undeclared_names`
    /// and `promoted_source_parents` so `lowest-direct` treats them as
    /// transitive even when no overrides are configured.
    pub(crate) promoted_non_direct_names: HashSet<String>,
    /// Canonical package names constrained by peer declarations outside the
    /// registry resolver graph (for example injected workspace members or
    /// local `file:`/`git:`/`tarball:` packages). Workspace-union version
    /// reconciliation excludes these families and their ancestors.
    pub(crate) external_peer_providers: HashSet<String>,
    /// For a workspace union, which importer declared each synthetic root.
    pub(crate) union_declarations: Option<UnionDeclarations>,
    /// The project's own `(name, version)` from `package.json`, when declared.
    /// Prevents peer auto-install from fetching a second copy of the package
    /// itself from the registry when a devDependency lists it in `peerDependencies`.
    pub(crate) root_package: Option<(String, NpmVersion)>,
    /// Unshadowed required registry `peerDependencies` declared by the project
    /// itself (or promoted from local `file:`/`directory+` sources). Keyed by
    /// requested peer local name with all required ranges in deterministic order.
    /// Seeded as consumer-0 peer requirements so they auto-install as ambient
    /// peers (`is_direct = false`) when `auto_install_peers` is enabled and
    /// surface as unmet-peer warnings when disabled.
    pub(crate) own_peers: std::collections::BTreeMap<String, Vec<String>>,
}

/// The importers behind a workspace union's synthetic roots.
#[derive(Debug, Clone, Default)]
pub(crate) struct UnionDeclarations {
    /// Synthetic root name → (importer index, the importer's local name).
    pub(crate) by_root: HashMap<String, (usize, String)>,
    /// How many importers the union resolves.
    pub(crate) importer_count: usize,
}

impl RootDependencies {
    /// Builds resolver input where every root edge is required.
    pub fn required(dependencies: HashMap<String, String>) -> Self {
        Self {
            dependencies,
            ..Self::default()
        }
    }

    pub fn with_root_package(mut self, name: impl Into<String>, version: NpmVersion) -> Self {
        self.root_package = Some((name.into(), version));
        self
    }

    pub fn with_own_peers(
        mut self,
        own_peers: std::collections::BTreeMap<String, Vec<String>>,
    ) -> Self {
        self.own_peers = own_peers;
        self
    }

    /// Builds resolver input with the named root edges treated as optional.
    /// Names absent from `dependencies` are discarded.
    pub fn with_optional_names(
        dependencies: HashMap<String, String>,
        mut optional_names: HashSet<String>,
    ) -> Self {
        optional_names.retain(|name| dependencies.contains_key(name));
        Self {
            dependencies,
            optional_names,
            ..Self::default()
        }
    }

    /// The version specs the workspace's packages declare. A peer the
    /// resolution installs is preferred at a version they accept, as pnpm and
    /// Bun prefer the versions a workspace already uses.
    pub fn with_workspace_specs(mut self, workspace_specs: Option<Arc<WorkspaceSpecs>>) -> Self {
        self.workspace_specs = workspace_specs;
        self
    }

    /// Root dependencies the importer's own manifest doesn't declare: they're
    /// resolved, but a peer never treats them as the importer's own copy.
    pub fn with_undeclared_names(mut self, undeclared_names: HashSet<String>) -> Self {
        self.undeclared_names = undeclared_names;
        self
    }

    /// Registry dependencies promoted from local/source-backed (`file:`, `git:`,
    /// `tarball:`) packages with their immediate source parent `(name, version)`s.
    pub fn with_promoted_source_parents(
        mut self,
        promoted_source_parents: HashMap<String, Vec<(String, Option<NpmVersion>)>>,
    ) -> Self {
        self.promoted_source_parents = promoted_source_parents;
        self
    }

    pub fn with_promoted_non_direct_names(
        mut self,
        promoted_non_direct_names: HashSet<String>,
    ) -> Self {
        self.promoted_non_direct_names = promoted_non_direct_names;
        self
    }

    /// Canonical package names referenced as peers by external (non-registry)
    /// manifests such as injected workspace members or local source packages.
    pub fn with_external_peer_providers(
        mut self,
        external_peer_providers: HashSet<String>,
    ) -> Self {
        self.external_peer_providers = external_peer_providers;
        self
    }

    #[inline]
    pub(crate) fn is_optional(&self, local_name: &str) -> bool {
        self.optional_names.contains(local_name)
    }
}

/// The registry version specs a workspace's packages declare, parsed once
/// per workspace and shared by every importer's resolution.
#[derive(Debug, Default)]
pub struct WorkspaceSpecs {
    ranges: HashMap<CanonicalKey, Box<[NpmRange]>>,
}

impl WorkspaceSpecs {
    /// Specs that don't parse as a range or a dist-tag are left out, as are
    /// repeats of a spec already declared for the package.
    pub fn from_specs<'a>(specs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let mut seen: HashSet<(&str, &str)> = HashSet::new();
        let mut ranges: HashMap<CanonicalKey, Vec<NpmRange>> = HashMap::new();
        for (name, spec) in specs {
            if !seen.insert((name, spec.trim())) {
                continue;
            }
            let Ok(range) = NpmRange::parse_registry_spec(spec) else {
                continue;
            };
            let declared = ranges.entry(CanonicalKey::from_dep_name(name)).or_default();
            if !declared.iter().any(|known| known.raw() == range.raw()) {
                declared.push(range);
            }
        }
        Self {
            ranges: ranges
                .into_iter()
                .map(|(canonical, ranges)| (canonical, ranges.into_boxed_slice()))
                .collect(),
        }
    }

    /// One set holding every spec of `all`.
    pub(crate) fn merged<'a>(all: impl IntoIterator<Item = &'a Self>) -> Self {
        let mut ranges: HashMap<CanonicalKey, Vec<NpmRange>> = HashMap::new();
        for specs in all {
            for (canonical, specs) in &specs.ranges {
                let declared = ranges.entry(canonical.clone()).or_default();
                for range in specs {
                    if !declared.iter().any(|known| known.raw() == range.raw()) {
                        declared.push(range.clone());
                    }
                }
            }
        }
        Self {
            ranges: ranges
                .into_iter()
                .map(|(canonical, ranges)| (canonical, ranges.into_boxed_slice()))
                .collect(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    #[inline]
    pub(crate) fn ranges(&self, canonical: &CanonicalKey) -> Option<&[NpmRange]> {
        self.ranges.get(canonical).map(AsRef::as_ref)
    }
}

/// Importer-invariant fields of a [`ResolvedPackage`], shared via [`Arc`]
/// across all workspace importers projected from the same union resolution.
#[derive(Debug, Clone)]
pub struct ResolvedPackageCore {
    /// Exact resolver node represented by this row. This value is transient and
    /// is converted to a stable package-instance identity after sources are known.
    pub resolution_id: lpm_common::ResolutionNodeId,
    pub package: ResolverPackage,
    pub version: NpmVersion,
    /// Dependencies of this package: (dep_name_in_parent, resolved_version_string).
    ///
    /// `dep_name_in_parent` is the LOCAL name used in THIS package's
    /// `dependencies` / `optionalDependencies` map. For non-aliased
    /// deps this equals the child's canonical registry name; for
    /// npm-alias deps (e.g., `"strip-ansi-cjs": "npm:strip-ansi@^6"`)
    /// it is the alias key, and the `aliases` map below records the
    /// alias's canonical target name. Keeping the local name as the
    /// edge key means the linker can build `node_modules/<local>/`
    /// directly from the edge without a second lookup.
    pub dependencies: Vec<(String, String)>,
    /// Exact target node for each dependency's manifest-local name.
    pub dependency_targets: HashMap<String, lpm_common::ResolutionNodeId>,
    /// Dependency locals whose edges are optional in this package version.
    pub optional_dependencies: HashSet<String>,
    /// npm-alias edges. Key = `dep_name_in_parent`
    /// from the `dependencies` vec; value = target canonical package
    /// name (what to fetch from the registry + how the `.lpm/` store
    /// entry is keyed). Empty for packages that declare no aliased
    /// deps (the common case). Non-aliased edges are NOT present —
    /// callers compute `aliases.get(local).unwrap_or(local)` to get
    /// the target.
    pub aliases: HashMap<String, String>,
    /// Tarball download URL from registry metadata.
    /// Carried from resolution → download to avoid re-fetching metadata.
    pub tarball_url: Option<String>,
    /// SRI integrity hash (e.g. "sha512-...") from registry metadata.
    pub integrity: Option<String>,
    /// Platform restrictions declared by the selected package version.
    pub platform: Option<PlatformMeta>,
    /// `engines.node` constraint declared by the selected package version.
    pub node_engine: Option<String>,
    /// Release-age publish-time evidence determined during resolution.
    pub publish_time_evidence: crate::PublishTimeEvidence,
    /// Registry `dist.signatures` preserved when a package row is borrowed
    /// from a locked sibling importer without a live packument cache entry.
    pub registry_signatures: Vec<lpm_registry::RegistrySignature>,
    /// Registry publish timestamp preserved when a package row is borrowed
    /// from a locked sibling importer without a live packument cache entry.
    pub registry_published_at: Option<String>,
    /// Packument-level `modified` timestamp observed during resolution, used
    /// to reject stale cached release-time documents during hydration.
    pub packument_modified: Option<String>,
}

/// A resolved package: name + selected version + its dependencies.
#[derive(Debug, Clone)]
pub struct ResolvedPackage {
    /// Importer-invariant node data shared via [`Arc`] across workspace
    /// importer projections. Exposed transparently via [`std::ops::Deref`].
    pub shared: Arc<ResolvedPackageCore>,
    /// Resolved peers that ARE in scope for this consumer in the
    /// install set. Shape: `(peer_name, resolved_version)` — same
    /// edge shape as `dependencies`, but read from
    /// `peerDependencies` / `peerDependenciesMeta` and intersected
    /// against the install set's resolved versions.
    ///
    /// Sorted by peer_name for deterministic lockfile / GraphKey
    /// hashing. Empty when this package declares no peers OR when
    /// every declared peer is missing from the install set
    /// (`check_unmet_peers` surfaces those as `PeerWarning`s).
    ///
    /// The v2 GraphKey folds these in so two projects sharing the
    /// same edge graph but different peer pinning produce distinct
    /// keys. Without this field, v2's `links/<key>/` entries silently
    /// shared across peer-divergent installs.
    pub peers: Arc<[lpm_common::PeerEdge]>,
    /// Exact provider node for each resolved peer's manifest-local name.
    pub peer_targets: Arc<HashMap<String, lpm_common::ResolutionNodeId>>,
    /// True when this package is reachable only through optional dependency
    /// edges. Install-time platform filtering skips incompatible optional
    /// packages while failing required ones.
    pub optional: bool,
}

impl std::ops::Deref for ResolvedPackage {
    type Target = ResolvedPackageCore;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.shared
    }
}

impl ResolvedPackage {
    /// Process-wide empty peer slice singleton so peer-less packages allocate
    /// zero bytes when projected across workspace importers.
    #[inline]
    pub fn empty_peers() -> Arc<[lpm_common::PeerEdge]> {
        static EMPTY: std::sync::OnceLock<Arc<[lpm_common::PeerEdge]>> = std::sync::OnceLock::new();
        Arc::clone(EMPTY.get_or_init(|| Arc::from([])))
    }

    /// Process-wide empty peer-target map singleton.
    #[inline]
    pub fn empty_peer_targets() -> Arc<HashMap<String, lpm_common::ResolutionNodeId>> {
        static EMPTY: std::sync::OnceLock<Arc<HashMap<String, lpm_common::ResolutionNodeId>>> =
            std::sync::OnceLock::new();
        Arc::clone(EMPTY.get_or_init(|| Arc::new(HashMap::new())))
    }

    /// Construct a [`ResolvedPackage`] from owned fields, sharing empty peer
    /// singletons automatically.
    #[expect(clippy::too_many_arguments)]
    pub fn from_parts(
        resolution_id: lpm_common::ResolutionNodeId,
        package: ResolverPackage,
        version: NpmVersion,
        dependencies: Vec<(String, String)>,
        dependency_targets: HashMap<String, lpm_common::ResolutionNodeId>,
        optional_dependencies: HashSet<String>,
        aliases: HashMap<String, String>,
        peers: Vec<lpm_common::PeerEdge>,
        peer_targets: HashMap<String, lpm_common::ResolutionNodeId>,
        tarball_url: Option<String>,
        integrity: Option<String>,
        platform: Option<PlatformMeta>,
        node_engine: Option<String>,
        optional: bool,
    ) -> Self {
        let peers = if peers.is_empty() {
            Self::empty_peers()
        } else {
            Arc::from(peers)
        };
        let peer_targets = if peer_targets.is_empty() {
            Self::empty_peer_targets()
        } else {
            Arc::new(peer_targets)
        };
        Self {
            shared: Arc::new(ResolvedPackageCore {
                resolution_id,
                package,
                version,
                dependencies,
                dependency_targets,
                optional_dependencies,
                aliases,
                tarball_url,
                integrity,
                platform,
                node_engine,
                publish_time_evidence: crate::PublishTimeEvidence::MissingTimestamp,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                packument_modified: None,
            }),
            peers,
            peer_targets,
            optional,
        }
    }

    pub fn with_publish_time_evidence(mut self, evidence: crate::PublishTimeEvidence) -> Self {
        Arc::make_mut(&mut self.shared).publish_time_evidence = evidence;
        self
    }

    pub fn with_packument_modified(mut self, modified: Option<String>) -> Self {
        Arc::make_mut(&mut self.shared).packument_modified = modified;
        self
    }

    pub fn with_locked_provenance(
        mut self,
        signatures: Vec<lpm_registry::RegistrySignature>,
        published_at: Option<String>,
    ) -> Self {
        let core = Arc::make_mut(&mut self.shared);
        core.registry_signatures = signatures;
        core.registry_published_at = published_at;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootResolution {
    pub target: lpm_common::ResolutionNodeId,
    pub package: String,
    pub version: String,
}

/// Concrete package selected by the greedy-fusion resolver before the final
/// resolved graph is materialized.
#[derive(Debug, Clone)]
pub struct SelectedPackageEvent {
    pub name: String,
    pub version: String,
    pub is_lpm: bool,
    pub tarball_url: Option<String>,
    pub integrity: Option<String>,
    pub unpacked_size: Option<std::num::NonZeroU64>,
    pub platform: Option<PlatformMeta>,
    pub node_engine: Option<String>,
    pub optional: bool,
}

/// Internal type for PubGrub result + provider (to extract cache).
pub(super) type PubGrubResult = Result<
    (PubGrubSolution, LpmDependencyProvider),
    Box<(
        pubgrub::PubGrubError<LpmDependencyProvider>,
        LpmDependencyProvider,
    )>,
>;

/// Result of dependency resolution: resolved packages + metadata cache
/// + override apply trace.
///
/// The cache is returned so callers can run post-resolution checks
/// (e.g., `check_unmet_peers`) against the actual resolved tree. The
/// `applied_overrides` vec is the override apply trace — every override
/// the resolver honored, in `(package, raw_key)` order.
#[derive(Clone)]
pub struct ResolveResult {
    /// Resolved packages with dependency edges.
    pub packages: Vec<ResolvedPackage>,
    /// Metadata cache from resolution. Contains peer_deps, platform info, etc.
    /// Used by `check_unmet_peers()` for post-resolution peer checking.
    ///
    /// The map is shared so workspace projections do not allocate one
    /// identical key table per importer. Values are also
    /// `Arc<CachedPackageInfo>`, avoiding deep clones of their nested maps.
    pub cache: std::sync::Arc<HashMap<CanonicalKey, std::sync::Arc<CachedPackageInfo>>>,
    /// Override apply trace. Empty when no
    /// `lpm.overrides` / `overrides` / `resolutions` were declared OR
    /// when none of them matched any resolved package. Sorted by
    /// `(package, raw_key)` for deterministic output.
    pub applied_overrides: Vec<OverrideHit>,
    /// Overrides that matched a dependency edge but could not select their
    /// target (e.g. unpublished target version) and fell back to the natural
    /// dependency range.
    pub override_warnings: Vec<crate::overrides::OverrideWarning>,
    /// Count of optional deps skipped because no platform-compatible
    /// version satisfies the declared range on the current OS/CPU.
    /// Surfaced in install `--json` output as
    /// `timing.resolve.platform_skipped` for observability. Taken from
    /// the FINAL successful pass — retry passes share the same fixture
    /// so the count is deterministic.
    pub platform_skipped: usize,
    /// Root-level npm-alias edges the resolver saw on
    /// the consumer's `package.json` deps. Shape:
    /// `local_name → target_canonical_name`. Empty when no root dep
    /// uses `npm:<target>@<range>` syntax. The install pipeline uses
    /// this to (a) drive root `node_modules/<local>/` symlinks and (b)
    /// persist aliases in the lockfile for deterministic re-install.
    pub root_aliases: HashMap<String, String>,
    /// Exact package identities selected for root dependency slots.
    /// Keyed by the local manifest name so npm aliases retain their
    /// project-side link name.
    pub root_resolutions: HashMap<String, RootResolution>,
    /// Exact package nodes selected from `CachedPackageInfo::local_override_manifests`
    /// via a matching `link:`/`file:` override. Kept distinct from registry and
    /// workspace-member nodes so scoped local overrides never rewrite unrelated
    /// parents that resolve the same `name@version` from the registry.
    pub local_override_nodes: HashSet<lpm_common::ResolutionNodeId>,
    /// Ambient installs synthesized by the eager peer-drain pass.
    /// Shape: each entry is the canonical name of a package the
    /// resolver auto-installed because some consumer declared it as a
    /// required peer that wasn't otherwise in the resolved tree.
    /// Sorted alphabetically for deterministic output.
    ///
    /// Why this exists as a separate field: the install pipeline's
    /// `resolved_to_install_packages` derives "is this a top-level
    /// node_modules entry?" from `pkg.dependencies` (the user's
    /// `package.json`). An ambient peer install is NOT in
    /// `package.json` — it was synthesized at resolve-time — so
    /// without this field the install pipeline would extract the
    /// package into the store but never surface it at
    /// `node_modules/<name>/`. Install-side merges this set with
    /// `pkg.dependencies` when computing top-level link names +
    /// direct-dep flags.
    ///
    /// Empty when no peers needed synthesis OR when
    /// `auto_install_peers` was false.
    pub ambient_peer_installs: Vec<String>,
    /// Peer dependencies explicitly removed by `"-"` overrides, keyed by
    /// `(consumer resolution_id, local peer_name)`, so `check_unmet_peers`
    /// suppresses unmet-peer diagnostics for intentionally removed peers.
    pub removed_peers: std::collections::HashSet<(lpm_common::ResolutionNodeId, String)>,
    /// Best-effort peer-conflict reports. Each entry is one peer
    /// canonical whose required consumer ranges were pairwise-
    /// incompatible: lpm picked the version satisfying the most
    /// consumers and recorded the unsatisfied ones here. Mirrors npm
    /// v7+ / pnpm hoisted-mode behavior — pick one peer top-level,
    /// warn the rest. The install pipeline prints a single warning
    /// block per entry after the install summary.
    ///
    /// Sorted alphabetically by `canonical` for deterministic warning
    /// order. Empty when the resolved peer graph is clean.
    pub peer_conflicts: Vec<crate::greedy::PeerConflictReport>,
    /// Substage breakdown of cold-resolve wall-clock.
    /// Observability-only; the fields and their overlap contract are
    /// documented on [`StageTiming`].
    pub stage_timing: StageTiming,
}

/// Peer fixed-point amplification and timing for one resolver pass.
#[derive(Debug, Clone, Default, Copy)]
pub struct PeerStageTiming {
    /// Non-empty peer worklist passes executed by the fixed-point resolver.
    pub non_empty_pass_count: u64,
    /// Peer requirements visited across all non-empty passes.
    pub requirement_count: u64,
    /// Distinct `(consumer node, peer local name)` requirements visited.
    pub unique_requirement_count: u64,
    /// Canonical peer groups considered across all passes.
    pub group_count: u64,
    /// Groups satisfied entirely by versions already selected in the graph.
    pub already_satisfied_group_count: u64,
    /// Groups that reached peer policy and version classification.
    pub classified_group_count: u64,
    /// Classified groups skipped because they were optional-only or peer
    /// auto-install was disabled.
    pub skipped_opt_out_group_count: u64,
    /// Reused peer decisions for an identical canonical and consumer context.
    pub resolution_cache_hit_count: u64,
    /// Peer decisions computed for a new canonical and consumer context.
    pub resolution_cache_miss_count: u64,
    /// Manifest lookups awaited by peer processing, including cache-backed
    /// policy hydration.
    pub manifest_lookup_count: u64,
    /// Wall-clock nanoseconds spent awaiting peer manifest lookups.
    pub manifest_wait_ns: u64,
    /// Peer-drain wall-clock nanoseconds excluding measured manifest waits.
    pub processing_ns: u64,
    /// Ambient root-scoped edges synthesized by peer processing.
    pub synthesized_edge_count: u64,
}

/// Workspace-union convergence and importer fallback telemetry.
#[derive(Debug, Clone, Default, Copy)]
pub struct WorkspaceUnionStageTiming {
    /// Importers submitted to the union group.
    pub importer_count: u64,
    /// Importers whose resolver roots were eligible for union resolution.
    pub eligible_importer_count: u64,
    /// Importers resolved from the final union graph projection.
    pub projected_importer_count: u64,
    /// Importers sent through importer-local resolution.
    pub isolated_importer_count: u64,
    /// Ambient-peer roots added after complete union resolution passes.
    pub ambient_peer_expansion_pass_count: u64,
    /// Whether ambient-peer expansion reached its configured cap.
    pub ambient_peer_expansion_capped: bool,
    /// Importers isolated because a resolver root was not registry-backed.
    pub root_specifier_isolated_count: u64,
    /// Importers isolated because their release-age policy rejected a projection.
    pub release_age_policy_isolated_count: u64,
    /// Importers isolated because their graph could not be projected safely.
    pub projection_isolated_count: u64,
    /// Importers isolated after ambient-peer expansion reached its cap.
    pub ambient_peer_cap_isolated_count: u64,
    /// Importers isolated after ambient-peer expansion stopped making progress.
    pub ambient_peer_stalled_isolated_count: u64,
}

/// Per-substage wall-clock breakdown emitted by
/// [`resolve_with_shared_cache`].
///
/// Scope: the counters are reset at the start of every
/// `resolve_with_shared_cache` call and snapshot at the end, so they
/// capture work done by the RESOLVER — not install.rs's walker
/// roots-ready wait. install.rs measures that separately
/// (`timing.resolve.initial_batch_ms`) and combines both numbers
/// before surfacing to `--json`.
///
/// Field contract:
/// - `followup_rpc_ms` + `followup_rpc_count` are the follow-up
///   metadata fetches fired from inside the provider's callbacks
///   (follow-up depth/fanout lever). On a fully-cached warm install
///   they're both zero; on a cold install with a shallow worker
///   deep-walk they dominate `resolve_ms`.
/// - `parse_ndjson_ms` is serde_json CPU time for follow-up batches
///   only. The initial batch's parse time is folded into
///   install.rs's `initial_batch_ms` wall-clock.
/// - `pubgrub_ms` covers every pass of the `spawn_blocking` that
///   runs `pubgrub::resolve()` — sum across split-retry passes. Includes
///   any provider callback time, so `pubgrub_ms - followup_rpc_ms`
///   approximates pubgrub-core work (backtracking, selection).
#[derive(Debug, Clone, Default, Copy)]
pub struct StageTiming {
    /// Workspace-union convergence and per-importer fallback counts.
    /// All fields are zero for importer-local resolver calls.
    pub workspace_union: WorkspaceUnionStageTiming,
    /// Wall-clock spent in follow-up metadata RPCs triggered from
    /// inside the resolver's PubGrub callbacks. Does NOT include
    /// install.rs's pre-resolve initial batch. Reset + snapshot
    /// boundaries ensure this number is zero when the resolver is
    /// called on a warm cache with no cache misses.
    pub followup_rpc_ms: u64,
    /// Total number of metadata RPCs that went to the network during
    /// this resolve pass. Equals
    /// `walker_rpc_count + escape_hatch_rpc_count`. Previously this
    /// field conflated walker fetches and provider escape-hatch
    /// fetches; now the two are reported separately on
    /// `walker_rpc_count` / `escape_hatch_rpc_count` below. This
    /// total stays for backward compatibility with `--json` consumers.
    pub followup_rpc_count: u32,
    /// NDJSON deserialization CPU time for follow-up batches. Grows
    /// with the total number of VERSIONS across those batches, so
    /// it's a direct signal for whether slimmer batch responses would
    /// help. Initial batch parse time is folded into
    /// `initial_batch_ms` on the install side.
    pub parse_ndjson_ms: u64,
    /// Wall-clock spent inside the `spawn_blocking` that hosts
    /// `pubgrub::resolve()`. Summed across split-retry passes. On
    /// the happy path (no retries) this equals the resolver's
    /// total work.
    pub pubgrub_ms: u64,
    /// Number of metadata RPCs the walker fired. Each parallel-fetch
    /// per-package GET counts once; each `batch_metadata` call counts
    /// once regardless of name count. High walker_rpc + low
    /// escape_hatch = walker working well. Low walker_rpc + high
    /// escape_hatch = walker depth/fanout undersized.
    ///
    /// Zero under the fused dispatcher (`LPM_GREEDY_FUSION=1`) since
    /// the walker is bypassed entirely. Use `dispatcher_rpc_count`
    /// instead for the fusion arm.
    pub walker_rpc_count: u32,
    /// Number of metadata RPCs the provider's escape hatch fired
    /// (manifests not produced by the walker before
    /// `fetch_wait_timeout` expired). The actionable signal — see
    /// `walker_rpc_count` for tuning levers.
    ///
    /// Zero under the fused dispatcher — there is no escape-hatch
    /// path because there is no walker to be missed.
    pub escape_hatch_rpc_count: u32,
    /// Total metadata RPCs the fused dispatcher fired
    /// during this resolve pass. Replaces
    /// `walker_rpc_count + escape_hatch_rpc_count` under fusion: each
    /// per-canonical fetch counts once whether driven by a root edge
    /// or a transitive child completion. Zero on the walker arm.
    /// Equality `dispatcher_rpc_count == walker_rpc_count +
    /// escape_hatch_rpc_count` (modulo arm) is a sanity check on the
    /// instrumentation.
    pub dispatcher_rpc_count: u64,
    /// Configured permit count for direct metadata fetches in the fused
    /// dispatcher. Zero on resolver arms that do not use this semaphore.
    pub dispatcher_configured_fanout: u64,
    /// Configured permit count for exact npm version documents. These
    /// responses contain one candidate and use a separate bounded pool.
    pub dispatcher_exact_document_fanout: u64,
    /// Whether the dispatcher permits are shared by importer-local resolver
    /// states in one recursive command.
    pub dispatcher_concurrency_shared: bool,
    /// Peak number of direct metadata fetches holding either full-packument
    /// or exact-document semaphore permits.
    pub dispatcher_inflight_high_water: u64,
    /// Peak number of canonical metadata requests pending in the resolver
    /// dispatcher, including direct jobs waiting for permits and Worker root
    /// or tail batch candidates.
    pub dispatcher_pending_high_water: u64,
    /// Number of direct metadata jobs that had to wait for a semaphore permit.
    pub dispatcher_semaphore_wait_count: u64,
    /// Total direct metadata semaphore wait time in nanoseconds.
    pub dispatcher_semaphore_wait_ns: u64,
    /// `max(parked.values().map(|v| v.len()))` over the
    /// life of the fused dispatcher loop. Catches pathological
    /// parking — e.g., every edge in the tree blocked on one slow
    /// canonical's manifest. Healthy values are O(distinct version
    /// requests for the same canonical from sibling parents); any
    /// reading in the hundreds is a signal the registry is stalling
    /// on one specific package.
    pub parked_max_depth: u32,
    /// Count of selected-version metadata frames emitted to an optional
    /// install-side tarball speculation channel. Zero on the walker arm
    /// and on fusion callers that do not pass a speculation channel.
    pub tarball_dispatched_count: u64,
    /// Count of speculative peer-manifest fetches the fused dispatcher
    /// dispatched concurrent with the regular dep walk. Each prefetch
    /// corresponds to one `peerDependencies` requirement that (at the
    /// moment the queue-drain step completed) was: non-optional, not yet satisfied
    /// by the resolved tree, not yet in the shared cache, and not yet
    /// in flight from a sibling dispatch.
    ///
    /// **What this counter means observability-wise:**
    /// - `0` — no required peers were missing at any point during the
    ///   resolve, OR `auto_install_peers` was off.
    /// - `> 0` — peer fetches that would have run SERIALLY in the
    ///   post-loop drain pass instead ran concurrently with the
    ///   regular dep dispatch. Each prefetch saves one network
    ///   round-trip from the critical path.
    /// - The counter MAY be lower than `len(ambient_peer_installs)`:
    ///   a peer canonical that gets pulled in as a regular transitive
    ///   AFTER the prefetch dispatched is still counted; but a peer
    ///   canonical pulled in BEFORE the prefetch evaluated (cache hit
    ///   at picker time) will NOT bump this counter. The counter
    ///   measures "prefetches we issued," not "peers that ultimately
    ///   landed."
    ///
    /// Zero on the walker arm (speculative prefetch is fused-only —
    /// the walker arm is the legacy opt-out and not a performance
    /// target).
    pub peer_prefetch_count: u64,
    /// Number of dependency edges processed by the greedy resolver.
    pub work_edge_process_count: u64,
    /// Edges that reused an existing selected node rather than allocating
    /// a new `(canonical, version)` node.
    pub work_edge_reuse_count: u64,
    /// Legacy range-compatible reuse count. Exact selected-identity
    /// resolution leaves this at zero.
    pub work_edge_reuse_range_count: u64,
    /// Reuse count where the edge's selected package identity matched an
    /// existing node exactly.
    pub work_edge_reuse_exact_count: u64,
    /// Number of selected nodes allocated by the greedy resolver.
    pub work_node_allocated_count: u64,
    /// Regular dependency edges enqueued from selected package manifests.
    pub work_child_edge_enqueued_count: u64,
    /// Peer requirements collected from selected package manifests.
    pub work_peer_requirement_count: u64,
    /// Peer fixed-point amplification and processing breakdown.
    pub peer: PeerStageTiming,
    /// Cumulative time in root tree-policy lookahead. This includes any
    /// manifest waits performed recursively by the lookahead provider.
    pub tree_policy_ns: u64,
    /// Cumulative time ensuring cached manifests contain importer-scoped
    /// release-age, platform, and trust-policy facts.
    pub policy_hydration_ns: u64,
    /// Cumulative resolver-orchestration time awaiting dispatcher jobs.
    /// Tree-policy, peer, policy-hydration, and Worker batch waits are reported
    /// separately or excluded here.
    pub manifest_wait_ns: u64,
    /// Cumulative task-queue expansion time excluding the separately measured
    /// tree-policy and policy-hydration waits.
    pub edge_expansion_ns: u64,
    /// Time spent projecting the resolved graph into deterministic package
    /// rows and final resolver outputs.
    pub graph_finalization_ns: u64,
    /// Distinct canonical metadata misses from dependency edges in the greedy
    /// task queue. Populated only when metadata trace detail is enabled.
    /// Tree-policy lookahead and peer-prefetch fetches are tracked by
    /// dispatcher counters, but do not have a single triggering range for the
    /// edge-shape attribution below.
    pub work_metadata_edge_miss_count: u64,
    /// Task-queue edge metadata misses whose canonical routed directly to npm.
    pub work_metadata_edge_miss_direct_count: u64,
    /// Task-queue edge metadata misses whose fetched metadata exposed a
    /// parseable `latest` dist-tag.
    pub work_metadata_edge_miss_latest_known_count: u64,
    /// Direct-npm task-queue edge metadata misses whose fetched metadata
    /// exposed a parseable `latest` dist-tag.
    pub work_metadata_edge_miss_latest_known_direct_count: u64,
    /// Task-queue edge metadata misses whose triggering range would accept the
    /// fetched `latest` dist-tag.
    pub work_metadata_edge_miss_latest_satisfies_count: u64,
    /// Direct-npm task-queue edge metadata misses whose triggering range would
    /// accept the fetched `latest` dist-tag.
    pub work_metadata_edge_miss_latest_satisfies_direct_count: u64,
    /// Task-queue edge metadata misses where the fetched `latest` dist-tag
    /// equals the policy-aware version pick from the full metadata.
    pub work_metadata_edge_miss_latest_matches_pick_count: u64,
    /// Direct-npm task-queue edge metadata misses where the fetched `latest`
    /// dist-tag equals the policy-aware version pick from the full metadata.
    pub work_metadata_edge_miss_latest_matches_pick_direct_count: u64,
    /// Task-queue edge metadata misses where a single-version document could
    /// satisfy resolver policy without package-level history.
    pub work_metadata_edge_miss_version_doc_policy_eligible_count: u64,
    /// Direct-npm task-queue edge metadata misses where a single-version
    /// document could satisfy resolver policy without package-level history.
    pub work_metadata_edge_miss_version_doc_policy_eligible_direct_count: u64,
    /// Task-queue edge metadata misses where `latest` matches the full-metadata
    /// pick and a single-version document could satisfy resolver policy.
    pub work_metadata_edge_miss_latest_matches_pick_version_doc_policy_eligible_count: u64,
    /// Direct-npm task-queue edge metadata misses where `latest` matches the
    /// full-metadata pick and a single-version document could satisfy resolver
    /// policy.
    pub work_metadata_edge_miss_latest_matches_pick_version_doc_policy_eligible_direct_count: u64,
    /// Task-queue edge metadata misses whose triggering edge used an exact version.
    pub work_metadata_edge_miss_exact_count: u64,
    /// Task-queue edge metadata misses whose triggering edge used `*`, empty,
    /// or `latest`.
    pub work_metadata_edge_miss_star_count: u64,
    /// Task-queue edge metadata misses whose triggering edge used a caret range.
    pub work_metadata_edge_miss_caret_count: u64,
    /// Task-queue edge metadata misses whose triggering edge used a tilde range.
    pub work_metadata_edge_miss_tilde_count: u64,
    /// Task-queue edge metadata misses whose triggering edge used a comparator
    /// range.
    pub work_metadata_edge_miss_comparator_count: u64,
    /// Task-queue edge metadata misses whose triggering edge used a
    /// union/hyphen/compound range.
    pub work_metadata_edge_miss_complex_count: u64,
    /// Task-queue edge metadata misses whose triggering edge used another valid
    /// range shape.
    pub work_metadata_edge_miss_other_count: u64,
    /// Final selected package rows emitted to the install pipeline.
    pub selected_package_count: u64,
    /// Distinct canonical packages in the final selected package rows.
    pub selected_unique_canonical_count: u64,
    /// Extra selected rows caused by multiple versions of the same canonical
    /// package being present in the graph.
    pub selected_duplicate_canonical_count: u64,
    /// CPU time spent evaluating minimum-release-age policy checks.
    /// Counts every candidate check, including cached metadata paths
    /// where no network request was needed.
    pub policy_release_age_ms: u64,
    /// Number of candidate versions evaluated by release-age policy.
    pub policy_release_age_checked_count: u64,
    /// Number of release-age checks that rejected a candidate.
    pub policy_release_age_rejected_count: u64,
    /// Number of release-age rejections caused by missing publish time.
    pub policy_release_age_missing_count: u64,
    /// CPU time spent evaluating trust no-downgrade policy checks.
    pub policy_trust_ms: u64,
    /// Number of candidate versions evaluated by trust policy.
    pub policy_trust_checked_count: u64,
    /// Number of trust-policy checks that rejected a candidate.
    pub policy_trust_rejected_count: u64,
}
