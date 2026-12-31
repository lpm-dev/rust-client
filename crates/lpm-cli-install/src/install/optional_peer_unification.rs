//! Conflict-free type-only optional-peer `GraphKey` unification across shared
//! workspace virtual stores (Tier 3B).
//!
//! When a monorepo uses a shared workspace virtual store
//! (`<workspace_root>/node_modules/.lpm/`) without `--strict-hoist`, two
//! workspace importers frequently depend on the exact same package `P` with
//! identical dependencies and required peers, differing only because importer A
//! installs a type-only optional peer `Q` (e.g. `@types/react`, `@types/node`)
//! that importer B does not install.
//!
//! Without unification, `P` hashes to two distinct `GraphKey`s and materializes
//! twice inside `<workspace_root>/node_modules/.lpm/`.
//!
//! This module computes a workspace-wide table of strictly **conflict-free**
//! `@types/*` optional peer bindings and injects them into importer B's linking
//! graph **only** when:
//!
//! 1. The workspace install has >= 2 participating importers sharing
//!    `<workspace_root>/node_modules/.lpm/`, `!strict_hoist` (clean opt-out
//!    under `--strict-hoist`), default omit policy (`!prod` / no `--omit`),
//!    no patches, no `removed_peers`, and no member-local `.npmrc` overrides.
//! 2. `Q` is a type-only `@types/*` package (never a runtime package like
//!    `next`, `expo-router`, `jiti`, or DB drivers — preserving Next.js
//!    `@vercel/nft`/Turbopack, Expo/Metro, Drizzle, Vitest, and
//!    `collect_unresolved_optional_peers_for_entry` runtime isolation).
//! 3. `P` has identical `(name, version, source_sri)` and identical deep
//!    signatures for all regular dependencies and required peers.
//! 4. Every importer that binds `(P_base, local_peer_name)` as an optional peer
//!    agrees on the **exact same** resolved provider `Q` (identical `(name,
//!    version, source_sri)` and identical canonical transitive closure hash).
//! 5. `P`, `Q`, and `Q`'s entire transitive closure are pure, unpatched,
//!    un-scoped `CasBacked` registry packages with valid `sha512-` SRIs,
//!    platform-compatible with `target_platform`, and acyclic closures.
//! 6. Every node in `Q`'s closure is conflict-free against importer B's full
//!    package set, workspace member names, root aliases, and previously
//!    accepted rules (including exact transitive `closure_hash` equality on
//!    any shared `PackageInstanceId` or same-name package).

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lpm_common::PackageInstanceId;
use sha2::{Digest, Sha256};

use super::InstallPackage;
use super::linking::names_stored_object;
use crate::unshared_packages::UnsharedPackages;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct ConsumerBaseKey {
    name: String,
    version: String,
    source_sri: String,
    /// Sorted `(edge_kind, local_name, target_name, target_version, target_source, child_exact_graph_digest)`
    /// for every regular dependency (`0`) and every required peer (`1`).
    required_edges: Vec<(u8, String, String, String, String, [u8; 32])>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct ProviderCanonicalKey {
    name: String,
    version: String,
    source_sri: String,
    closure_hash: [u8; 32],
}

#[derive(Clone, Debug)]
struct UnifiedOptionalPeerRule {
    local_name: String,
    provider_key: ProviderCanonicalKey,
    provider_instance_id: PackageInstanceId,
    /// Self-contained transitive closure starting at `provider_instance_id`,
    /// sanitized with `is_direct = false` and `root_link_names = Some(vec![])`,
    /// paired with each node's canonical transitive closure hash.
    closure: Vec<(InstallPackage, [u8; 32])>,
}

/// Outcome of applying optional-peer unification to one importer's `packages`.
#[derive(Debug, Default)]
pub(super) struct AppliedOptionalPeerUnification {
    /// `PackageInstanceId`s newly appended to `packages` for linking.
    pub(super) injected_provider_ids: HashSet<PackageInstanceId>,
    /// `(consumer_instance_id, injected_local_peer_name)` pairs mutated on
    /// existing consumers so consumer-facing `packages`/`link_targets` can
    /// cleanly revert them when stripping `injected_provider_ids`.
    pub(super) injected_consumer_edges: Vec<(PackageInstanceId, String)>,
}

#[cfg(test)]
impl AppliedOptionalPeerUnification {
    pub(super) fn is_empty(&self) -> bool {
        self.injected_provider_ids.is_empty() && self.injected_consumer_edges.is_empty()
    }
}

const MAX_UNIFICATION_PASSES: usize = 8;

#[derive(Debug)]
struct UnificationPass {
    rules: HashMap<ConsumerBaseKey, Vec<UnifiedOptionalPeerRule>>,
    consumer_optional_sets: HashMap<ConsumerBaseKey, HashSet<Vec<String>>>,
}

/// Workspace-wide index of strictly conflict-free `@types/*` optional peer
/// bindings, scoped to a single [`lpm_common::platform::TargetPlatform`] and
/// the exact set of participating workspace importers.
#[derive(Debug)]
pub(super) struct WorkspaceOptionalPeerIndex {
    target_platform: lpm_common::platform::TargetPlatform,
    eligible_importers: HashSet<PathBuf>,
    passes: Vec<UnificationPass>,
}

fn normalize_importer_dir(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let mut current = path;
    let mut tail = Vec::new();
    while let Some(name) = current.file_name() {
        tail.push(name.to_os_string());
        let Some(parent) = current.parent() else {
            break;
        };
        if let Ok(mut canon) = std::fs::canonicalize(parent) {
            for part in tail.into_iter().rev() {
                canon.push(part);
            }
            return canon;
        }
        current = parent;
    }
    path.to_path_buf()
}

fn effective_member_linker_mode(project_dir: &Path) -> Option<lpm_linker::LinkerMode> {
    let cfg = lpm_cli_config::GlobalConfig::load();
    let pkg = lpm_common::read_text_file_capped(
        &project_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .ok()
    .and_then(|raw| serde_json::from_str::<lpm_workspace::PackageJson>(&raw).ok())
    .unwrap_or_default();
    crate::linker_config::resolve_effective_linker(
        crate::linker_config::current_linker_override(),
        &pkg,
        &cfg,
        project_dir,
    )
    .ok()
}

fn filter_engine_packages_with_policy(
    packages: &mut Vec<InstallPackage>,
    policy: &crate::engine_check::DependencyEnginePolicy,
    ambient_peer_installs: &[String],
) -> bool {
    let mut run = || {
        super::lockfile::filter_dependency_engine_packages_silent(
            packages,
            policy,
            ambient_peer_installs,
        )
        .is_ok()
    };
    if !policy.node_resolution_is_ready()
        && let Ok(handle) = tokio::runtime::Handle::try_current()
        && handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
    {
        return tokio::task::block_in_place(run);
    }
    run()
}

impl WorkspaceOptionalPeerIndex {
    /// Build from an existing workspace lockfile for the active participating
    /// `importers` in a recursive install.
    pub(super) fn from_workspace_lockfile(
        lockfile: &lpm_lockfile::Lockfile,
        active_importers: &[(&str, &Path)],
        route_table: &lpm_registry::RouteTable,
        client: &lpm_registry::RegistryClient,
        gate_stats: &super::GateStats,
        dependency_engine_policy: &crate::engine_check::DependencyEnginePolicy,
    ) -> Option<Self> {
        if active_importers.len() < 2
            || !lockfile.has_workspace_projections()
            || lockfile.metadata.lockfile_version
                < super::MIN_LOCKFILE_VERSION_WITH_AUTHORITATIVE_PEER_STATE
            || !lockfile.patches.is_empty()
        {
            return None;
        }
        // Skip unification if any participating member has a member-local
        // `.npmrc` (which could define private registry credentials/routes
        // unavailable to sibling importers) or member-level `strict_hoist`
        // (which isolates that member into its own `.lpm/`).
        let mut eligible_importers: Vec<(&str, &Path)> = Vec::with_capacity(active_importers.len());
        for &(importer, project_dir) in active_importers {
            if importer != "." && project_dir.join(".npmrc").is_file() {
                return None;
            }
            if crate::linker_config::resolve_effective_strict_hoist_for_project(project_dir)
                || !super::setup::resolve_dedupe_peer_dependents_for_project(project_dir)
            {
                continue;
            }
            eligible_importers.push((importer, project_dir));
        }
        if eligible_importers.len() < 2 {
            return None;
        }

        // Require matching override/resolution/extension/peer/linker policies
        // and zero per-importer patches or removed peers across all
        // participating importers.
        let mut expected_policy: Option<(
            &_,
            &_,
            &_,
            &_,
            &_,
            Option<bool>,
            bool,
            lpm_linker::LinkerMode,
        )> = None;
        for &(importer, project_dir) in &eligible_importers {
            let snapshot = lockfile.importers.get(importer)?;
            if !snapshot.patches.is_empty()
                || snapshot.patches_fingerprint.is_some()
                || !snapshot.removed_peers.is_empty()
            {
                return None;
            }
            let linker_mode = effective_member_linker_mode(project_dir)?;
            let this_policy = (
                &snapshot.lpm_overrides,
                &snapshot.overrides,
                &snapshot.resolutions,
                &snapshot.pnpm_overrides,
                &snapshot.package_extensions_fingerprint,
                snapshot.auto_install_peers,
                snapshot.auto_isolated_peer_conflicts,
                linker_mode,
            );
            match expected_policy {
                None => expected_policy = Some(this_policy),
                Some(prev) if prev != this_policy => return None,
                Some(_) => {}
            }
        }

        // Fast pre-scan over raw lockfile peer edges: unification can only
        // inject optional `@types/*` peers into a consumer package that appears
        // across >= 2 eligible importers with *differing* `@types/*` optional
        // peer sets (where at least one copy carries an optional `@types/*` peer).
        // Checking this directly on the raw lockfile avoids building all
        // importer `InstallPackage` vectors and 2× Tarjan SCC SHA-256 passes
        // when every shared package already has identical type-only optional peers.
        let has_divergent_type_optional_peer = {
            type ArtifactKey<'a> = (&'a str, &'a str, &'a str);
            type TypePeerList<'a> = Vec<(&'a str, &'a str, &'a str)>;
            let mut seen_by_artifact: HashMap<ArtifactKey<'_>, (bool, TypePeerList<'_>)> =
                HashMap::new();
            let mut any_divergent = false;
            let mut any_type_peer = false;
            let mut any_filterable_optional = false;
            let engine_can_prune_optional = dependency_engine_policy.skips_optional_mismatches();
            'scan: for &(importer, _) in &eligible_importers {
                let Some(snapshot) = lockfile.importers.get(importer) else {
                    continue;
                };
                for id in &snapshot.locked_packages {
                    let Some(lp) = lockfile.workspace_packages.get(id) else {
                        continue;
                    };
                    if lp.optional
                        && !any_filterable_optional
                        && (is_type_only_optional_peer_provider(&lp.name)
                            || !lp.dependencies.is_empty()
                            || !lp.dependency_targets.is_empty()
                            || !lp.peer_edges.is_empty())
                    {
                        let platform_incompatible =
                            super::lockfile::platform_meta_from_lockfile(lp)
                                .is_some_and(|meta| !lpm_resolver::is_platform_compatible(&meta));
                        let engine_filterable =
                            engine_can_prune_optional && lp.node_engine.is_some();
                        if platform_incompatible || engine_filterable {
                            any_filterable_optional = true;
                        }
                    }
                    let mut type_peers: Vec<(&str, &str, &str)> = lp
                        .peer_edges
                        .iter()
                        .filter(|edge| {
                            edge.optional && is_type_only_optional_peer_provider(&edge.target_name)
                        })
                        .map(|edge| {
                            (
                                edge.local_name.as_str(),
                                edge.target_name.as_str(),
                                edge.target_version.as_str(),
                            )
                        })
                        .collect();
                    type_peers.sort_unstable();
                    let has_type = !type_peers.is_empty();
                    any_type_peer |= has_type;
                    if any_type_peer && any_filterable_optional {
                        any_divergent = true;
                        break 'scan;
                    }
                    let artifact_key = (
                        lp.name.as_str(),
                        lp.version.as_str(),
                        lp.integrity.as_deref().unwrap_or(""),
                    );
                    match seen_by_artifact.get(&artifact_key) {
                        None => {
                            seen_by_artifact.insert(artifact_key, (has_type, type_peers));
                        }
                        Some((prev_has_type, prev_peers)) => {
                            if (has_type || *prev_has_type) && prev_peers != &type_peers {
                                any_divergent = true;
                                break 'scan;
                            }
                        }
                    }
                }
            }
            any_divergent || (any_type_peer && any_filterable_optional)
        };
        if !has_divergent_type_optional_peer {
            return None;
        }

        let mut importer_graphs: Vec<(Vec<InstallPackage>, Arc<UnsharedPackages>)> =
            Vec::with_capacity(eligible_importers.len());
        let mut eligible_dirs: HashSet<PathBuf> = HashSet::with_capacity(eligible_importers.len());
        let reg_ctx = super::lockfile::RegistrySourceContext::new(route_table, client);
        for &(importer, project_dir) in &eligible_importers {
            let snapshot = lockfile.importers.get(importer)?;
            if snapshot.locked_packages.is_empty() {
                continue;
            }
            let mut root_link_map: HashMap<PackageInstanceId, Vec<String>> = HashMap::new();
            let mut direct_deps: HashMap<String, String> =
                HashMap::with_capacity(snapshot.root_resolutions.len());
            for (local, selected) in &snapshot.root_resolutions {
                if !snapshot.ambient_peer_installs.contains(local) {
                    direct_deps.insert(local.clone(), String::new());
                }
                if let Some(instance_id) = selected.instance_id {
                    root_link_map
                        .entry(instance_id)
                        .or_default()
                        .push(local.clone());
                }
            }
            let mut packages = Vec::with_capacity(snapshot.locked_packages.len());
            for id in &snapshot.locked_packages {
                let lp = lockfile.workspace_packages.get(id)?;
                let pkg = super::lockfile::locked_package_to_install_package(
                    lp,
                    lockfile.metadata.lockfile_version,
                    &root_link_map,
                    &direct_deps,
                    &snapshot.ambient_peer_installs,
                    reg_ctx,
                    gate_stats,
                );
                packages.push(pkg);
            }
            if super::lockfile::filter_platform_packages_for_install(
                &mut packages,
                &snapshot.ambient_peer_installs,
            )
            .is_err()
            {
                return None;
            }
            if !filter_engine_packages_with_policy(
                &mut packages,
                dependency_engine_policy,
                &snapshot.ambient_peer_installs,
            ) {
                return None;
            }
            if !packages.is_empty() {
                eligible_dirs.insert(normalize_importer_dir(project_dir));
                importer_graphs.push((
                    packages,
                    Arc::new(UnsharedPackages::for_project(project_dir)),
                ));
            }
        }
        Self::from_importer_graphs(
            lpm_common::platform::TargetPlatform::effective(),
            eligible_dirs,
            importer_graphs,
        )
    }

    /// Build from freshly projected workspace-union `ResolveResult`s.
    ///
    /// Must be invoked inside the resolution group's `scope_target_platform`
    /// and only when all workspace importers belong to a single equivalence
    /// group with default omit policy and no patches.
    pub(super) fn from_resolved_importers(
        importers: &[(&Path, &lpm_resolver::ResolveResult)],
        route_table: &lpm_registry::RouteTable,
        client: &lpm_registry::RegistryClient,
        workspace_root: &Path,
        dependency_engine_policy: &crate::engine_check::DependencyEnginePolicy,
    ) -> Option<Self> {
        if importers.len() < 2 {
            return None;
        }
        let mut eligible_importers: Vec<(&Path, &lpm_resolver::ResolveResult)> =
            Vec::with_capacity(importers.len());
        for &(project_dir, res) in importers {
            if !res.removed_peers.is_empty() {
                return None;
            }
            if project_dir != workspace_root && project_dir.join(".npmrc").is_file() {
                return None;
            }
            if crate::linker_config::resolve_effective_strict_hoist_for_project(project_dir)
                || !super::setup::resolve_dedupe_peer_dependents_for_project(project_dir)
            {
                continue;
            }
            eligible_importers.push((project_dir, res));
        }
        if eligible_importers.len() < 2 {
            return None;
        }
        let mut expected_linker_mode: Option<lpm_linker::LinkerMode> = None;
        for &(project_dir, _) in &eligible_importers {
            let mode = effective_member_linker_mode(project_dir)?;
            match expected_linker_mode {
                None => expected_linker_mode = Some(mode),
                Some(prev) if prev != mode => return None,
                Some(_) => {}
            }
        }
        // Fast pre-scan over raw resolved peer edges: if no eligible importer
        // binds an optional `@types/*` peer, skip converting all importers to
        // `InstallPackage`s and computing exact SCC digests.
        let has_candidate_type_optional_peer = eligible_importers.iter().any(|&(_, res)| {
            res.packages.iter().any(|pkg| {
                pkg.peers.iter().any(|edge| {
                    edge.optional && is_type_only_optional_peer_provider(&edge.target_name)
                })
            })
        });
        if !has_candidate_type_optional_peer {
            return None;
        }

        let reg_ctx = super::lockfile::RegistrySourceContext::new(route_table, client);
        let mut importer_graphs: Vec<(Vec<InstallPackage>, Arc<UnsharedPackages>)> =
            Vec::with_capacity(eligible_importers.len());
        let mut eligible_dirs: HashSet<PathBuf> = HashSet::with_capacity(eligible_importers.len());
        for &(project_dir, res) in &eligible_importers {
            if res.packages.is_empty() {
                continue;
            }
            // Reconstruct declared root dependency names from `root_resolutions`
            // (excluding ambient peer installs) so `filter_platform_packages_for_install`
            // preserves all declared roots during `prune_after_skipping`.
            let mut declared_deps: HashMap<String, String> =
                HashMap::with_capacity(res.root_resolutions.len());
            for local in res.root_resolutions.keys() {
                if !res.ambient_peer_installs.contains(local) {
                    declared_deps.insert(local.clone(), String::new());
                }
            }
            let Ok(mut packages) = super::lockfile::resolved_to_install_packages(
                &res.packages,
                &declared_deps,
                &res.root_aliases,
                &res.root_resolutions,
                &res.ambient_peer_installs,
                &res.cache,
                reg_ctx,
            ) else {
                return None;
            };
            if super::lockfile::filter_platform_packages_for_install(
                &mut packages,
                &res.ambient_peer_installs,
            )
            .is_err()
            {
                return None;
            }
            if !filter_engine_packages_with_policy(
                &mut packages,
                dependency_engine_policy,
                &res.ambient_peer_installs,
            ) {
                return None;
            }
            if !packages.is_empty() {
                eligible_dirs.insert(normalize_importer_dir(project_dir));
                importer_graphs.push((
                    packages,
                    Arc::new(UnsharedPackages::for_project(project_dir)),
                ));
            }
        }
        Self::from_importer_graphs(
            lpm_common::platform::TargetPlatform::effective(),
            eligible_dirs,
            importer_graphs,
        )
    }

    fn from_importer_graphs(
        target_platform: lpm_common::platform::TargetPlatform,
        eligible_importers: HashSet<PathBuf>,
        mut importers: Vec<(Vec<InstallPackage>, Arc<UnsharedPackages>)>,
    ) -> Option<Self> {
        if importers.len() < 2 {
            return None;
        }

        // Capture originally observed `(ConsumerBaseKey, optional_locals)` pairs
        // during Pass 0 (reusing its Tarjan SCC digests) so later bottom-up
        // passes only converge importers onto consumer states that already
        // existed in at least one importer, never synthesizing an unobserved
        // third GraphKey.
        let mut original_consumer_optional_sets: Option<
            HashMap<ConsumerBaseKey, HashSet<Vec<String>>>,
        > = None;
        let mut passes: Vec<UnificationPass> = Vec::new();
        let empty_workspace_members: HashSet<String> = HashSet::new();

        for _ in 0..MAX_UNIFICATION_PASSES {
            let Some(pass) =
                discover_unification_pass(&importers, &mut original_consumer_optional_sets)
            else {
                break;
            };
            let mut any_changed = false;
            for (packages, unshared) in &mut importers {
                let applied = apply_unification_pass(
                    &pass,
                    unshared,
                    packages,
                    None,
                    &empty_workspace_members,
                );
                if !applied.injected_consumer_edges.is_empty() {
                    any_changed = true;
                }
            }
            if !any_changed {
                break;
            }
            passes.push(pass);
        }

        if passes.is_empty() {
            return None;
        }
        Some(Self {
            target_platform,
            eligible_importers,
            passes,
        })
    }

    /// Apply conflict-free `@types/*` optional-peer unification to one
    /// importer's `packages` before `LinkPlanV2` construction.
    ///
    /// Saves `packages_for_lockfile` before mutating `packages` (when `None`)
    /// so `lpm.lock` stays byte-for-byte identical to the un-unified graph.
    pub(super) fn apply_to_importer(
        &self,
        project_dir: &Path,
        packages: &mut Vec<InstallPackage>,
        packages_for_lockfile: &mut Option<Vec<InstallPackage>>,
        workspace_member_names: &HashSet<String>,
    ) -> AppliedOptionalPeerUnification {
        self.apply_to_importer_inner(
            project_dir,
            packages,
            Some(packages_for_lockfile),
            workspace_member_names,
        )
    }

    /// Apply conflict-free `@types/*` optional-peer unification to one
    /// importer's `packages` without snapshotting a pre-unification clone for
    /// lockfile persistence (for replay paths that never rewrite `lpm.lock`).
    pub(super) fn apply_to_importer_without_lockfile_snapshot(
        &self,
        project_dir: &Path,
        packages: &mut Vec<InstallPackage>,
        workspace_member_names: &HashSet<String>,
    ) -> AppliedOptionalPeerUnification {
        self.apply_to_importer_inner(project_dir, packages, None, workspace_member_names)
    }

    fn apply_to_importer_inner(
        &self,
        project_dir: &Path,
        packages: &mut Vec<InstallPackage>,
        mut packages_for_lockfile: Option<&mut Option<Vec<InstallPackage>>>,
        workspace_member_names: &HashSet<String>,
    ) -> AppliedOptionalPeerUnification {
        if self.passes.is_empty()
            || packages.is_empty()
            || self.target_platform != lpm_common::platform::TargetPlatform::effective()
            || !self
                .eligible_importers
                .contains(&normalize_importer_dir(project_dir))
        {
            return AppliedOptionalPeerUnification::default();
        }
        let unshared = UnsharedPackages::for_project(project_dir);
        let mut combined = AppliedOptionalPeerUnification::default();
        for pass in &self.passes {
            let applied = apply_unification_pass(
                pass,
                &unshared,
                packages,
                packages_for_lockfile.as_deref_mut(),
                workspace_member_names,
            );
            combined
                .injected_provider_ids
                .extend(applied.injected_provider_ids);
            combined
                .injected_consumer_edges
                .extend(applied.injected_consumer_edges);
        }
        combined
    }
}

fn discover_unification_pass(
    importers: &[(Vec<InstallPackage>, Arc<UnsharedPackages>)],
    original_consumer_optional_sets: &mut Option<HashMap<ConsumerBaseKey, HashSet<Vec<String>>>>,
) -> Option<UnificationPass> {
    struct ObservedBinding {
        provider_key: ProviderCanonicalKey,
        provider_instance_id: PackageInstanceId,
        closure: Vec<(InstallPackage, [u8; 32])>,
    }
    enum BindingState {
        Unique(Box<ObservedBinding>),
        Conflict,
    }

    let mut consumer_importers: HashMap<ConsumerBaseKey, HashSet<usize>> = HashMap::new();
    let mut consumer_optional_sets: HashMap<ConsumerBaseKey, HashSet<Vec<String>>> = HashMap::new();
    let mut bound_importers: HashMap<(ConsumerBaseKey, String), HashSet<usize>> = HashMap::new();
    let mut bindings: HashMap<(ConsumerBaseKey, String), BindingState> = HashMap::new();

    for (importer_idx, (packages, unshared)) in importers.iter().enumerate() {
        let mut by_id: HashMap<PackageInstanceId, usize> = HashMap::with_capacity(packages.len());
        for (idx, pkg) in packages.iter().enumerate() {
            if let Some(id) = pkg.instance_id {
                by_id.insert(id, idx);
            }
        }
        let extra_aliases = collect_package_aliases(packages, &by_id);
        let eligible: Vec<bool> = packages
            .iter()
            .enumerate()
            .map(|(idx, pkg)| package_is_unification_eligible(pkg, unshared, &extra_aliases[idx]))
            .collect();
        let exact_digests = compute_exact_graph_digests(packages, &by_id, &eligible);
        let mut closure_hashes: Vec<Option<[u8; 32]>> = vec![None; packages.len()];
        let mut closure_state: Vec<u8> = vec![0; packages.len()];

        for (idx, pkg) in packages.iter().enumerate() {
            if !eligible[idx] {
                continue;
            }
            let Some(base_key) = consumer_base_key(pkg, packages, &by_id, &exact_digests) else {
                continue;
            };
            consumer_importers
                .entry(base_key.clone())
                .or_default()
                .insert(importer_idx);
            let mut observed_optional_locals: Vec<String> = pkg
                .peers
                .iter()
                .filter(|p| p.optional)
                .map(|p| p.local_name.clone())
                .collect();
            observed_optional_locals.sort_unstable();
            consumer_optional_sets
                .entry(base_key.clone())
                .or_default()
                .insert(observed_optional_locals);

            for peer in &pkg.peers {
                if !peer.optional {
                    continue;
                }
                let slot_key = (base_key.clone(), peer.local_name.clone());
                bound_importers
                    .entry(slot_key.clone())
                    .or_default()
                    .insert(importer_idx);

                if matches!(bindings.get(&slot_key), Some(BindingState::Conflict)) {
                    continue;
                }
                let Some(&provider_idx) = pkg
                    .peer_targets
                    .get(&peer.local_name)
                    .and_then(|id| by_id.get(id))
                else {
                    bindings.insert(slot_key, BindingState::Conflict);
                    continue;
                };
                let provider_pkg = &packages[provider_idx];
                // Default-on unification is strictly restricted to type-only
                // `@types/*` optional peer providers so runtime packages
                // (`next`, `expo-router`, `jiti`, DB drivers, etc.) are never
                // exposed to an importer that did not install them.
                if !is_type_only_optional_peer_provider(&provider_pkg.name) {
                    bindings.insert(slot_key, BindingState::Conflict);
                    continue;
                }
                let Some(closure_hash) = compute_eligible_closure_hash(
                    provider_idx,
                    packages,
                    &by_id,
                    &eligible,
                    &mut closure_hashes,
                    &mut closure_state,
                ) else {
                    bindings.insert(slot_key, BindingState::Conflict);
                    continue;
                };
                let Some(provider_sri) = provider_pkg.integrity.as_deref() else {
                    bindings.insert(slot_key, BindingState::Conflict);
                    continue;
                };
                let Some(provider_id) = provider_pkg.instance_id else {
                    bindings.insert(slot_key, BindingState::Conflict);
                    continue;
                };
                let provider_key = ProviderCanonicalKey {
                    name: provider_pkg.name.clone(),
                    version: provider_pkg.version.clone(),
                    source_sri: provider_sri.to_owned(),
                    closure_hash,
                };

                match bindings.get(&slot_key) {
                    Some(BindingState::Unique(existing))
                        if existing.provider_key == provider_key => {}
                    Some(BindingState::Unique(_)) => {
                        bindings.insert(slot_key, BindingState::Conflict);
                    }
                    Some(BindingState::Conflict) => {}
                    None => {
                        let Some(closure) = extract_sanitized_closure(
                            provider_idx,
                            packages,
                            &by_id,
                            &eligible,
                            &closure_hashes,
                        ) else {
                            bindings.insert(slot_key, BindingState::Conflict);
                            continue;
                        };
                        bindings.insert(
                            slot_key,
                            BindingState::Unique(Box::new(ObservedBinding {
                                provider_key,
                                provider_instance_id: provider_id,
                                closure,
                            })),
                        );
                    }
                }
            }
        }
    }

    let mut rules: HashMap<ConsumerBaseKey, Vec<UnifiedOptionalPeerRule>> = HashMap::new();
    for ((base_key, local_name), state) in bindings {
        let BindingState::Unique(binding) = state else {
            continue;
        };
        let total_importers = consumer_importers.get(&base_key).map_or(0, HashSet::len);
        let binding_importers = bound_importers
            .get(&(base_key.clone(), local_name.clone()))
            .map_or(0, HashSet::len);
        if total_importers < 2 || binding_importers == 0 || binding_importers >= total_importers {
            continue;
        }
        rules
            .entry(base_key)
            .or_default()
            .push(UnifiedOptionalPeerRule {
                local_name,
                provider_key: binding.provider_key,
                provider_instance_id: binding.provider_instance_id,
                closure: binding.closure,
            });
    }
    // Retain only base keys whose combined unified optional-peer set already
    // existed in the original unmutated workspace so disjoint optional-peer
    // sets (`[Q1]` vs `[Q2]`) or cross-pass mutations never synthesize a
    // brand-new unobserved GraphKey.
    rules.retain(|base_key, list| {
        list.sort_by(|a, b| a.local_name.cmp(&b.local_name));
        let combined: Vec<String> = list.iter().map(|r| r.local_name.clone()).collect();
        let in_current = consumer_optional_sets
            .get(base_key)
            .is_some_and(|sets| sets.contains(&combined));
        if !in_current {
            return false;
        }
        original_consumer_optional_sets.as_ref().is_none_or(|orig| {
            orig.get(base_key)
                .is_some_and(|sets| sets.contains(&combined))
        })
    });
    if rules.is_empty() {
        return None;
    }
    if original_consumer_optional_sets.is_none() {
        *original_consumer_optional_sets = Some(consumer_optional_sets.clone());
    }
    consumer_optional_sets.retain(|base_key, _| rules.contains_key(base_key));
    Some(UnificationPass {
        rules,
        consumer_optional_sets,
    })
}

fn apply_unification_pass(
    pass: &UnificationPass,
    unshared: &UnsharedPackages,
    packages: &mut Vec<InstallPackage>,
    packages_for_lockfile: Option<&mut Option<Vec<InstallPackage>>>,
    workspace_member_names: &HashSet<String>,
) -> AppliedOptionalPeerUnification {
    if pass.rules.is_empty() || packages.is_empty() {
        return AppliedOptionalPeerUnification::default();
    }
    let mut by_id: HashMap<PackageInstanceId, usize> = HashMap::with_capacity(packages.len());
    for (idx, pkg) in packages.iter().enumerate() {
        if let Some(id) = pkg.instance_id {
            by_id.insert(id, idx);
        }
    }
    let extra_aliases = collect_package_aliases(packages, &by_id);
    let eligible: Vec<bool> = packages
        .iter()
        .enumerate()
        .map(|(idx, pkg)| package_is_unification_eligible(pkg, unshared, &extra_aliases[idx]))
        .collect();
    let mut closure_hashes: Vec<Option<[u8; 32]>> = vec![None; packages.len()];
    let mut closure_state: Vec<u8> = vec![0; packages.len()];
    for idx in 0..packages.len() {
        if eligible[idx] {
            let _ = compute_eligible_closure_hash(
                idx,
                packages,
                &by_id,
                &eligible,
                &mut closure_hashes,
                &mut closure_state,
            );
        }
    }

    // Track every package name already present in Importer B (including
    // workspace member dependencies and root alias local names), along with
    // the exact `(version, sri, closure_hash)` triple of each existing node.
    #[derive(Clone, Eq, Hash, PartialEq)]
    enum ExistingNameEntry {
        Registry {
            version: String,
            sri: String,
            closure_hash: Option<[u8; 32]>,
        },
        Opaque,
    }
    let mut names_present: HashMap<String, HashSet<ExistingNameEntry>> =
        HashMap::with_capacity(packages.len() + workspace_member_names.len());
    for member_name in workspace_member_names {
        names_present
            .entry(member_name.clone())
            .or_default()
            .insert(ExistingNameEntry::Opaque);
    }
    for (idx, pkg) in packages.iter().enumerate() {
        let entry = if eligible[idx]
            && let Some(sri) = pkg.integrity.as_deref()
        {
            ExistingNameEntry::Registry {
                version: pkg.version.clone(),
                sri: sri.to_owned(),
                closure_hash: closure_hashes[idx],
            }
        } else {
            ExistingNameEntry::Opaque
        };
        names_present
            .entry(pkg.name.clone())
            .or_default()
            .insert(entry);
        if let Some(root_links) = pkg.root_link_names.as_deref() {
            for alias in root_links {
                if alias != &pkg.name {
                    names_present
                        .entry(alias.clone())
                        .or_default()
                        .insert(ExistingNameEntry::Opaque);
                }
            }
        }
    }
    let mut planned_by_id: HashMap<PackageInstanceId, [u8; 32]> =
        HashMap::with_capacity(packages.len());
    for (idx, pkg) in packages.iter().enumerate() {
        if let (Some(id), Some(hash)) = (pkg.instance_id, closure_hashes[idx]) {
            planned_by_id.insert(id, hash);
        }
    }

    let exact_digests = compute_exact_graph_digests(packages, &by_id, &eligible);
    struct PlannedBinding<'a> {
        consumer_idx: usize,
        consumer_id: PackageInstanceId,
        rule: &'a UnifiedOptionalPeerRule,
    }
    let mut planned: Vec<PlannedBinding<'_>> = Vec::new();
    for (idx, pkg) in packages.iter().enumerate() {
        if !eligible[idx] {
            continue;
        }
        let Some(consumer_id) = pkg.instance_id else {
            continue;
        };
        let Some(base_key) = consumer_base_key(pkg, packages, &by_id, &exact_digests) else {
            continue;
        };
        let Some(candidate_rules) = pass.rules.get(&base_key) else {
            continue;
        };
        let Some(observed_sets) = pass.consumer_optional_sets.get(&base_key) else {
            continue;
        };
        // Every existing optional peer on `pkg` must already be part of
        // `candidate_rules`; if `pkg` carries any runtime or conflicting
        // optional peer outside the unified set, applying `@types/*` rules
        // would synthesize an unobserved third GraphKey.
        let candidate_locals: HashSet<&str> = candidate_rules
            .iter()
            .map(|r| r.local_name.as_str())
            .collect();
        if pkg
            .peers
            .iter()
            .filter(|peer| peer.optional)
            .any(|peer| !candidate_locals.contains(peer.local_name.as_str()))
        {
            continue;
        }

        // Collect every missing rule for this consumer and verify the
        // resulting optional-peer set matches an observed importer binding
        // set atomically (all-or-nothing per consumer).
        let mut missing_rules: Vec<&UnifiedOptionalPeerRule> = Vec::new();
        let mut resulting_optional_locals: Vec<String> = pkg
            .peers
            .iter()
            .filter(|peer| peer.optional)
            .map(|peer| peer.local_name.clone())
            .collect();
        let mut consumer_blocked = false;
        for rule in candidate_rules {
            if pkg
                .peers
                .iter()
                .any(|peer| peer.local_name == rule.local_name)
            {
                continue;
            }
            if pkg
                .dependencies
                .iter()
                .any(|(local, _)| local == &rule.local_name)
            {
                consumer_blocked = true;
                break;
            }
            resulting_optional_locals.push(rule.local_name.clone());
            missing_rules.push(rule);
        }
        if consumer_blocked || missing_rules.is_empty() {
            continue;
        }
        resulting_optional_locals.sort_unstable();
        if !observed_sets.contains(&resulting_optional_locals) {
            continue;
        }

        // Stage all missing rules for `pkg` into temporary maps so partial
        // conflicts reject the consumer atomically without leaving behind
        // half-applied rules that would synthesize an unobserved GraphKey.
        let mut stage_planned_by_id: HashMap<PackageInstanceId, [u8; 32]> = HashMap::new();
        let mut stage_names_present: HashMap<String, HashSet<ExistingNameEntry>> = HashMap::new();
        let mut all_rules_ok = true;
        for &rule in &missing_rules {
            let closure_pkgs: Vec<InstallPackage> =
                rule.closure.iter().map(|(n, _)| n.clone()).collect();
            let mut closure_by_id: HashMap<PackageInstanceId, usize> =
                HashMap::with_capacity(closure_pkgs.len());
            for (c_idx, node) in closure_pkgs.iter().enumerate() {
                if let Some(id) = node.instance_id {
                    closure_by_id.insert(id, c_idx);
                }
            }
            let mut closure_aliases = collect_package_aliases(&closure_pkgs, &closure_by_id);
            if let Some(&root_c_idx) = closure_by_id.get(&rule.provider_instance_id)
                && rule.local_name != closure_pkgs[root_c_idx].name
            {
                closure_aliases[root_c_idx].push(rule.local_name.clone());
            }

            let closure_ok =
                rule.closure
                    .iter()
                    .enumerate()
                    .all(|(c_idx, (node, node_closure_hash))| {
                        if !package_is_unification_eligible(node, unshared, &closure_aliases[c_idx])
                        {
                            return false;
                        }
                        if !node
                            .platform
                            .as_ref()
                            .is_none_or(lpm_resolver::is_platform_compatible)
                        {
                            return false;
                        }
                        let Some(node_id) = node.instance_id else {
                            return false;
                        };
                        let Some(node_sri) = node.integrity.as_deref() else {
                            return false;
                        };
                        if let Some(&existing_idx) = by_id.get(&node_id) {
                            if closure_hashes[existing_idx] != Some(*node_closure_hash) {
                                return false;
                            }
                        } else if let Some(&planned_hash) = stage_planned_by_id
                            .get(&node_id)
                            .or_else(|| planned_by_id.get(&node_id))
                            && planned_hash != *node_closure_hash
                        {
                            return false;
                        }
                        let expected = ExistingNameEntry::Registry {
                            version: node.version.clone(),
                            sri: node_sri.to_owned(),
                            closure_hash: Some(*node_closure_hash),
                        };
                        if let Some(existing_set) = names_present.get(&node.name)
                            && !existing_set.iter().all(|entry| entry == &expected)
                        {
                            return false;
                        }
                        if let Some(staged_set) = stage_names_present.get(&node.name)
                            && !staged_set.iter().all(|entry| entry == &expected)
                        {
                            return false;
                        }
                        true
                    });
            if !closure_ok {
                all_rules_ok = false;
                break;
            }
            for (node, node_closure_hash) in &rule.closure {
                if let (Some(node_id), Some(node_sri)) =
                    (node.instance_id, node.integrity.as_deref())
                {
                    stage_planned_by_id.insert(node_id, *node_closure_hash);
                    stage_names_present
                        .entry(node.name.clone())
                        .or_default()
                        .insert(ExistingNameEntry::Registry {
                            version: node.version.clone(),
                            sri: node_sri.to_owned(),
                            closure_hash: Some(*node_closure_hash),
                        });
                }
            }
        }
        if !all_rules_ok {
            continue;
        }
        for (node_id, hash) in stage_planned_by_id {
            planned_by_id.insert(node_id, hash);
        }
        for (name, entries) in stage_names_present {
            names_present.entry(name).or_default().extend(entries);
        }
        for rule in missing_rules {
            planned.push(PlannedBinding {
                consumer_idx: idx,
                consumer_id,
                rule,
            });
        }
    }

    // Reject any consumer whose transitive dependency/peer closure reaches
    // another mutated consumer within this pass: mutating a child `D` changes
    // `D`'s real GraphKey digest, so parent `P` is evaluated in the next pass
    // once `D`'s new digest is settled. Computed in O(V + E) via Tarjan SCC
    // condensation and memoized reachability DP over the DAG of SCCs.
    let mut is_planned_consumer = vec![false; packages.len()];
    let mut planned_consumer_count = 0usize;
    for binding in &planned {
        if !is_planned_consumer[binding.consumer_idx] {
            is_planned_consumer[binding.consumer_idx] = true;
            planned_consumer_count += 1;
        }
    }
    if planned_consumer_count > 1 {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum PlannedReach {
            None,
            Only(usize),
            Multiple,
        }
        impl PlannedReach {
            fn merge(self, other: Self) -> Self {
                match (self, other) {
                    (Self::None, x) | (x, Self::None) => x,
                    (Self::Only(a), Self::Only(b)) if a == b => Self::Only(a),
                    _ => Self::Multiple,
                }
            }
        }

        let n = packages.len();
        let mut next_index = 0u32;
        let mut indices = vec![u32::MAX; n];
        let mut lowlink = vec![0u32; n];
        let mut on_stack = vec![false; n];
        let mut tarjan_stack: Vec<usize> = Vec::with_capacity(n);
        let mut scc_of = vec![usize::MAX; n];
        let mut scc_reach: Vec<PlannedReach> = Vec::new();

        // Iterative Tarjan SCC + reverse-topological PlannedReach DP.
        let mut call_stack: Vec<(usize, usize, Vec<usize>)> = Vec::new();
        let neighbors_of = |u: usize| -> Vec<usize> {
            let pkg = &packages[u];
            pkg.dependency_targets
                .values()
                .chain(pkg.peer_targets.values())
                .filter_map(|id| by_id.get(id).copied())
                .collect()
        };
        for start in 0..n {
            if indices[start] != u32::MAX {
                continue;
            }
            indices[start] = next_index;
            lowlink[start] = next_index;
            next_index += 1;
            on_stack[start] = true;
            tarjan_stack.push(start);
            call_stack.push((start, 0, neighbors_of(start)));

            while let Some((u, next_v)) = call_stack.last_mut().map(|(u, edge_pos, nbrs)| {
                let next_v = nbrs.get(*edge_pos).copied();
                if next_v.is_some() {
                    *edge_pos += 1;
                }
                (*u, next_v)
            }) {
                if let Some(v) = next_v {
                    if indices[v] == u32::MAX {
                        indices[v] = next_index;
                        lowlink[v] = next_index;
                        next_index += 1;
                        on_stack[v] = true;
                        tarjan_stack.push(v);
                        call_stack.push((v, 0, neighbors_of(v)));
                    } else if on_stack[v] {
                        lowlink[u] = lowlink[u].min(indices[v]);
                    }
                } else {
                    call_stack.pop();
                    if lowlink[u] == indices[u] {
                        let scc_id = scc_reach.len();
                        let mut members = Vec::new();
                        while let Some(w) = tarjan_stack.pop() {
                            on_stack[w] = false;
                            scc_of[w] = scc_id;
                            members.push(w);
                            if w == u {
                                break;
                            }
                        }
                        let mut reach = PlannedReach::None;
                        for &m in &members {
                            if is_planned_consumer[m] {
                                reach = reach.merge(PlannedReach::Only(m));
                            }
                            let pkg = &packages[m];
                            for next_id in pkg
                                .dependency_targets
                                .values()
                                .chain(pkg.peer_targets.values())
                            {
                                if let Some(&v) = by_id.get(next_id) {
                                    let sv = scc_of[v];
                                    if sv != scc_id {
                                        reach = reach.merge(scc_reach[sv]);
                                    }
                                }
                            }
                        }
                        scc_reach.push(reach);
                    }
                    if let Some(&(parent, _, _)) = call_stack.last() {
                        lowlink[parent] = lowlink[parent].min(lowlink[u]);
                    }
                }
            }
        }

        let mut bindings_by_consumer: HashMap<usize, Vec<usize>> = HashMap::new();
        for (b_idx, binding) in planned.iter().enumerate() {
            bindings_by_consumer
                .entry(binding.consumer_idx)
                .or_default()
                .push(b_idx);
        }

        let mut blocked_consumers = vec![false; n];
        let mut any_blocked = false;
        for (consumer_idx, binding_indices) in bindings_by_consumer {
            let mut reach = PlannedReach::None;
            let pkg = &packages[consumer_idx];
            for next_id in pkg
                .dependency_targets
                .values()
                .chain(pkg.peer_targets.values())
            {
                if let Some(&v) = by_id.get(next_id) {
                    reach = reach.merge(scc_reach[scc_of[v]]);
                }
            }
            for b_idx in binding_indices {
                for (node, _) in &planned[b_idx].rule.closure {
                    if let Some(node_id) = node.instance_id
                        && let Some(&v) = by_id.get(&node_id)
                    {
                        reach = reach.merge(scc_reach[scc_of[v]]);
                    }
                    for next_id in node
                        .dependency_targets
                        .values()
                        .chain(node.peer_targets.values())
                    {
                        if let Some(&v) = by_id.get(next_id) {
                            reach = reach.merge(scc_reach[scc_of[v]]);
                        }
                    }
                }
            }
            let blocked = match reach {
                PlannedReach::None => false,
                PlannedReach::Only(target) => target != consumer_idx,
                PlannedReach::Multiple => true,
            };
            if blocked {
                blocked_consumers[consumer_idx] = true;
                any_blocked = true;
            }
        }
        if any_blocked {
            planned.retain(|b| !blocked_consumers[b.consumer_idx]);
        }
    }

    if planned.is_empty() {
        return AppliedOptionalPeerUnification::default();
    }

    if let Some(lockfile_slot) = packages_for_lockfile
        && lockfile_slot.is_none()
    {
        *lockfile_slot = Some(packages.clone());
    }

    let mut applied = AppliedOptionalPeerUnification::default();
    let mut to_append: Vec<InstallPackage> = Vec::new();
    let mut known_ids: HashSet<PackageInstanceId> = by_id.keys().copied().collect();

    for binding in planned {
        let rule = binding.rule;
        for (node, _) in &rule.closure {
            let Some(node_id) = node.instance_id else {
                continue;
            };
            if known_ids.insert(node_id) {
                applied.injected_provider_ids.insert(node_id);
                to_append.push(node.clone());
            }
        }
        let consumer = &mut packages[binding.consumer_idx];
        if !consumer
            .peers
            .iter()
            .any(|peer| peer.local_name == rule.local_name)
        {
            consumer.peers.push(
                lpm_common::PeerEdge::registry(
                    &rule.local_name,
                    &rule.provider_key.name,
                    &rule.provider_key.version,
                )
                .optional(true),
            );
            consumer
                .peers
                .sort_by(|left, right| left.local_name.cmp(&right.local_name));
            consumer
                .peer_targets
                .insert(rule.local_name.clone(), rule.provider_instance_id);
            applied
                .injected_consumer_edges
                .push((binding.consumer_id, rule.local_name.clone()));
        }
    }

    packages.extend(to_append);
    applied
}

fn is_type_only_optional_peer_provider(name: &str) -> bool {
    name.starts_with("@types/")
}

fn collect_package_aliases(
    packages: &[InstallPackage],
    by_id: &HashMap<PackageInstanceId, usize>,
) -> Vec<Vec<String>> {
    let mut aliases: Vec<Vec<String>> = vec![Vec::new(); packages.len()];
    for (idx, pkg) in packages.iter().enumerate() {
        if let Some(root_links) = pkg.root_link_names.as_deref() {
            for link in root_links {
                if link != &pkg.name {
                    aliases[idx].push(link.clone());
                }
            }
        }
        for (local, canonical) in &pkg.aliases {
            if local != canonical
                && let Some(&target_idx) = pkg
                    .dependency_targets
                    .get(local)
                    .and_then(|id| by_id.get(id))
            {
                aliases[target_idx].push(local.clone());
            }
        }
        for peer in &pkg.peers {
            if peer.local_name != peer.target_name
                && let Some(&target_idx) = pkg
                    .peer_targets
                    .get(&peer.local_name)
                    .and_then(|id| by_id.get(id))
            {
                aliases[target_idx].push(peer.local_name.clone());
            }
        }
    }
    aliases
}

fn package_is_unification_eligible(
    pkg: &InstallPackage,
    unshared: &UnsharedPackages,
    extra_aliases: &[String],
) -> bool {
    pkg.instance_id.is_some()
        && pkg.integrity.as_deref().is_some_and(names_stored_object)
        && matches!(pkg.source_kind(), Ok(lpm_lockfile::Source::Registry { .. }))
        && matches!(
            unshared.scope_if_claimed(
                std::iter::once(pkg.name.as_str()).chain(extra_aliases.iter().map(String::as_str))
            ),
            Some(None)
        )
}

/// Compute exact, cycle-safe structural digests for every node in `packages`
/// using Tarjan's strongly connected components algorithm. Unlike a shallow
/// fallback, this preserves all transitive dependency and peer edges even across
/// cyclic or unshared subgraphs so `consumer_base_key` can never collapse two
/// consumers whose real `GraphKey`s diverge.
fn compute_exact_graph_digests(
    packages: &[InstallPackage],
    by_id: &HashMap<PackageInstanceId, usize>,
    eligible: &[bool],
) -> Vec<[u8; 32]> {
    let n = packages.len();
    let mut adj: Vec<Vec<(u8, String, usize)>> = Vec::with_capacity(n);
    for pkg in packages {
        let mut edges = Vec::with_capacity(pkg.dependencies.len() + pkg.peers.len());
        for (local, _) in &pkg.dependencies {
            if let Some(&target_idx) = pkg
                .dependency_targets
                .get(local)
                .and_then(|id| by_id.get(id))
            {
                edges.push((0u8, local.clone(), target_idx));
            }
        }
        for peer in &pkg.peers {
            if let Some(&target_idx) = pkg
                .peer_targets
                .get(&peer.local_name)
                .and_then(|id| by_id.get(id))
            {
                edges.push((
                    if peer.optional { 2u8 } else { 1u8 },
                    peer.local_name.clone(),
                    target_idx,
                ));
            }
        }
        edges.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        adj.push(edges);
    }

    // Iterative Tarjan SCC so deep dependency graphs cannot overflow the stack.
    let mut index_counter: usize = 0;
    let mut indices: Vec<Option<usize>> = vec![None; n];
    let mut lowlink: Vec<usize> = vec![0; n];
    let mut on_stack: Vec<bool> = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut sccs: Vec<Vec<usize>> = Vec::new();

    for start in 0..n {
        if indices[start].is_some() {
            continue;
        }
        let mut call_stack: Vec<(usize, usize)> = vec![(start, 0)];
        indices[start] = Some(index_counter);
        lowlink[start] = index_counter;
        index_counter += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;

        while let Some((v, edge_pos)) = call_stack.last_mut() {
            let v = *v;
            if *edge_pos < adj[v].len() {
                let (_, _, w) = adj[v][*edge_pos];
                *edge_pos += 1;
                if indices[w].is_none() {
                    indices[w] = Some(index_counter);
                    lowlink[w] = index_counter;
                    index_counter += 1;
                    tarjan_stack.push(w);
                    on_stack[w] = true;
                    call_stack.push((w, 0));
                } else if on_stack[w] {
                    lowlink[v] = lowlink[v].min(indices[w].unwrap_or(lowlink[v]));
                }
            } else {
                if Some(lowlink[v]) == indices[v] {
                    let mut scc = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        scc.push(w);
                        if w == v {
                            break;
                        }
                    }
                    sccs.push(scc);
                }
                let finished_low = lowlink[v];
                call_stack.pop();
                if let Some((parent, _)) = call_stack.last() {
                    lowlink[*parent] = lowlink[*parent].min(finished_low);
                }
            }
        }
    }

    let mut digests: Vec<[u8; 32]> = vec![[0u8; 32]; n];
    let hash_node_base = |u: usize, digests: &[[u8; 32]], in_scc: &HashSet<usize>| -> [u8; 32] {
        let pkg = &packages[u];
        let mut hasher = Sha256::new();
        hasher.update(b"lpm-opt-peer-node-v2\0");
        hasher.update([u8::from(eligible[u])]);
        for field in [
            pkg.name.as_str(),
            pkg.version.as_str(),
            pkg.source.as_str(),
            pkg.integrity.as_deref().unwrap_or(""),
        ] {
            hasher.update((field.len() as u64).to_le_bytes());
            hasher.update(field.as_bytes());
        }
        // Hash all external edges (already computed since Tarjan outputs SCCs in
        // reverse topological order).
        for (kind, local, target_idx) in &adj[u] {
            if !in_scc.contains(target_idx) {
                hasher.update([*kind]);
                hasher.update((local.len() as u64).to_le_bytes());
                hasher.update(local.as_bytes());
                hasher.update(digests[*target_idx]);
            }
        }
        hasher.finalize().into()
    };

    for scc in sccs {
        let in_scc: HashSet<usize> = scc.iter().copied().collect();
        let has_internal_edge =
            scc.len() > 1 || (scc.len() == 1 && adj[scc[0]].iter().any(|(_, _, t)| *t == scc[0]));
        if !has_internal_edge {
            let u = scc[0];
            digests[u] = hash_node_base(u, &digests, &in_scc);
            continue;
        }
        // Cyclic SCC: refine node labels across internal edges, then fold into a
        // canonical SCC digest paired with each member's refined label.
        let mut labels: HashMap<usize, [u8; 32]> = scc
            .iter()
            .map(|&u| (u, hash_node_base(u, &digests, &in_scc)))
            .collect();
        let rounds = scc.len().clamp(2, 4);
        for _ in 0..rounds {
            let mut next_labels = HashMap::with_capacity(scc.len());
            for &u in &scc {
                let mut hasher = Sha256::new();
                hasher.update(b"lpm-opt-peer-scc-round-v2\0");
                hasher.update(labels[&u]);
                for (kind, local, target_idx) in &adj[u] {
                    if in_scc.contains(target_idx) {
                        hasher.update([*kind]);
                        hasher.update((local.len() as u64).to_le_bytes());
                        hasher.update(local.as_bytes());
                        hasher.update(labels[target_idx]);
                    }
                }
                next_labels.insert(u, hasher.finalize().into());
            }
            labels = next_labels;
        }
        let mut sorted_member_labels: Vec<[u8; 32]> = labels.values().copied().collect();
        sorted_member_labels.sort_unstable();
        let mut scc_hasher = Sha256::new();
        scc_hasher.update(b"lpm-opt-peer-scc-v2\0");
        scc_hasher.update((sorted_member_labels.len() as u64).to_le_bytes());
        for label in &sorted_member_labels {
            scc_hasher.update(label);
        }
        let scc_digest: [u8; 32] = scc_hasher.finalize().into();
        for &u in &scc {
            let mut member_hasher = Sha256::new();
            member_hasher.update(b"lpm-opt-peer-scc-member-v2\0");
            member_hasher.update(scc_digest);
            member_hasher.update(labels[&u]);
            digests[u] = member_hasher.finalize().into();
        }
    }

    digests
}

fn consumer_base_key(
    pkg: &InstallPackage,
    packages: &[InstallPackage],
    by_id: &HashMap<PackageInstanceId, usize>,
    exact_digests: &[[u8; 32]],
) -> Option<ConsumerBaseKey> {
    let source_sri = pkg.integrity.as_deref()?;
    let mut required_edges = Vec::with_capacity(pkg.dependencies.len() + pkg.peers.len());
    for (local, _) in &pkg.dependencies {
        let &target_idx = pkg
            .dependency_targets
            .get(local)
            .and_then(|id| by_id.get(id))?;
        let target = &packages[target_idx];
        required_edges.push((
            0u8,
            local.clone(),
            target.name.clone(),
            target.version.clone(),
            target.source.clone(),
            exact_digests[target_idx],
        ));
    }
    for peer in &pkg.peers {
        if peer.optional {
            continue;
        }
        let &target_idx = pkg
            .peer_targets
            .get(&peer.local_name)
            .and_then(|id| by_id.get(id))?;
        let target = &packages[target_idx];
        required_edges.push((
            1u8,
            peer.local_name.clone(),
            target.name.clone(),
            target.version.clone(),
            target.source.clone(),
            exact_digests[target_idx],
        ));
    }
    required_edges.sort_unstable();
    Some(ConsumerBaseKey {
        name: pkg.name.clone(),
        version: pkg.version.clone(),
        source_sri: source_sri.to_owned(),
        required_edges,
    })
}

fn compute_eligible_closure_hash(
    idx: usize,
    packages: &[InstallPackage],
    by_id: &HashMap<PackageInstanceId, usize>,
    eligible: &[bool],
    memo: &mut [Option<[u8; 32]>],
    state: &mut [u8],
) -> Option<[u8; 32]> {
    if state[idx] == 2 {
        return memo[idx];
    }
    if state[idx] == 1 {
        // Cyclic provider closure — skip unifying to keep semantics simple and deterministic.
        return None;
    }
    if !eligible[idx] {
        state[idx] = 2;
        memo[idx] = None;
        return None;
    }
    state[idx] = 1;

    let pkg = &packages[idx];
    let Some(sri) = pkg.integrity.as_deref() else {
        state[idx] = 2;
        return None;
    };
    let mut child_hashes: Vec<(u8, &str, [u8; 32])> =
        Vec::with_capacity(pkg.dependencies.len() + pkg.peers.len());
    for (local, _) in &pkg.dependencies {
        let Some(&child_idx) = pkg
            .dependency_targets
            .get(local)
            .and_then(|id| by_id.get(id))
        else {
            state[idx] = 2;
            return None;
        };
        let Some(child_hash) =
            compute_eligible_closure_hash(child_idx, packages, by_id, eligible, memo, state)
        else {
            state[idx] = 2;
            return None;
        };
        child_hashes.push((0u8, local.as_str(), child_hash));
    }
    for peer in &pkg.peers {
        let Some(&child_idx) = pkg
            .peer_targets
            .get(&peer.local_name)
            .and_then(|id| by_id.get(id))
        else {
            state[idx] = 2;
            return None;
        };
        let Some(child_hash) =
            compute_eligible_closure_hash(child_idx, packages, by_id, eligible, memo, state)
        else {
            state[idx] = 2;
            return None;
        };
        child_hashes.push((1u8, peer.local_name.as_str(), child_hash));
    }
    child_hashes.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));

    let mut hasher = Sha256::new();
    for field in [pkg.name.as_str(), pkg.version.as_str(), sri] {
        hasher.update((field.len() as u64).to_le_bytes());
        hasher.update(field.as_bytes());
    }
    hasher.update((child_hashes.len() as u64).to_le_bytes());
    for (kind, local, child_hash) in child_hashes {
        hasher.update([kind]);
        hasher.update((local.len() as u64).to_le_bytes());
        hasher.update(local.as_bytes());
        hasher.update(child_hash);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    state[idx] = 2;
    memo[idx] = Some(digest);
    Some(digest)
}

fn extract_sanitized_closure(
    root_idx: usize,
    packages: &[InstallPackage],
    by_id: &HashMap<PackageInstanceId, usize>,
    eligible: &[bool],
    closure_hashes: &[Option<[u8; 32]>],
) -> Option<Vec<(InstallPackage, [u8; 32])>> {
    let mut visited: HashSet<usize> = HashSet::new();
    let mut queue: VecDeque<usize> = VecDeque::from([root_idx]);
    let mut out: Vec<(InstallPackage, [u8; 32])> = Vec::new();
    while let Some(idx) = queue.pop_front() {
        if !visited.insert(idx) {
            continue;
        }
        if !eligible[idx] {
            return None;
        }
        let node_hash = closure_hashes[idx]?;
        let mut cloned = packages[idx].clone();
        cloned.is_direct = false;
        cloned.root_link_names = Some(Vec::new());
        for (local, _) in &cloned.dependencies {
            let &child_idx = cloned
                .dependency_targets
                .get(local)
                .and_then(|id| by_id.get(id))?;
            queue.push_back(child_idx);
        }
        for peer in &cloned.peers {
            let &child_idx = cloned
                .peer_targets
                .get(&peer.local_name)
                .and_then(|id| by_id.get(id))?;
            queue.push_back(child_idx);
        }
        out.push((cloned, node_hash));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg_pkg(name: &str, version: &str, seed: &str) -> InstallPackage {
        let sri = lpm_store::compute_sri_hash(format!("{name}@{version}:{seed}").as_bytes());
        let id =
            PackageInstanceId::derive(name, version, "registry+https://registry.npmjs.org", seed);
        InstallPackage {
            instance_id: Some(id),
            name: name.to_string(),
            version: version.to_string(),
            source: "registry+https://registry.npmjs.org".to_string(),
            dependencies: Vec::new(),
            dependency_targets: HashMap::new(),
            aliases: HashMap::new(),
            optional_dependencies: Some(Vec::new()),
            root_link_names: None,
            is_direct: false,
            is_lpm: false,
            peers: Vec::new(),
            peer_targets: HashMap::new(),
            integrity: Some(sri),
            unpacked_size: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            registry_publish_time_old_by_modified: false,
            packument_modified: None,
            platform: None,
            node_engine: None,
            optional: false,
            tarball_url: Some(format!(
                "https://registry.npmjs.org/{name}/-/{name}-{version}.tgz"
            )),
            metadata_checked_for_tarball: true,
            manifest_fingerprint: None,
        }
    }

    #[test]
    fn unifies_conflict_free_type_only_optional_peer_and_preserves_lockfile_packages() {
        let temp = tempfile::tempdir().unwrap();
        let types_react = reg_pkg("@types/react", "19.2.7", "types-react");
        let mut rn_a = reg_pkg("react-native", "0.81.6", "rn-a");
        rn_a.is_direct = true;
        rn_a.peers.push(
            lpm_common::PeerEdge::registry("@types/react", "@types/react", "19.2.7").optional(true),
        );
        rn_a.peer_targets
            .insert("@types/react".to_string(), types_react.instance_id.unwrap());

        let mut rn_b = reg_pkg("react-native", "0.81.6", "rn-b");
        rn_b.integrity = rn_a.integrity.clone();
        rn_b.is_direct = true;

        let index = WorkspaceOptionalPeerIndex::from_importer_graphs(
            lpm_common::platform::TargetPlatform::effective(),
            HashSet::from([normalize_importer_dir(temp.path())]),
            vec![
                (
                    vec![rn_a.clone(), types_react.clone()],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
                (
                    vec![rn_b.clone()],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
            ],
        )
        .expect("conflict-free @types/* optional peer should produce a unification rule");

        // Non-participating importer outside `eligible_importers` must not consume the index.
        let outsider = tempfile::tempdir().unwrap();
        let mut outsider_pkgs = vec![rn_b.clone()];
        let mut outsider_lockfile = None;
        let outsider_applied = index.apply_to_importer(
            outsider.path(),
            &mut outsider_pkgs,
            &mut outsider_lockfile,
            &HashSet::new(),
        );
        assert!(
            outsider_applied.is_empty(),
            "importers outside eligible_importers must never consume the optional-peer index"
        );
        assert!(outsider_lockfile.is_none());

        let mut importer_b_pkgs = vec![rn_b];
        let mut lockfile_pkgs = None;
        let applied = index.apply_to_importer(
            temp.path(),
            &mut importer_b_pkgs,
            &mut lockfile_pkgs,
            &HashSet::new(),
        );

        assert_eq!(applied.injected_provider_ids.len(), 1);
        assert!(
            applied
                .injected_provider_ids
                .contains(&types_react.instance_id.unwrap())
        );
        assert_eq!(applied.injected_consumer_edges.len(), 1);
        let preserved = lockfile_pkgs.expect("lockfile packages must be snapshotted");
        assert_eq!(preserved.len(), 1);
        assert!(preserved[0].peers.is_empty());
        assert_eq!(importer_b_pkgs.len(), 2);
        assert_eq!(importer_b_pkgs[0].peers.len(), 1);
        assert_eq!(importer_b_pkgs[0].peers[0].local_name, "@types/react");
        assert!(!importer_b_pkgs[1].is_direct);
        assert_eq!(importer_b_pkgs[1].root_link_names, Some(Vec::new()));
    }

    #[test]
    fn never_unifies_runtime_optional_peers() {
        let temp = tempfile::tempdir().unwrap();
        let next = reg_pkg("next", "16.0.0", "next16");
        let mut consumer_a = reg_pkg("ui-lib", "1.0.0", "ui-a");
        consumer_a
            .peers
            .push(lpm_common::PeerEdge::registry("next", "next", "16.0.0").optional(true));
        consumer_a
            .peer_targets
            .insert("next".to_string(), next.instance_id.unwrap());

        let mut consumer_b = reg_pkg("ui-lib", "1.0.0", "ui-b");
        consumer_b.integrity = consumer_a.integrity.clone();

        let index = WorkspaceOptionalPeerIndex::from_importer_graphs(
            lpm_common::platform::TargetPlatform::effective(),
            HashSet::from([normalize_importer_dir(temp.path())]),
            vec![
                (
                    vec![consumer_a, next],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
                (
                    vec![consumer_b],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
            ],
        );
        assert!(
            index.is_none(),
            "runtime optional peers like `next` must never be injected into importers that did not install them"
        );
    }

    #[test]
    fn skips_conflicting_optional_peer_versions_across_importers() {
        let temp = tempfile::tempdir().unwrap();
        let types_18 = reg_pkg("@types/react", "18.3.0", "t18");
        let types_19 = reg_pkg("@types/react", "19.2.7", "t19");

        let mut rn_a = reg_pkg("react-native", "0.81.6", "rn-a");
        rn_a.peers.push(
            lpm_common::PeerEdge::registry("@types/react", "@types/react", "18.3.0").optional(true),
        );
        rn_a.peer_targets
            .insert("@types/react".to_string(), types_18.instance_id.unwrap());

        let mut rn_b = reg_pkg("react-native", "0.81.6", "rn-b");
        rn_b.integrity = rn_a.integrity.clone();
        rn_b.peers.push(
            lpm_common::PeerEdge::registry("@types/react", "@types/react", "19.2.7").optional(true),
        );
        rn_b.peer_targets
            .insert("@types/react".to_string(), types_19.instance_id.unwrap());

        let mut rn_c = reg_pkg("react-native", "0.81.6", "rn-c");
        rn_c.integrity = rn_a.integrity.clone();

        let index = WorkspaceOptionalPeerIndex::from_importer_graphs(
            lpm_common::platform::TargetPlatform::effective(),
            HashSet::from([normalize_importer_dir(temp.path())]),
            vec![
                (
                    vec![rn_a, types_18],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
                (
                    vec![rn_b, types_19],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
                (
                    vec![rn_c],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
            ],
        );
        assert!(
            index.is_none(),
            "conflicting optional peer versions must never unify"
        );
    }

    #[test]
    fn skips_unification_when_target_importer_has_conflicting_transitive_dep_in_closure() {
        let temp = tempfile::tempdir().unwrap();
        let csstype_3 = reg_pkg("csstype", "3.1.3", "css3");
        let csstype_2 = reg_pkg("csstype", "2.6.0", "css2");
        let mut types_react = reg_pkg("@types/react", "19.2.7", "t19");
        types_react
            .dependencies
            .push(("csstype".to_string(), "3.1.3".to_string()));
        types_react
            .dependency_targets
            .insert("csstype".to_string(), csstype_3.instance_id.unwrap());

        let mut rn_a = reg_pkg("react-native", "0.81.6", "rn-a");
        rn_a.peers.push(
            lpm_common::PeerEdge::registry("@types/react", "@types/react", "19.2.7").optional(true),
        );
        rn_a.peer_targets
            .insert("@types/react".to_string(), types_react.instance_id.unwrap());

        let mut rn_b = reg_pkg("react-native", "0.81.6", "rn-b");
        rn_b.integrity = rn_a.integrity.clone();

        // When only importer A (already bound) and conflicting importer B exist,
        // no importer can apply Pass 0 so the index is skipped entirely.
        assert!(
            WorkspaceOptionalPeerIndex::from_importer_graphs(
                lpm_common::platform::TargetPlatform::effective(),
                HashSet::from([normalize_importer_dir(temp.path())]),
                vec![
                    (
                        vec![rn_a.clone(), types_react.clone(), csstype_3.clone()],
                        Arc::new(UnsharedPackages::for_project(temp.path())),
                    ),
                    (
                        vec![rn_b.clone(), csstype_2.clone()],
                        Arc::new(UnsharedPackages::for_project(temp.path())),
                    ),
                ],
            )
            .is_none(),
            "dead Pass 0 with no applicable importer must not be retained"
        );

        // With a third conflict-free importer C, the index builds for C while
        // still skipping conflicting importer B.
        let mut rn_c = reg_pkg("react-native", "0.81.6", "rn-c");
        rn_c.integrity = rn_a.integrity.clone();
        let index = WorkspaceOptionalPeerIndex::from_importer_graphs(
            lpm_common::platform::TargetPlatform::effective(),
            HashSet::from([normalize_importer_dir(temp.path())]),
            vec![
                (
                    vec![rn_a, types_react, csstype_3],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
                (
                    vec![rn_b.clone(), csstype_2.clone()],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
                (
                    vec![rn_c],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
            ],
        )
        .expect("index builds when at least one importer applies the binding");

        let mut importer_b = vec![rn_b, csstype_2];
        let mut lockfile_pkgs = None;
        let applied = index.apply_to_importer(
            temp.path(),
            &mut importer_b,
            &mut lockfile_pkgs,
            &HashSet::new(),
        );
        assert!(
            applied.is_empty(),
            "must not inject @types/react whose closure pulls csstype@3 when importer B already has csstype@2"
        );
        assert!(lockfile_pkgs.is_none());
        assert!(importer_b[0].peers.is_empty());
    }

    #[test]
    fn skips_unification_on_package_instance_id_closure_hash_collision() {
        let temp = tempfile::tempdir().unwrap();
        let dep_a = reg_pkg("leaf", "1.0.0", "leaf-a");
        let dep_b = reg_pkg("leaf", "2.0.0", "leaf-b");
        // Same PackageInstanceId for `mid` in both importers, but different transitive closures!
        let mut mid_a = reg_pkg("mid", "1.0.0", "same-bfs-path");
        mid_a
            .dependencies
            .push(("leaf".to_string(), "1.0.0".to_string()));
        mid_a
            .dependency_targets
            .insert("leaf".to_string(), dep_a.instance_id.unwrap());

        let mut mid_b = reg_pkg("mid", "1.0.0", "same-bfs-path");
        mid_b.integrity = mid_a.integrity.clone();
        mid_b
            .dependencies
            .push(("leaf".to_string(), "2.0.0".to_string()));
        mid_b
            .dependency_targets
            .insert("leaf".to_string(), dep_b.instance_id.unwrap());

        let mut types_pkg = reg_pkg("@types/foo", "1.0.0", "tfoo");
        types_pkg
            .dependencies
            .push(("mid".to_string(), "1.0.0".to_string()));
        types_pkg
            .dependency_targets
            .insert("mid".to_string(), mid_a.instance_id.unwrap());

        let mut consumer_a = reg_pkg("consumer", "1.0.0", "ca");
        consumer_a.peers.push(
            lpm_common::PeerEdge::registry("@types/foo", "@types/foo", "1.0.0").optional(true),
        );
        consumer_a
            .peer_targets
            .insert("@types/foo".to_string(), types_pkg.instance_id.unwrap());

        let mut consumer_b = reg_pkg("consumer", "1.0.0", "cb");
        consumer_b.integrity = consumer_a.integrity.clone();

        let mut consumer_c = reg_pkg("consumer", "1.0.0", "cc");
        consumer_c.integrity = consumer_a.integrity.clone();

        let index = WorkspaceOptionalPeerIndex::from_importer_graphs(
            lpm_common::platform::TargetPlatform::effective(),
            HashSet::from([normalize_importer_dir(temp.path())]),
            vec![
                (
                    vec![consumer_a, types_pkg, mid_a, dep_a],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
                (
                    vec![consumer_b.clone(), mid_b.clone(), dep_b.clone()],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
                (
                    vec![consumer_c],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
            ],
        )
        .expect("index builds when a clean importer can apply the rule");

        let mut importer_b = vec![consumer_b, mid_b, dep_b];
        let mut lockfile_pkgs = None;
        let applied = index.apply_to_importer(
            temp.path(),
            &mut importer_b,
            &mut lockfile_pkgs,
            &HashSet::new(),
        );
        assert!(
            applied.is_empty(),
            "PackageInstanceId collision with divergent closure hash must block unification"
        );
    }

    #[test]
    fn never_unifies_required_peers() {
        let temp = tempfile::tempdir().unwrap();
        let types_react = reg_pkg("@types/react", "19.2.0", "tr19");
        let mut consumer_a = reg_pkg("ui-lib", "1.0.0", "ui-a");
        consumer_a.peers.push(
            lpm_common::PeerEdge::registry("@types/react", "@types/react", "19.2.0")
                .optional(false),
        );
        consumer_a
            .peer_targets
            .insert("@types/react".to_string(), types_react.instance_id.unwrap());

        let mut consumer_b = reg_pkg("ui-lib", "1.0.0", "ui-b");
        consumer_b.integrity = consumer_a.integrity.clone();

        let index = WorkspaceOptionalPeerIndex::from_importer_graphs(
            lpm_common::platform::TargetPlatform::effective(),
            HashSet::from([normalize_importer_dir(temp.path())]),
            vec![
                (
                    vec![consumer_a, types_react],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
                (
                    vec![consumer_b],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
            ],
        );
        assert!(index.is_none(), "required peers must never be unified");
    }

    #[test]
    fn applies_multi_optional_peer_rules_atomically_without_synthesizing_unobserved_graph_key() {
        let temp = tempfile::tempdir().unwrap();
        let types_a = reg_pkg("@types/a", "1.0.0", "ta1");
        let types_b_v2 = reg_pkg("@types/b", "2.0.0", "tb2");
        let types_b_v1 = reg_pkg("@types/b", "1.0.0", "tb1");

        let mut consumer_a = reg_pkg("ui-kit", "1.0.0", "uk-a");
        consumer_a
            .peers
            .push(lpm_common::PeerEdge::registry("@types/a", "@types/a", "1.0.0").optional(true));
        consumer_a
            .peer_targets
            .insert("@types/a".to_string(), types_a.instance_id.unwrap());
        consumer_a
            .peers
            .push(lpm_common::PeerEdge::registry("@types/b", "@types/b", "2.0.0").optional(true));
        consumer_a
            .peer_targets
            .insert("@types/b".to_string(), types_b_v2.instance_id.unwrap());

        let mut consumer_b = reg_pkg("ui-kit", "1.0.0", "uk-b");
        consumer_b.integrity = consumer_a.integrity.clone();

        let mut consumer_c = reg_pkg("ui-kit", "1.0.0", "uk-c");
        consumer_c.integrity = consumer_a.integrity.clone();

        let index = WorkspaceOptionalPeerIndex::from_importer_graphs(
            lpm_common::platform::TargetPlatform::effective(),
            HashSet::from([normalize_importer_dir(temp.path())]),
            vec![
                (
                    vec![consumer_a, types_a, types_b_v2],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
                (
                    vec![consumer_b.clone(), types_b_v1.clone()],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
                (
                    vec![consumer_c],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
            ],
        )
        .expect("index builds for observed [@types/a, @types/b]");

        // Importer B conflicts on @types/b@2; atomic per-consumer validation
        // must skip BOTH @types/a and @types/b instead of synthesizing a third
        // unobserved GraphKey carrying only [@types/a].
        let mut importer_b = vec![consumer_b, types_b_v1];
        let mut lockfile_pkgs = None;
        let applied = index.apply_to_importer(
            temp.path(),
            &mut importer_b,
            &mut lockfile_pkgs,
            &HashSet::new(),
        );
        assert!(
            applied.is_empty(),
            "partial conflict on one optional peer must skip the entire consumer atomically"
        );
        assert!(importer_b[0].peers.is_empty());
    }

    #[test]
    fn distinguishes_consumers_whose_cyclic_required_deps_bind_different_peers() {
        let temp = tempfile::tempdir().unwrap();
        let types_react = reg_pkg("@types/react", "18.3.0", "tr18");
        let react_18 = reg_pkg("react", "18.3.1", "r18");
        let react_19 = reg_pkg("react", "19.0.0", "r19");

        // Importer A: P -> C_a (peer react@18) <-> D_a, plus P optional peer @types/react@18.3.0
        let mut c_a = reg_pkg("cyclic-c", "1.0.0", "ca");
        let mut d_a = reg_pkg("cyclic-d", "1.0.0", "da");
        c_a.dependencies
            .push(("cyclic-d".to_string(), "1.0.0".to_string()));
        c_a.dependency_targets
            .insert("cyclic-d".to_string(), d_a.instance_id.unwrap());
        c_a.peers
            .push(lpm_common::PeerEdge::registry("react", "react", "18.3.1"));
        c_a.peer_targets
            .insert("react".to_string(), react_18.instance_id.unwrap());
        d_a.dependencies
            .push(("cyclic-c".to_string(), "1.0.0".to_string()));
        d_a.dependency_targets
            .insert("cyclic-c".to_string(), c_a.instance_id.unwrap());

        let mut p_a = reg_pkg("consumer-p", "1.0.0", "pa");
        p_a.dependencies
            .push(("cyclic-c".to_string(), "1.0.0".to_string()));
        p_a.dependency_targets
            .insert("cyclic-c".to_string(), c_a.instance_id.unwrap());
        p_a.peers.push(
            lpm_common::PeerEdge::registry("@types/react", "@types/react", "18.3.0").optional(true),
        );
        p_a.peer_targets
            .insert("@types/react".to_string(), types_react.instance_id.unwrap());

        // Importer B: P -> C_b (peer react@19) <-> D_b, without @types/react
        let mut c_b = reg_pkg("cyclic-c", "1.0.0", "cb");
        c_b.integrity = c_a.integrity.clone();
        let mut d_b = reg_pkg("cyclic-d", "1.0.0", "db");
        d_b.integrity = d_a.integrity.clone();
        c_b.dependencies
            .push(("cyclic-d".to_string(), "1.0.0".to_string()));
        c_b.dependency_targets
            .insert("cyclic-d".to_string(), d_b.instance_id.unwrap());
        c_b.peers
            .push(lpm_common::PeerEdge::registry("react", "react", "19.0.0"));
        c_b.peer_targets
            .insert("react".to_string(), react_19.instance_id.unwrap());
        d_b.dependencies
            .push(("cyclic-c".to_string(), "1.0.0".to_string()));
        d_b.dependency_targets
            .insert("cyclic-c".to_string(), c_b.instance_id.unwrap());

        let mut p_b = reg_pkg("consumer-p", "1.0.0", "pb");
        p_b.integrity = p_a.integrity.clone();
        p_b.dependencies
            .push(("cyclic-c".to_string(), "1.0.0".to_string()));
        p_b.dependency_targets
            .insert("cyclic-c".to_string(), c_b.instance_id.unwrap());

        let index = WorkspaceOptionalPeerIndex::from_importer_graphs(
            lpm_common::platform::TargetPlatform::effective(),
            HashSet::from([normalize_importer_dir(temp.path())]),
            vec![
                (
                    vec![p_a, c_a, d_a, react_18, types_react],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
                (
                    vec![p_b, c_b, d_b, react_19],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
            ],
        );
        assert!(
            index.is_none(),
            "consumers with cyclic dependencies binding different peers must not share a ConsumerBaseKey"
        );
    }

    #[test]
    fn rejects_overlapping_transitive_optional_peer_mutations() {
        let temp = tempfile::tempdir().unwrap();
        let types_a = reg_pkg("@types/a", "1.0.0", "ta1");
        let types_b = reg_pkg("@types/b", "1.0.0", "tb1");

        // Importer 1: P(optional @types/a) -> D(no optional peer)
        let d_plain = reg_pkg("dep-d", "1.0.0", "d-plain");
        let mut p_with_a = reg_pkg("parent-p", "1.0.0", "p-with-a");
        p_with_a
            .dependencies
            .push(("dep-d".to_string(), "1.0.0".to_string()));
        p_with_a
            .dependency_targets
            .insert("dep-d".to_string(), d_plain.instance_id.unwrap());
        p_with_a
            .peers
            .push(lpm_common::PeerEdge::registry("@types/a", "@types/a", "1.0.0").optional(true));
        p_with_a
            .peer_targets
            .insert("@types/a".to_string(), types_a.instance_id.unwrap());

        // Importer 2: D(optional @types/b) alone
        let mut d_with_b = reg_pkg("dep-d", "1.0.0", "d-with-b");
        d_with_b.integrity = d_plain.integrity.clone();
        d_with_b
            .peers
            .push(lpm_common::PeerEdge::registry("@types/b", "@types/b", "1.0.0").optional(true));
        d_with_b
            .peer_targets
            .insert("@types/b".to_string(), types_b.instance_id.unwrap());

        // Importer 3: P(no optional) -> D(no optional)
        let mut p_plain = reg_pkg("parent-p", "1.0.0", "p-plain");
        p_plain.integrity = p_with_a.integrity.clone();
        p_plain
            .dependencies
            .push(("dep-d".to_string(), "1.0.0".to_string()));
        p_plain
            .dependency_targets
            .insert("dep-d".to_string(), d_plain.instance_id.unwrap());

        let index = WorkspaceOptionalPeerIndex::from_importer_graphs(
            lpm_common::platform::TargetPlatform::effective(),
            HashSet::from([normalize_importer_dir(temp.path())]),
            vec![
                (
                    vec![p_with_a, d_plain.clone(), types_a],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
                (
                    vec![d_with_b, types_b],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
                (
                    vec![p_plain.clone(), d_plain.clone()],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
            ],
        )
        .expect("index builds rules for P and D");

        let mut importer3 = vec![p_plain, d_plain];
        let mut lockfile_pkgs = None;
        let applied = index.apply_to_importer(
            temp.path(),
            &mut importer3,
            &mut lockfile_pkgs,
            &HashSet::new(),
        );
        // D unifies cleanly with @types/b, while P must be skipped so we never
        // synthesize an unobserved GraphKey (P + @types/a -> D + @types/b).
        assert_eq!(applied.injected_consumer_edges.len(), 1);
        assert!(
            importer3[0].peers.is_empty(),
            "parent P must not be mutated"
        );
        assert_eq!(importer3[1].peers.len(), 1, "child D unifies cleanly");
        assert_eq!(importer3[1].peers[0].local_name, "@types/b");
    }

    #[test]
    fn unifies_multi_level_type_optional_peer_chain_bottom_up() {
        let temp = tempfile::tempdir().unwrap();
        let types_react = reg_pkg("@types/react", "19.2.7", "tr19");

        // Importer A: expo(@types/react) -> react-native(@types/react) -> mid -> leaf(@types/react)
        let mut leaf_a = reg_pkg("virtualized-lists", "1.0.0", "leaf-a");
        leaf_a.peers.push(
            lpm_common::PeerEdge::registry("@types/react", "@types/react", "19.2.7").optional(true),
        );
        leaf_a
            .peer_targets
            .insert("@types/react".to_string(), types_react.instance_id.unwrap());

        let mut mid_a = reg_pkg("rn-mid", "1.0.0", "mid-a");
        mid_a
            .dependencies
            .push(("virtualized-lists".to_string(), "1.0.0".to_string()));
        mid_a
            .dependency_targets
            .insert("virtualized-lists".to_string(), leaf_a.instance_id.unwrap());

        let mut rn_a = reg_pkg("react-native", "0.81.6", "rn-a");
        rn_a.dependencies
            .push(("rn-mid".to_string(), "1.0.0".to_string()));
        rn_a.dependency_targets
            .insert("rn-mid".to_string(), mid_a.instance_id.unwrap());
        rn_a.peers.push(
            lpm_common::PeerEdge::registry("@types/react", "@types/react", "19.2.7").optional(true),
        );
        rn_a.peer_targets
            .insert("@types/react".to_string(), types_react.instance_id.unwrap());

        let mut expo_a = reg_pkg("expo", "54.0.0", "expo-a");
        expo_a
            .dependencies
            .push(("react-native".to_string(), "0.81.6".to_string()));
        expo_a
            .dependency_targets
            .insert("react-native".to_string(), rn_a.instance_id.unwrap());
        expo_a.peers.push(
            lpm_common::PeerEdge::registry("@types/react", "@types/react", "19.2.7").optional(true),
        );
        expo_a
            .peer_targets
            .insert("@types/react".to_string(), types_react.instance_id.unwrap());

        // Importer B: expo() -> react-native() -> mid -> leaf() (no @types/react anywhere)
        let mut leaf_b = reg_pkg("virtualized-lists", "1.0.0", "leaf-b");
        leaf_b.integrity = leaf_a.integrity.clone();

        let mut mid_b = reg_pkg("rn-mid", "1.0.0", "mid-b");
        mid_b.integrity = mid_a.integrity.clone();
        mid_b
            .dependencies
            .push(("virtualized-lists".to_string(), "1.0.0".to_string()));
        mid_b
            .dependency_targets
            .insert("virtualized-lists".to_string(), leaf_b.instance_id.unwrap());

        let mut rn_b = reg_pkg("react-native", "0.81.6", "rn-b");
        rn_b.integrity = rn_a.integrity.clone();
        rn_b.dependencies
            .push(("rn-mid".to_string(), "1.0.0".to_string()));
        rn_b.dependency_targets
            .insert("rn-mid".to_string(), mid_b.instance_id.unwrap());

        let mut expo_b = reg_pkg("expo", "54.0.0", "expo-b");
        expo_b.integrity = expo_a.integrity.clone();
        expo_b
            .dependencies
            .push(("react-native".to_string(), "0.81.6".to_string()));
        expo_b
            .dependency_targets
            .insert("react-native".to_string(), rn_b.instance_id.unwrap());

        let index = WorkspaceOptionalPeerIndex::from_importer_graphs(
            lpm_common::platform::TargetPlatform::effective(),
            HashSet::from([normalize_importer_dir(temp.path())]),
            vec![
                (
                    vec![expo_a, rn_a, mid_a, leaf_a, types_react.clone()],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
                (
                    vec![expo_b.clone(), rn_b.clone(), mid_b.clone(), leaf_b.clone()],
                    Arc::new(UnsharedPackages::for_project(temp.path())),
                ),
            ],
        )
        .expect("bottom-up fixed-point passes must unify leaf, react-native, and expo");

        let mut importer_b = vec![expo_b, rn_b, mid_b, leaf_b];
        let mut lockfile_pkgs = None;
        let applied = index.apply_to_importer(
            temp.path(),
            &mut importer_b,
            &mut lockfile_pkgs,
            &HashSet::new(),
        );

        assert_eq!(applied.injected_provider_ids.len(), 1);
        assert!(
            applied
                .injected_provider_ids
                .contains(&types_react.instance_id.unwrap())
        );
        assert_eq!(
            applied.injected_consumer_edges.len(),
            3,
            "leaf, react-native, and expo must all receive @types/react across bottom-up passes"
        );
        assert_eq!(importer_b[0].peers.len(), 1, "expo unified");
        assert_eq!(importer_b[1].peers.len(), 1, "react-native unified");
        assert!(importer_b[2].peers.is_empty(), "mid unchanged");
        assert_eq!(importer_b[3].peers.len(), 1, "leaf unified");
        let preserved = lockfile_pkgs.expect("original un-unified packages preserved for lockfile");
        assert_eq!(preserved.len(), 4);
        assert!(preserved.iter().all(|p| p.peers.is_empty()));
    }

    #[tokio::test]
    async fn effective_member_linker_mode_respects_scoped_cli_linker_override() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join("package.json"),
            r#"{"name":"app","dependencies":{"expo":"54.0.0"},"devDependencies":{"jest":"29.7.0"}}"#,
        )
        .unwrap();
        let mode = crate::linker_config::scope_linker_override(
            Some(lpm_linker::LinkerMode::Linked),
            async { effective_member_linker_mode(temp.path()) },
        )
        .await;
        assert_eq!(mode, Some(lpm_linker::LinkerMode::Linked));
    }
}
