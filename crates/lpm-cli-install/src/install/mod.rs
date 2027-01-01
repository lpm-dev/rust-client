use crate::install_ui;
use crate::output;
use crate::overrides_state;
use crate::patch_engine;
use crate::patch_state;
use lpm_common::LpmError;
use lpm_common::color::Painted;
use lpm_linker::LinkTarget;
use lpm_registry::{
    GateDecision, ManagedInstallAccounting, RegistryClient, RouteTable, UpstreamRoute,
};
use lpm_resolver::{
    CachedPackageInfo, CanonicalKey, CompiledPeerRules, OverrideHit, OverrideSet,
    PeerConflictReport, PeerWarning, ResolvedPackage, SpeculativePackageMetadata,
    check_unmet_peers,
};
use lpm_store::PackageStore;
use lpm_workspace::PatchedDependencyEntry;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Semaphore;

mod accounting;
mod bounded_tasks;
mod catalog;
mod cli_sources;
mod concurrency;
mod diff_util;
mod fetch;
mod fetch_overlap;
mod firewall;
mod framework_hints;
mod github_source;
mod gitignore;
pub mod host;
pub use host::register_install_host;
mod lifecycle;
mod linking;
pub(crate) use linking::package_name_glob_matches;
pub(crate) use linking::read_optional_dep_slots_from_pkg_dir;
pub use linking::security_policy_with_workspace_denials;
mod locked_integrity;
mod lockfile;
pub use lockfile::{
    RootOverrideSnapshots, compile_package_extensions, compute_importer_override_snapshots,
    compute_root_override_snapshots, is_runtime_checksum_conflict_error,
    sync_locked_runtimes_in_existing_lockfile,
};
mod lockfile_libc;
mod manifest;
mod materialization_policy;
pub use materialization_policy::{
    MaterializationCommand, MaterializationPolicyOptions, MaterializationPolicyPackage,
    MaterializationPolicyReport, enforce_materialization_policies, registry_source_for_route,
};
pub(crate) mod member_closure;
mod optional_peer_unification;
mod package;
mod patches;
mod peer;
pub mod policy_extensions;
mod recursive;
pub use recursive::explicit_workspace_install_concurrency;
mod replay;
pub mod report_capture;
mod reporting;
mod resolve;
pub mod root_versions;
mod setup;
mod skills;
pub mod socket_firewall;
mod source_resolution;
pub use source_resolution::{LinkFolder, link_target};
mod state;
mod strict_deps;
pub mod sync_noop;
mod test_support;
#[cfg(test)]
mod tests;
mod timing;
pub(crate) use timing::registry_signature_verification_enabled;
mod validation;
mod workspace;
pub(crate) use workspace::{in_recursive_install, version_satisfies_parsed};
pub mod workspace_lockfile;
pub mod workspace_materialization;
mod workspace_project_state;
pub(crate) mod workspace_resolution;
pub use workspace_resolution::register_allocator_trimmer;

use accounting::*;
pub use accounting::{InstallCompletion, PoolAttribution};
use catalog::*;
use concurrency::*;
pub use fetch::resolve_tarball_url;
use fetch::*;
use fetch_overlap::*;
use firewall::{
    NpmFirewallChunkedPreflightConfig, NpmFirewallLookupMode, NpmFirewallMode, NpmFirewallOutcome,
    NpmFirewallPrecheck, NpmFirewallPreflightJoin, NpmFirewallPreflightRequest,
    NpmFirewallPreflightStats, finish_npm_firewall_preflight_into,
    npm_firewall_chunk_size_from_env, npm_firewall_has_packages, npm_firewall_packages,
    npm_firewall_preflight_lets_through, run_npm_firewall_preflight,
    spawn_chunked_npm_firewall_preflight, spawn_npm_firewall_preflight,
    warm_npm_firewall_connection,
};
#[cfg(any(test, feature = "test-support"))]
pub mod firewall_test_support {
    pub use super::firewall::{
        NpmFirewallChunkedPreflightConfig, NpmFirewallLookupMode, NpmFirewallMode,
        NpmFirewallPreflightJoin, NpmFirewallPreflightResult, NpmFirewallPreflightStats,
        request_npm_firewall_preflight, spawn_chunked_npm_firewall_preflight,
    };
}

pub use firewall::{
    NpmFirewallMaterializationPackage, begin_prepared_npm_firewall_materialization_preflight,
    prepare_npm_firewall_materialization_preflight, print_npm_firewall_decisions,
    registry_materialization_route_is_public_npm,
};
pub use github_source::download_github_archive_to_file;
pub use github_source::github_archive_url;
use gitignore::*;
pub use gitignore::{
    GitignoreUpdateStatus, RootGitignoreCoverage, ensure_gitignore_ignores_lpm, find_git_repo_root,
    gitignore_covers_lpm_dir, gitignore_covers_lpm_dir_bytes,
    gitignore_covers_lpm_dir_bytes_scoped, inspect_project_gitignore_coverage,
    inspect_root_gitignore_coverage, project_lpm_covered_by_gitignore, root_gitignore_covers_lpm,
};
use lifecycle::*;
use linking::*;
use lockfile::*;
pub use lockfile::{
    collect_unsupported_override_warnings_for_manifest,
    collect_unsupported_override_warnings_for_manifest_with_lazy_workspace,
    collect_unsupported_yarn_resolution_warnings,
    collect_unsupported_yarn_resolution_warnings_for_manifest, expand_override_map_references,
    expand_resolution_map_references, filter_unsupported_pnpm_overrides_for_context,
    filter_unsupported_yarn_resolutions, filter_unsupported_yarn_resolutions_for_context,
};
pub use lockfile::{requested_range_for_locked_lookup, select_locked_root_package};
#[cfg(test)]
pub use manifest::finalize_packages_in_manifest;
use manifest::*;
pub use manifest::{AddInstallOptions, run_install_filtered_add};
#[cfg(test)]
pub use manifest::{StagedKind, stage_packages_to_manifest};
pub use member_closure::{
    FrozenPreflight, copied_workspace_peer_names, forget_frozen_member_preflight,
    package_changes_frozen, refuse_package_specs_when_frozen, validate_frozen_member_install,
    workspace_linked_dependency_names,
};
use package::*;
use patches::*;
pub use peer::peer_issues_json_value;
use peer::*;
use policy_extensions::{
    PolicyExtensionStats, load_policy_extension_configs,
    policy_extensions_disable_tarball_prefetch,
    reject_remote_tarball_url_deps_with_policy_extensions, run_policy_extensions,
};
pub use recursive::{
    RecursiveInstallOptions, run_recursive_workspace_install,
    select_filtered_workspace_project_mask,
};
pub use replay::{ReplayStop, running_install_options};
use reporting::*;
use resolve::experimental as experimental_resolver;
use resolve::*;
pub use setup::auto_install_peers_enabled;
pub use setup::validate_dependency_free_dev_config;
use setup::*;
use skills::*;
pub use socket_firewall::SocketMaterialization;
pub use source_resolution::registry_source_url_for;
use source_resolution::*;
use state::*;
pub use state::{
    UnrepeatableInstall, dev_dependency_engine_key, dev_dependency_engine_key_with_workspace_hint,
};
use test_support::{
    maybe_test_audit_after_install_should_fail, maybe_test_panic,
    maybe_test_pause_before_local_materialization,
};
use timing::*;
pub use validation::{FrozenLockfileMode, install_running_in_ci};
use validation::{
    LockfileValidationInput, LockfileValidationState, validate_install_lockfile_state,
};
pub use workspace::installed_by_this_command;
use workspace::*;
pub use workspace::{MemberMutation, confirm_multi_member_mutation};
pub use workspace::{declared_link_folders, member_copy_folders, workspace_project_folders};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InstallOmitPolicy {
    pub dev: bool,
    pub optional: bool,
}

impl InstallOmitPolicy {
    pub(super) fn is_default(self) -> bool {
        !self.dev && !self.optional
    }
}

fn publish_ages_from_resolved_metadata(
    packages: &[InstallPackage],
) -> HashMap<(String, String), u64> {
    let mut map = HashMap::with_capacity(packages.len());
    for package in packages {
        if let Some(age) = lpm_security::publish_age_secs(package.registry_published_at.as_deref())
        {
            map.insert((package.name.clone(), package.version.clone()), age);
        }
    }
    map
}

/// Whether the lockfile has `package` from the registry that serves its name
/// now, rather than from a folder, an archive, Git or another registry, where
/// a version is something else.
fn is_from_its_registry(
    package: &lpm_lockfile::LockedPackage,
    routes: &RouteTable,
    client: &lpm_registry::RegistryClient,
) -> bool {
    use crate::npm_public_source::{is_lpm_registry_origin, is_public_npm_origin};

    let is_lpm_package = package.name.starts_with("@lpm.dev/");
    let locked = match package.source_kind() {
        Some(Ok(lpm_lockfile::Source::Registry { url })) => url,
        None if is_lpm_package => client.base_url().to_string(),
        None => lpm_common::NPM_REGISTRY_URL.to_string(),
        Some(_) => return false,
    };
    let is = |registry: &str| registry.trim_end_matches('/') == locked.trim_end_matches('/');
    let is_npm = || is_public_npm_origin(&locked) || is(client.npm_registry_url());
    match routes.route_for_package(&package.name) {
        lpm_registry::UpstreamRoute::Custom { target, .. } => is(target.base_url.as_ref()),
        lpm_registry::UpstreamRoute::NpmDirect => is_npm(),
        // It passes npm's packages on under npm's name.
        lpm_registry::UpstreamRoute::LpmWorker => {
            is_lpm_registry_origin(&locked, client) || (!is_lpm_package && is_npm())
        }
    }
}

/// Whether a locked registry package from another mirror may still retain its
/// locked version during resolution because `lpm.lock` records a valid SRI
/// hash that `LockedIntegrities` will enforce against the active mirror.
fn is_cross_mirror_registry_with_valid_integrity(package: &lpm_lockfile::LockedPackage) -> bool {
    if package.name.starts_with("@lpm.dev/") {
        return false;
    }
    let is_registry = matches!(
        package.source_kind(),
        Some(Ok(lpm_lockfile::Source::Registry { .. })) | None
    );
    if !is_registry {
        return false;
    }
    package
        .integrity
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some_and(|sri| lpm_common::Sri::parse(sri).is_ok())
}

#[derive(Clone)]
struct LockedVersionSets {
    exact: Arc<lpm_resolver::PreferredVersionSet>,
    preferred: Arc<lpm_resolver::PreferredVersionSet>,
    has_cross_mirror: bool,
}

impl LockedVersionSets {
    fn empty() -> Self {
        let empty = Arc::new(lpm_resolver::PreferredVersionSet::new(
            lpm_resolver::PreferredVersionMap::default(),
        ));
        Self {
            exact: Arc::clone(&empty),
            preferred: empty,
            has_cross_mirror: false,
        }
    }
}

fn apply_preferred_versions_with_patches<V>(
    resolver_policy: lpm_resolver::ResolverPolicy,
    preferred_versions: &Arc<lpm_resolver::PreferredVersionSet>,
    current_patches: &HashMap<String, V>,
) -> lpm_resolver::ResolverPolicy {
    if preferred_versions.is_empty() {
        return resolver_policy;
    }
    if current_patches.is_empty() {
        return resolver_policy.with_preferred_versions(Arc::clone(preferred_versions));
    }
    let mut importer_patches: Vec<(lpm_resolver::CanonicalKey, lpm_resolver::NpmVersion)> =
        current_patches
            .keys()
            .filter_map(|key| {
                let (name, version) = key.rsplit_once('@')?;
                if name.is_empty() || version.is_empty() {
                    return None;
                }
                let parsed = lpm_resolver::NpmVersion::parse(version).ok()?;
                Some((lpm_resolver::CanonicalKey::from_dep_name(name), parsed))
            })
            .collect();
    // Sort deterministically ascending so the highest patched version
    // per package is moved to index 0 last and wins priority.
    importer_patches
        .sort_by_cached_key(|(canonical, version)| (canonical.to_string(), version.clone()));
    if let Some(reordered) = preferred_versions.with_prioritized_versions(&importer_patches) {
        resolver_policy.with_preferred_versions(Arc::new(reordered))
    } else {
        resolver_policy.with_preferred_versions(Arc::clone(preferred_versions))
    }
}

/// The version of each package the lockfile has from its registry, read once
/// per routing/registry configuration for all members of a workspace that share it.
#[cfg(test)]
fn locked_versions(
    project_dir: &Path,
    lockfile_path: &Path,
    routes: &RouteTable,
    client: &lpm_registry::RegistryClient,
) -> Result<Arc<lpm_resolver::PreferredVersionSet>, LpmError> {
    Ok(locked_and_preferred_versions(project_dir, lockfile_path, routes, client)?.exact)
}

/// Locked versions preferred during online resolution, including cross-mirror
/// registry entries backed by a valid recorded SRI hash.
#[cfg(test)]
fn preferred_locked_versions(
    project_dir: &Path,
    lockfile_path: &Path,
    routes: &RouteTable,
    client: &lpm_registry::RegistryClient,
) -> Result<Arc<lpm_resolver::PreferredVersionSet>, LpmError> {
    Ok(locked_and_preferred_versions(project_dir, lockfile_path, routes, client)?.preferred)
}

fn locked_and_preferred_versions(
    project_dir: &Path,
    lockfile_path: &Path,
    routes: &RouteTable,
    client: &lpm_registry::RegistryClient,
) -> Result<LockedVersionSets, LpmError> {
    struct LockedVersionsCache(std::sync::Mutex<HashMap<String, LockedVersionSets>>);
    let active_path = workspace_lockfile::active_lockfile_path(project_dir);
    let effective_path = if lockfile_path.exists() {
        lockfile_path
    } else {
        active_path.as_path()
    };
    let collect_from_packages = |packages: &[&lpm_lockfile::LockedPackage]| {
        let mut exact = lpm_resolver::PreferredVersionMap::default();
        let mut cross_mirror = lpm_resolver::PreferredVersionMap::default();
        for &package in packages {
            let is_exact = is_from_its_registry(package, routes, client);
            let is_cross_mirror =
                !is_exact && is_cross_mirror_registry_with_valid_integrity(package);
            if !(is_exact || is_cross_mirror) {
                continue;
            }
            let Ok(version) = lpm_resolver::NpmVersion::parse(&package.version) else {
                continue;
            };
            let key = lpm_resolver::CanonicalKey::from_dep_name(&package.name);
            if is_exact {
                exact.entry(key).or_default().push(version);
            } else {
                cross_mirror.entry(key).or_default().push(version);
            }
        }
        for versions in exact.values_mut() {
            versions.sort_unstable_by(|a, b| b.cmp(a));
            versions.dedup();
        }
        if cross_mirror.is_empty() {
            let exact = Arc::new(lpm_resolver::PreferredVersionSet::new(exact));
            return LockedVersionSets {
                preferred: Arc::clone(&exact),
                exact,
                has_cross_mirror: false,
            };
        }
        let mut preferred = exact.clone();
        for (key, versions) in cross_mirror {
            preferred.entry(key).or_default().extend(versions);
        }
        for versions in preferred.values_mut() {
            versions.sort_unstable_by(|a, b| b.cmp(a));
            versions.dedup();
        }
        LockedVersionSets {
            exact: Arc::new(lpm_resolver::PreferredVersionSet::new(exact)),
            preferred: Arc::new(lpm_resolver::PreferredVersionSet::new(preferred)),
            has_cross_mirror: true,
        }
    };
    let read_workspace_full = || -> Result<LockedVersionSets, LpmError> {
        Ok(workspace_lockfile::with_existing_workspace_packages(
            effective_path,
            collect_from_packages,
        )
        .unwrap_or_else(LockedVersionSets::empty))
    };
    let read_standalone = || -> Result<LockedVersionSets, LpmError> {
        let lockfile = match workspace_lockfile::read_full_shared(effective_path) {
            Ok(lockfile) => Ok(lockfile),
            Err(err) if validation::is_lockfile_not_found(&err) => {
                workspace_lockfile::read_project(project_dir).map(Arc::new)
            }
            Err(err) => Err(err),
        };
        match lockfile {
            Ok(lockfile) => {
                let packages: Vec<&lpm_lockfile::LockedPackage> = lockfile
                    .packages
                    .iter()
                    .chain(lockfile.workspace_packages.values())
                    .collect();
                Ok(collect_from_packages(&packages))
            }
            Err(err) if validation::is_lockfile_not_found(&err) => Ok(LockedVersionSets::empty()),
            Err(err) => Err(validation::unreadable_lockfile_error(effective_path, &err)),
        }
    };
    match crate::workspace_discovery_cache::active_workspace(project_dir) {
        Some(workspace) if effective_path == workspace.root.join(lpm_lockfile::LOCKFILE_NAME) => {
            let cache_key = format!(
                "{}\0{}\0{}",
                routes.routing_fingerprint(),
                client.base_url(),
                client.npm_registry_url(),
            );
            let cache = match crate::workspace_discovery_cache::memoized(&workspace, || {
                Ok::<_, std::convert::Infallible>(LockedVersionsCache(std::sync::Mutex::new(
                    HashMap::new(),
                )))
            }) {
                Ok(cache) => cache,
                Err(never) => match never {},
            };
            if let Some(cached) = cache
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&cache_key)
                .cloned()
            {
                return Ok(cached);
            }
            let computed = read_workspace_full()?;
            let mut guard = cache
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Ok(guard
                .entry(cache_key)
                .or_insert_with(|| computed.clone())
                .clone())
        }
        _ => match workspace_lockfile::with_existing_workspace_packages(
            effective_path,
            collect_from_packages,
        ) {
            Some(versions) => Ok(versions),
            None => read_standalone(),
        },
    }
}

fn load_direct_pins_for_install(
    project_dir: &Path,
    deps: &HashMap<String, String>,
    loaded_lockfile: Option<&lpm_lockfile::Lockfile>,
    lockfile_is_migrated: bool,
    preferred_versions: &lpm_resolver::PreferredVersionSet,
    excluded: &HashSet<lpm_resolver::CanonicalKey>,
) -> Option<lpm_resolver::DirectPinSet> {
    let mut map = lpm_resolver::DirectPinMap::default();
    if lockfile_is_migrated {
        let importer_pins = if workspace_lockfile::active() {
            workspace_lockfile::active_migrated_direct_pins()
        } else {
            lpm_migrate::read_migrate_pins(project_dir).and_then(|mut all| all.remove("."))
        };
        if let Some(importer_pins) = importer_pins {
            for (local_name, raw_ver) in importer_pins {
                let target_canonical = deps
                    .get(&local_name)
                    .and_then(|spec| lpm_resolver::ranges::parse_npm_alias(spec))
                    .map_or_else(
                        || lpm_resolver::CanonicalKey::from_dep_name(&local_name),
                        |alias| lpm_resolver::CanonicalKey::from_dep_name(&alias.target),
                    );
                if excluded.contains(&target_canonical)
                    || excluded.contains(&lpm_resolver::CanonicalKey::from_dep_name(&local_name))
                {
                    continue;
                }
                if let Ok(version) = lpm_resolver::NpmVersion::parse(&raw_ver) {
                    map.insert(local_name, version);
                }
            }
        }
    } else if let Some(lockfile) = loaded_lockfile
        && let Some(locked_importer) = lockfile.importers.get(".")
        && !lockfile.root_resolutions.is_empty()
    {
        for (local_name, current_spec) in deps {
            let locked_spec = locked_importer
                .dependencies
                .get(local_name)
                .or_else(|| locked_importer.dev_dependencies.get(local_name))
                .or_else(|| locked_importer.optional_dependencies.get(local_name));
            if locked_spec.map(String::as_str) != Some(current_spec.as_str()) {
                continue;
            }
            let alias = lpm_resolver::ranges::parse_npm_alias(current_spec);
            let parsed_range = match alias.as_ref() {
                Some(alias) => lpm_resolver::ranges::NpmRange::parse_registry_spec(&alias.range),
                None => lpm_resolver::ranges::NpmRange::parse_registry_spec(current_spec),
            };
            let Ok(parsed) = parsed_range else {
                continue;
            };
            if parsed.is_dist_tag_union_with_semver() {
                continue;
            }
            let target_canonical = match alias.as_ref() {
                Some(alias) => lpm_resolver::CanonicalKey::from_dep_name(&alias.target),
                None => lpm_resolver::CanonicalKey::from_dep_name(local_name),
            };
            if excluded.contains(&target_canonical)
                || excluded.contains(&lpm_resolver::CanonicalKey::from_dep_name(local_name))
            {
                continue;
            }
            if let Some(root_res) = lockfile.root_resolutions.get(local_name)
                && let Ok(version) = lpm_resolver::NpmVersion::parse(&root_res.version)
                && preferred_versions
                    .get(&target_canonical)
                    .is_some_and(|versions| versions.contains(&version))
            {
                map.insert(local_name.clone(), version);
            }
        }
    }
    (!map.is_empty()).then(|| lpm_resolver::DirectPinSet::new(map))
}

fn load_edge_pins_for_install(
    project_dir: &Path,
    lockfile_path: &Path,
    routes: &RouteTable,
    client: &lpm_registry::RegistryClient,
    loaded_lockfile: Option<&lpm_lockfile::Lockfile>,
    excluded: &HashSet<lpm_resolver::CanonicalKey>,
) -> Option<Arc<lpm_resolver::EdgePinSet>> {
    type LockfileStamp = (u64, u128);
    type EdgePinsCacheEntry = (LockfileStamp, Option<Arc<lpm_resolver::EdgePinSet>>);
    struct WorkspaceEdgePinsCache(std::sync::Mutex<HashMap<String, EdgePinsCacheEntry>>);

    let collect_unfiltered =
        |packages: &[&lpm_lockfile::LockedPackage]| -> Option<Arc<lpm_resolver::EdgePinSet>> {
            let mut map = lpm_resolver::EdgePinTargetedMap::default();
            for &parent in packages {
                let parent_allowed = is_from_its_registry(parent, routes, client)
                    || is_cross_mirror_registry_with_valid_integrity(parent);
                if !parent_allowed {
                    continue;
                }
                let Ok(parent_version) = lpm_resolver::NpmVersion::parse(&parent.version) else {
                    continue;
                };
                let parent_canonical = lpm_resolver::CanonicalKey::from_dep_name(&parent.name);
                for dep_spec in &parent.dependencies {
                    let Some((dep_local, dep_ver_str)) = dep_spec.rsplit_once('@') else {
                        continue;
                    };
                    if dep_local.is_empty() || dep_ver_str.is_empty() {
                        continue;
                    }
                    let Ok(dep_version) = lpm_resolver::NpmVersion::parse(dep_ver_str) else {
                        continue;
                    };
                    let target_name = parent
                        .alias_dependencies
                        .iter()
                        .find(|pair| pair[0] == dep_local)
                        .map_or(dep_local, |pair| pair[1].as_str());
                    let target_canonical = lpm_resolver::CanonicalKey::from_dep_name(target_name);
                    map.entry((
                        parent_canonical.clone(),
                        parent_version.clone(),
                        dep_local.to_string(),
                        target_canonical,
                    ))
                    .or_default()
                    .push(dep_version);
                }
            }
            (!map.is_empty()).then(|| Arc::new(lpm_resolver::EdgePinSet::from_targeted(map)))
        };

    let active_path = workspace_lockfile::active_lockfile_path(project_dir);
    let effective_path = if lockfile_path.exists() {
        lockfile_path
    } else {
        active_path.as_path()
    };

    let lockfile_stamp = |path: &Path| -> (u64, u128) {
        std::fs::metadata(path).ok().map_or((0, 0), |meta| {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            (meta.len(), mtime)
        })
    };
    let same_lockfile_path = |left: &Path, right: &Path| -> bool {
        left == right
            || matches!(
                (std::fs::canonicalize(left), std::fs::canonicalize(right)),
                (Ok(a), Ok(b)) if a == b
            )
    };

    let unfiltered = match crate::workspace_discovery_cache::active_workspace(project_dir) {
        Some(workspace)
            if same_lockfile_path(
                effective_path,
                &workspace.root.join(lpm_lockfile::LOCKFILE_NAME),
            ) =>
        {
            let stamp = lockfile_stamp(effective_path);
            let cache_key = format!(
                "{}\0{}\0{}",
                routes.routing_fingerprint(),
                client.base_url(),
                client.npm_registry_url(),
            );
            let cache = match crate::workspace_discovery_cache::memoized(&workspace, || {
                Ok::<_, std::convert::Infallible>(WorkspaceEdgePinsCache(std::sync::Mutex::new(
                    HashMap::new(),
                )))
            }) {
                Ok(cache) => cache,
                Err(never) => match never {},
            };
            if let Some((cached_stamp, cached_value)) = cache
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&cache_key)
                .cloned()
                && cached_stamp == stamp
            {
                cached_value
            } else {
                let computed = workspace_lockfile::with_existing_workspace_packages(
                    effective_path,
                    collect_unfiltered,
                )
                .flatten();
                let mut guard = cache
                    .0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                // Replace the previous stamp in place so stale lockfile
                // generations are evicted rather than retained indefinitely.
                guard.insert(cache_key, (stamp, computed.clone()));
                computed
            }
        }
        _ => {
            if let Some(pins) = workspace_lockfile::with_existing_workspace_packages(
                effective_path,
                collect_unfiltered,
            )
            .flatten()
            {
                Some(pins)
            } else if let Some(lockfile) = loaded_lockfile
                && (!lockfile.packages.is_empty() || !lockfile.workspace_packages.is_empty())
            {
                let packages: Vec<&lpm_lockfile::LockedPackage> = lockfile
                    .packages
                    .iter()
                    .chain(lockfile.workspace_packages.values())
                    .collect();
                collect_unfiltered(&packages)
            } else {
                workspace_lockfile::read_full_shared(effective_path)
                    .ok()
                    .and_then(|lockfile| {
                        let packages: Vec<&lpm_lockfile::LockedPackage> = lockfile
                            .packages
                            .iter()
                            .chain(lockfile.workspace_packages.values())
                            .collect();
                        collect_unfiltered(&packages)
                    })
            }
        }
    }?;

    if excluded.is_empty() {
        Some(unfiltered)
    } else {
        unfiltered.without_packages(excluded).map(Arc::new)
    }
}

fn locked_importer_resolution_mode_matches(
    project_dir: &Path,
    resolution_mode: lpm_resolver::ResolutionMode,
) -> bool {
    let Ok(existing) = workspace_lockfile::read_project_metadata_shared(project_dir) else {
        return true;
    };
    let locked_mode = existing
        .importers
        .get(".")
        .and_then(|importer| importer.resolution_mode.as_deref());
    locked_mode == crate::resolution_mode_config::lockfile_resolution_mode(resolution_mode)
}

fn release_age_policy_applies_to_install_package(
    policy: crate::release_age_config::ReleaseAgePolicy,
    package: &InstallPackage,
) -> bool {
    policy.is_strict() || package.is_direct
}

fn timing_detail_start(enabled: bool) -> Option<Instant> {
    enabled.then(Instant::now)
}

fn record_timing_detail_ms(bucket: &mut u128, start: Option<Instant>) {
    if let Some(start) = start {
        *bucket = bucket.saturating_add(start.elapsed().as_millis());
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_with_options<'fut>(
    client: &'fut RegistryClient,
    project_dir: &'fut Path,
    json_output: bool,
    offline: bool,
    frozen_lockfile: FrozenLockfileMode,
    force: bool,
    allow_new: bool,
    // () — strict_integrity: when true, tarball-URL
    // deps without a manifest-declared SRI fail rather than
    // trust-on-first-use. Lockfile-resident integrity is still
    // trusted; only the manifest-boundary trust-on-first-use is
    // disabled.
    strict_integrity: bool,
    cli_no_engine_strict: bool,
    // CLI-level override for strict peer-dependency handling. `None`
    // falls through to package.json / global config / default.
    strict_peer_dependencies_override: Option<bool>,
    // Optional CLI `--linker` override. `None` falls through to `LPM_LINKER`,
    // `package.json > lpm > linker`, `~/.lpm/config.toml > linker`, workspace
    // auto-detection, and finally the default hoisted layout.
    linker_override: Option<lpm_linker::LinkerMode>,
    lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference,
    no_security_summary: bool,
    auto_build: bool,
    // when invoked from the workspace-aware install path,
    // the list of `package.json` files that were modified before this call.
    // Surfaced in the JSON output as `target_set` so agents can see which
    // workspace members were touched. `None` for legacy/standalone callers.
    target_set: Option<&'fut [String]>,
    // Invariant: when `Some`, the install pipeline
    // populates the map with `name → resolved_version` for every DIRECT
    // dependency. Used by `run_add_packages` and `run_install_filtered_add`
    // to feed `finalize_packages_in_manifest` without doing a flat scan
    // over the lockfile (which can't distinguish direct from transitive
    // when the same name appears at different versions). Bare install
    // callers pass `None`.
    direct_versions_out: Option<&'fut mut HashMap<String, lpm_semver::Version>>,
    // add-path reporting count. `Some(n)` means this install was
    // triggered by `lpm install <pkg...>` after staging `n` explicit
    // package specs into the manifest; the phase / Done lines should
    // report the user-requested count, not the full resolved graph.
    // Bare `lpm install` callers pass `None`.
    requested_add_count: Option<usize>,
    // CLI-side `--policy` / `--yolo` / `--triage`
    // override, already collapsed to at most one value by
    // [`crate::script_policy_config::collapse_policy_flags`]. `None`
    // means no CLI flag was passed on this invocation and the
    // resolver should fall through to the project config →
    // `~/.lpm/config.toml` → default-deny precedence chain.
    //
    // Only consumed in for the triage-mode install summary line
    // (branches at the two `show_install_build_hint` call sites). No
    // execution semantics are changed — tier-aware auto-run is,
    // gated on the sandbox.
    script_policy_override: Option<crate::script_policy_config::ScriptPolicy>,
    // CLI `--advisor` override. Resolves to the
    // top of the [`AdvisorSession::preflight`] precedence chain
    // (CLI → package.json → ~/.lpm/config.toml → `none`). Owned
    // `String` rather than `&str` so the value crosses the
    // store-lock async hop (the inner future is `'static`-bound)
    // without a borrowed-lifetime gymnastic. Internal callers
    // (`upgrade`, `add`, `dev`, `deploy`, `doctor`, `run`,
    // `migrate`) pass `None` — they don't accept their own
    // `--advisor` flag today and a future opt-in is a one-line
    // change.
    //
    // The slug is validated at the clap layer (`parse_advisor_slug`
    // in `main.rs`), so an `Some` value here is guaranteed to be
    // `"none"` or a known provider slug. The session itself still
    // warn-degrades on unavailable adapters at runtime — clap only
    // catches typos, not "claude-cli configured but not on PATH."
    advisor_override: Option<String>,
    //: already-parsed `--min-release-age=<dur>` override. `Some`
    // short-circuits the package.json / global / default chain in
    // [`crate::release_age_config::ReleaseAgeResolver::resolve`]; `None`
    // walks the chain normally. Clap parses the duration string via
    // [`crate::release_age_config::parse_duration`] before this fn runs, so
    // validation errors never make it this far.
    min_release_age_override: Option<u64>,
    min_release_age_exclude: &'fut [String],
    // canonicalized `--ignore-provenance-drift[-all]`
    // override (see [`crate::provenance_fetch::DriftIgnorePolicy`] for
    // the three variants). `EnforceAll` is the default; the drift gate
    // consults `.ignores_all()` for a short-circuit and
    // `.ignores_name(...)` per-package. `--allow-new` does NOT compose
    // into this policy (): drift and cooldown are orthogonal, so
    // their override flags stay separate.
    drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy,
    // Composed `(EnforceMode, SkipPolicy)` for the Sigstore
    // verifier. The drift gate at the install-time call
    // consults `verify_policy.skip` to route skip-listed packages
    // through the legacy identity-only parser (producing
    // `ProvenanceStatus::Unverified`) instead of hard-failing on a
    // cryptographic rejection. Orthogonal to `drift_ignore_policy`:
    // one suppresses the *crypto* layer, the other suppresses the
    // *drift* layer.
    verify_policy: crate::provenance_fetch::VerifyPolicy,
    omit_policy: InstallOmitPolicy,
    // CLI sandbox-mode overrides.
    // `strict_sandbox=true` flips outbound network denial on for the
    // auto-build call; `no_sandbox=true` drops all containment for
    // that call. Clap-level mutex guarantees they never both arrive
    // `true`. The full precedence chain — CLI > env > project >
    // user > default — is resolved inside
    // [`crate::sandbox_config::resolve_sandbox_mode_from_chain`] at
    // the auto-build site; install-time pre-fetch does not engage
    // the sandbox, so this flag only matters when `auto_build` is
    // true.
    strict_sandbox: bool,
    no_sandbox: bool,
    // Top-level `--verbose` flag (long form only — `-v` is `--version`).
    // When true, the Done block appends a footer with per-phase timings
    // and the on-disk lockfile size.
    verbose: bool,
    // Resolved audit-after-install precedence (CLI > env > config >
    // default false). When true, the install pipeline runs the silent
    // `InstallHost::run_audit_install_summary` after the Done
    // block and emits a one-line advisory (or attaches `audit_summary`
    // to the JSON envelope). Audit results NEVER fail the install.
    audit_after_install: bool,
    timing: bool,
    compatibility_bin_names: &'fut [String],
    resolution_mode_override: Option<lpm_resolver::ResolutionMode>,
    before_cutoff_nanos: Option<i128>,
) -> lpm_common::BoxFuture<'fut, Result<InstallCompletion, LpmError>> {
    Box::pin(async move {
        let lpm_root = lpm_common::LpmRoot::from_env()?;
        run_with_options_with_lpm_root(
            client,
            project_dir,
            json_output,
            offline,
            frozen_lockfile,
            force,
            allow_new,
            strict_integrity,
            cli_no_engine_strict,
            strict_peer_dependencies_override,
            linker_override,
            lpm_skills_preference,
            no_security_summary,
            auto_build,
            target_set,
            direct_versions_out,
            requested_add_count,
            script_policy_override,
            advisor_override,
            min_release_age_override,
            min_release_age_exclude,
            drift_ignore_policy,
            verify_policy,
            omit_policy,
            strict_sandbox,
            no_sandbox,
            verbose,
            audit_after_install,
            timing,
            compatibility_bin_names,
            true,
            false,
            (resolution_mode_override.is_some() || before_cutoff_nanos.is_some()).then(|| {
                InstallCallerContext::for_resolution_mode(resolution_mode_override)
                    .with_before_cutoff_nanos(before_cutoff_nanos)
            }),
            lpm_root,
        )
        .await
    })
}

/// An install's outcome, with what LPM Firewall bypass rules let through,
/// which the command that ran it reports whether or not the install finished.
pub struct InstallOutcome<T = InstallCompletion> {
    pub result: Result<T, LpmError>,
    pub firewall_bypassed: FirewallBypassRecord,
}

impl InstallOutcome<()> {
    /// The record of a finished install, for a command that reports nothing
    /// of a failed one beyond its error.
    pub fn into_result(self) -> Result<FirewallBypassRecord, LpmError> {
        self.result.map(|()| self.firewall_bypassed)
    }
}

#[derive(Clone, Debug)]
pub struct CliRegistryLpmOnlyNotice {
    pub registry: String,
    pub npm_registry: String,
    pub message: String,
}

tokio::task_local! {
    static CI_SUBCOMMAND_ACTIVE: bool;
    static CLI_REGISTRY_LPM_ONLY_NOTICE: Option<CliRegistryLpmOnlyNotice>;
}

pub async fn scope_ci_subcommand<F>(future: F) -> F::Output
where
    F: std::future::Future,
{
    CI_SUBCOMMAND_ACTIVE.scope(true, future).await
}

pub async fn scope_cli_registry_notice<F>(
    notice: Option<CliRegistryLpmOnlyNotice>,
    future: F,
) -> F::Output
where
    F: std::future::Future,
{
    CLI_REGISTRY_LPM_ONLY_NOTICE.scope(notice, future).await
}

pub(crate) fn maybe_warn_cli_registry_lpm_only(json_output: bool) {
    let notice = CLI_REGISTRY_LPM_ONLY_NOTICE
        .try_with(Option::clone)
        .ok()
        .flatten();
    let Some(notice) = notice else {
        return;
    };
    if json_output {
        report_capture::push_structured_warning(serde_json::json!({
            "code": "cli_registry_lpm_only",
            "registry": notice.registry,
            "npm_registry": notice.npm_registry,
            "message": notice.message,
        }));
    } else {
        output::warn(&notice.message);
    }
}

pub(crate) fn is_ci_subcommand() -> bool {
    CI_SUBCOMMAND_ACTIVE
        .try_with(|active| *active)
        .unwrap_or(false)
}

pub(crate) fn frozen_mismatch_hint() -> &'static str {
    if is_ci_subcommand() {
        "run `lpm install` locally and commit lpm.lock"
    } else {
        "run `lpm install` locally and commit lpm.lock, or pass --no-frozen-lockfile"
    }
}

pub fn is_node_env_production() -> bool {
    std::env::var_os("NODE_ENV").as_deref() == Some(std::ffi::OsStr::new("production"))
}

pub fn manifest_content_has_dev_dependencies(content: &str) -> bool {
    let stripped = lpm_common::strip_utf8_bom_str(content);
    if !stripped.contains("\"devDependencies\"") {
        return false;
    }
    serde_json::from_str::<serde_json::Value>(stripped)
        .ok()
        .and_then(|value| {
            value
                .get("devDependencies")?
                .as_object()
                .map(|m| !m.is_empty())
        })
        .unwrap_or(false)
}

pub fn maybe_warn_node_env_production_ignored(
    omit_policy: InstallOmitPolicy,
    has_dev_dependencies: bool,
    json_output: bool,
) {
    if omit_policy.dev || !has_dev_dependencies || !is_node_env_production() {
        return;
    }
    let message = "NODE_ENV=production is set, but LPM installs devDependencies by default; pass `--prod` (or `--omit=dev`) to omit them.";
    if json_output {
        report_capture::push_structured_warning(serde_json::json!({
            "code": "node_env_production_ignored",
            "message": message,
        }));
    } else {
        output::warn(message);
    }
}

fn run_silent_audit_fix_install<'fut>(
    client: &'fut RegistryClient,
    project_dir: &'fut Path,
    offline: bool,
    frozen_mode: FrozenLockfileMode,
) -> lpm_common::BoxFuture<'fut, InstallOutcome> {
    Box::pin(async move {
        let is_workspace_root = match lpm_workspace::find_workspace_root(project_dir) {
            Ok(Some(root)) => lpm_workspace::is_same_directory(&root, project_dir),
            Ok(None) => false,
            Err(error) => {
                return InstallOutcome {
                    result: Err(LpmError::Workspace(format!(
                        "failed to inspect workspace layout: {error}"
                    ))),
                    firewall_bypassed: FirewallBypassRecord::default(),
                };
            }
        };
        let firewall_bypass_report = Arc::new(FirewallBypassReport::default());
        if is_workspace_root {
            let result = recursive::run_recursive_workspace_install(
                client,
                project_dir,
                &[],
                &[],
                &[],
                &[],
                false,
                RecursiveInstallOptions {
                    json_output: true,
                    emit_summary: false,
                    offline,
                    frozen_lockfile: frozen_mode,
                    force: false,
                    allow_new: false,
                    strict_integrity: false,
                    no_engine_strict: false,
                    strict_peer_dependencies_override: None,
                    linker_override: None,
                    lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference::Config,
                    no_security_summary: true,
                    auto_build: false,
                    script_policy_override: None,
                    advisor_override: None,
                    min_release_age_override: None,
                    min_release_age_exclude: Vec::new(),
                    resolution_mode_override: None,
                    drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy::default(),
                    verify_policy: crate::provenance_fetch::resolve_verify_policy_no_cli(),
                    omit_policy: InstallOmitPolicy::default(),
                    strict_sandbox: false,
                    no_sandbox: false,
                    verbose: false,
                    audit_after_install: false,
                    timing: false,
                    workspace_concurrency: None,
                    firewall_bypass_report: Some(Arc::clone(&firewall_bypass_report)),
                    skip_root_lifecycle: false,
                    dedupe_options: None,
                    before_cutoff_nanos: None,
                    respect_focus: false,
                    suppress_phantom_warning: false,
                },
            )
            .await;
            report_capture::clear_pending_structured_warnings();
            return InstallOutcome {
                result,
                firewall_bypassed: firewall_bypass_report.take(),
            };
        }
        let lpm_root = match lpm_common::LpmRoot::from_env() {
            Ok(lpm_root) => lpm_root,
            Err(error) => {
                return InstallOutcome {
                    result: Err(error),
                    firewall_bypassed: FirewallBypassRecord::default(),
                };
            }
        };
        let result = run_with_options_with_lpm_root(
            client,
            project_dir,
            true,
            offline,
            frozen_mode,
            false,
            false,
            false,
            false,
            None,
            None,
            crate::lpm_skills_config::LpmSkillsPreference::Config,
            true,
            false,
            None,
            None,
            None,
            None,
            None,
            None,
            &[],
            crate::provenance_fetch::DriftIgnorePolicy::default(),
            crate::provenance_fetch::resolve_verify_policy_no_cli(),
            InstallOmitPolicy::default(),
            false,
            false,
            false,
            false,
            false,
            &[],
            false,
            false,
            Some(InstallCallerContext::reporting_firewall_bypasses(
                Arc::clone(&firewall_bypass_report),
            )),
            lpm_root,
        )
        .await;
        report_capture::clear_pending_structured_warnings();
        InstallOutcome {
            result,
            firewall_bypassed: firewall_bypass_report.take(),
        }
    })
}

/// Installs `project_dir` without output for a command that reports in its
/// own words, as `lpm audit fix` and `lpm doctor --fix` do.
pub fn run_silent_for_audit_fix<'fut>(
    client: &'fut RegistryClient,
    project_dir: &'fut Path,
) -> lpm_common::BoxFuture<'fut, InstallOutcome> {
    run_silent_audit_fix_install(client, project_dir, false, FrozenLockfileMode::Never)
}

/// Restores `node_modules` from an already-restored `package.json` + `lpm.lock`
/// without mutating either file, used when `lpm audit fix` rolls back after
/// install or post-install verification fails.
pub fn run_silent_frozen_restore_for_audit_fix<'fut>(
    client: &'fut RegistryClient,
    project_dir: &'fut Path,
    offline: bool,
) -> lpm_common::BoxFuture<'fut, InstallOutcome> {
    run_silent_audit_fix_install(client, project_dir, offline, FrozenLockfileMode::Always)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum InstallOutputMode {
    #[default]
    Full,
    LockfileOnly,
    CaptureOnly,
}

#[derive(Clone, Debug)]
pub struct DedupeInstallOptions {
    pub bypass_lockfile_reuse: bool,
    pub reuse_fresh_lockfile: bool,
    pub pin_unchanged_locked_roots: bool,
    pub is_update: bool,
    pub preferred_versions: Option<Arc<lpm_resolver::PreferredVersionSet>>,
    pub output_mode: InstallOutputMode,
    pub captured_lockfile: Option<Arc<std::sync::Mutex<Option<Arc<lpm_lockfile::Lockfile>>>>>,
    pub updated_lockfile: Arc<std::sync::atomic::AtomicBool>,
    pub linked_node_modules: Arc<std::sync::atomic::AtomicBool>,
}

impl DedupeInstallOptions {
    /// Options for `lpm install --update`: bypass lockfile reuse and resolve
    /// fresh versions without preferring previously locked versions.
    pub fn for_update() -> Self {
        Self {
            bypass_lockfile_reuse: true,
            reuse_fresh_lockfile: false,
            pin_unchanged_locked_roots: false,
            is_update: true,
            preferred_versions: None,
            output_mode: InstallOutputMode::Full,
            captured_lockfile: None,
            updated_lockfile: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            linked_node_modules: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }
}

/// What a caller requires of the packages an install resolves, checked
/// after resolution and before anything is linked.
#[derive(Default)]
pub struct InstallExpectations {
    root: Option<ExpectedInstallRoot>,
    locked_integrities: Option<Arc<LockedIntegrities>>,
    /// The project whose LPM Firewall bypass rules apply, when the install
    /// runs elsewhere on its behalf, as `lpm deploy` does.
    firewall_bypass_root: Option<PathBuf>,
    firewall_bypass_report: Option<Arc<FirewallBypassReport>>,
    dedupe_options: Option<DedupeInstallOptions>,
    before_cutoff_nanos: Option<i128>,
    extra_declared_deps: Vec<String>,
    suppress_phantom_warning: bool,
    trusted_dependencies_override: Option<lpm_workspace::TrustedDependencies>,
    allow_unused_patch_selectors: HashSet<String>,
    dedupe_identical_overlapping_range_patches: bool,
}

impl InstallExpectations {
    /// Whether tarballs wait for the checks that run after resolution
    /// instead of downloading while it runs: policy extensions judge each
    /// package first, and a recorded integrity may replace the one a fetch
    /// verifies.
    fn hold_tarball_prefetch(
        &self,
        policy_extension_configs: &[policy_extensions::PolicyExtensionConfig],
    ) -> bool {
        policy_extensions_disable_tarball_prefetch(policy_extension_configs)
            || self
                .locked_integrities
                .as_deref()
                .is_some_and(LockedIntegrities::is_migrated)
            || self
                .dedupe_options
                .as_ref()
                .is_some_and(|opts| opts.output_mode != InstallOutputMode::Full)
    }
}

pub struct ExpectedInstallRoot {
    pub name: String,
    pub version: String,
    pub source: Option<String>,
    pub integrity: Option<String>,
}

#[allow(clippy::too_many_arguments)]
pub fn importer_matches_manifest_preflight(
    importer: &str,
    project_dir: &Path,
    package: &lpm_workspace::PackageJson,
    workspace_root: &lpm_workspace::PackageJson,
    workspace: Option<&lpm_workspace::Workspace>,
    locked: &lpm_lockfile::ImporterSnapshot,
    lockfile_scoped_peers: bool,
    global_auto_install_peers: Option<bool>,
    resolution_mode: lpm_resolver::ResolutionMode,
) -> bool {
    validation::validate_frozen_importer_manifest_preflight(
        importer,
        Some(project_dir),
        package,
        workspace_root,
        workspace,
        locked,
        lockfile_scoped_peers,
        global_auto_install_peers,
        resolution_mode,
        None,
    )
    .is_ok()
}

pub use locked_integrity::LockedIntegrities;
pub use source_resolution::load_install_route_table;

#[derive(Default)]
pub enum IntegritySource {
    #[default]
    Detect,
    Workspace(Option<Arc<LockedIntegrities>>),
}

pub struct InstallCallerContext<'a> {
    /// The routes the caller already loaded, or `None` to load them here.
    pub route_table: Option<RouteTable>,
    pub policy_project_dir: Option<&'a Path>,
    pub expected_root: Option<ExpectedInstallRoot>,
    pub integrity_source: IntegritySource,
    pub firewall_bypass_root: Option<&'a Path>,
    /// Where the install hands what LPM Firewall bypass rules let through.
    pub firewall_bypass_report: Option<Arc<FirewallBypassReport>>,
    /// Optional inline manifest finalizer for add-path installs so `package.json`
    /// is finalized before `lpm.lock` and `.lpm/install-hash` are written once.
    pub manifest_finalizer: Option<manifest::AddManifestFinalizer<'a>>,
    /// Skip linked workspace member lifecycle hooks (`preinstall`, `postinstall`,
    /// `prepare`, `pnpm:devPreinstall`) during automatic installs.
    pub skip_root_lifecycle: bool,
    pub dedupe_options: Option<DedupeInstallOptions>,
    /// Explicit CLI `--resolution-mode <highest|lowest-direct>` override.
    pub resolution_mode_override: Option<lpm_resolver::ResolutionMode>,
    /// Optional `--before` publish-time cutoff (UTC Unix nanoseconds) parsed by the caller.
    pub before_cutoff_nanos: Option<i128>,
    /// Additional declared dependency names (e.g. devDependencies stripped during `lpm deploy`)
    /// so phantom-dependency checks do not flag intentionally omitted declarations.
    pub extra_declared_deps: Vec<String>,
    /// Suppress install's built-in phantom dependency warning (used by `lpm migrate`,
    /// which runs a broader post-migration phantom scan and prints its own report).
    pub suppress_phantom_warning: bool,
    /// Optional override for `lpm.trustedDependencies` when the caller pruned
    /// omitted dependencies while keeping `policy_project_dir` anchored at the
    /// source workspace member.
    pub trusted_dependencies_override: Option<lpm_workspace::TrustedDependencies>,
    /// Patch selectors permitted to remain unused during this install (e.g.
    /// speculative patches carried into a lockfile-less deploy).
    pub allow_unused_patch_selectors: HashSet<String>,
    /// Allow overlapping range patches that share identical patch content to
    /// resolve deterministically (used by lockfile-less `lpm deploy` before
    /// post-install selector reconciliation).
    pub dedupe_identical_overlapping_range_patches: bool,
}

impl From<RouteTable> for InstallCallerContext<'_> {
    fn from(route_table: RouteTable) -> Self {
        Self {
            route_table: Some(route_table),
            policy_project_dir: None,
            expected_root: None,
            integrity_source: IntegritySource::Detect,
            firewall_bypass_root: None,
            firewall_bypass_report: None,
            manifest_finalizer: None,
            skip_root_lifecycle: false,
            dedupe_options: None,
            resolution_mode_override: None,
            before_cutoff_nanos: None,
            extra_declared_deps: Vec::new(),
            suppress_phantom_warning: false,
            trusted_dependencies_override: None,
            allow_unused_patch_selectors: HashSet::new(),
            dedupe_identical_overlapping_range_patches: false,
        }
    }
}

impl<'a> InstallCallerContext<'a> {
    pub fn for_dedupe(options: DedupeInstallOptions) -> Self {
        let skip_root_lifecycle = options.output_mode != InstallOutputMode::Full;
        Self {
            route_table: None,
            policy_project_dir: None,
            expected_root: None,
            integrity_source: IntegritySource::Detect,
            firewall_bypass_root: None,
            firewall_bypass_report: None,
            manifest_finalizer: None,
            skip_root_lifecycle,
            dedupe_options: Some(options),
            resolution_mode_override: None,
            before_cutoff_nanos: None,
            extra_declared_deps: Vec::new(),
            suppress_phantom_warning: false,
            trusted_dependencies_override: None,
            allow_unused_patch_selectors: HashSet::new(),
            dedupe_identical_overlapping_range_patches: false,
        }
    }

    pub fn for_resolution_mode(
        resolution_mode_override: Option<lpm_resolver::ResolutionMode>,
    ) -> Self {
        Self {
            route_table: None,
            policy_project_dir: None,
            expected_root: None,
            integrity_source: IntegritySource::Detect,
            firewall_bypass_root: None,
            firewall_bypass_report: None,
            manifest_finalizer: None,
            skip_root_lifecycle: false,
            dedupe_options: None,
            resolution_mode_override,
            before_cutoff_nanos: None,
            extra_declared_deps: Vec::new(),
            suppress_phantom_warning: false,
            trusted_dependencies_override: None,
            allow_unused_patch_selectors: HashSet::new(),
            dedupe_identical_overlapping_range_patches: false,
        }
    }

    /// A context that only collects what LPM Firewall bypass rules let
    /// through, for a command that runs an install of its own.
    pub fn reporting_firewall_bypasses(report: Arc<FirewallBypassReport>) -> Self {
        Self {
            route_table: None,
            policy_project_dir: None,
            expected_root: None,
            integrity_source: IntegritySource::Detect,
            firewall_bypass_root: None,
            firewall_bypass_report: Some(report),
            manifest_finalizer: None,
            skip_root_lifecycle: false,
            dedupe_options: None,
            resolution_mode_override: None,
            before_cutoff_nanos: None,
            extra_declared_deps: Vec::new(),
            suppress_phantom_warning: false,
            trusted_dependencies_override: None,
            allow_unused_patch_selectors: HashSet::new(),
            dedupe_identical_overlapping_range_patches: false,
        }
    }

    pub fn with_dedupe_options(mut self, options: Option<DedupeInstallOptions>) -> Self {
        self.dedupe_options = options;
        self
    }

    pub fn with_suppress_phantom_warning(mut self, suppress: bool) -> Self {
        self.suppress_phantom_warning = suppress;
        self
    }

    pub fn with_before_cutoff_nanos(mut self, before_cutoff_nanos: Option<i128>) -> Self {
        self.before_cutoff_nanos = before_cutoff_nanos;
        self
    }

    pub fn with_skip_root_lifecycle(mut self, skip: bool) -> Self {
        self.skip_root_lifecycle = skip;
        self
    }

    pub fn with_resolution_mode_override(
        mut self,
        mode: Option<lpm_resolver::ResolutionMode>,
    ) -> Self {
        self.resolution_mode_override = mode;
        self
    }

    pub(super) fn with_manifest_finalizer(
        mut self,
        finalizer: manifest::AddManifestFinalizer<'a>,
    ) -> Self {
        self.manifest_finalizer = Some(finalizer);
        self
    }
}

/// What LPM Firewall bypass rules let through during the installs a command
/// runs, collected for a command that reports in its own words instead of
/// the install's report, such as `lpm install -g`, `lpm add` or `lpm deploy`.
/// A quiet install never hides it: the command prints it or adds it to its
/// JSON.
#[derive(Debug, Default)]
pub struct FirewallBypassReport {
    record: std::sync::Mutex<FirewallBypassRecord>,
}

/// Every version bypass rules let through in this process, which a command
/// that fails after an install adds to its JSON error.
static PROCESS_FIREWALL_BYPASSES: FirewallBypassReport = FirewallBypassReport {
    record: std::sync::Mutex::new(FirewallBypassRecord {
        mode: None,
        bypassed: Vec::new(),
    }),
};

/// Each install's record of what its streaming firewall check handed to the
/// downloader, so a command that exits on an error while an install still
/// runs in another task, as a workspace member's does, reports it first.
struct OpenReleases {
    state: std::sync::Mutex<OpenReleasesState>,
}

struct OpenReleasesState {
    /// Set once the command starts exiting: a record opened after that
    /// starts closed, so nothing escapes the exit's report.
    sealed: bool,
    records: Vec<std::sync::Weak<ReleasedFirewallBypasses>>,
}

impl OpenReleases {
    const fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(OpenReleasesState {
                sealed: false,
                records: Vec::new(),
            }),
        }
    }

    fn open(&self) -> Arc<ReleasedFirewallBypasses> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let released = Arc::new(ReleasedFirewallBypasses::default());
        if state.sealed {
            released.close();
            return released;
        }
        state.records.retain(|entry| entry.strong_count() > 0);
        state.records.push(Arc::downgrade(&released));
        released
    }

    /// Seals the registry and closes every record an install still holds into
    /// `into`, so nothing more is handed off and everything that was is in
    /// `into` once this returns.
    fn close_all_into(&self, into: &FirewallBypassReport) {
        let records = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.sealed = true;
            std::mem::take(&mut state.records)
        };
        for released in records.iter().filter_map(std::sync::Weak::upgrade) {
            released.close_into(into);
        }
    }
}

static OPEN_RELEASES: OpenReleases = OpenReleases::new();

/// What checks that ended in a block had already handed to the downloader.
/// Kept apart so a command that reports one of those blocks, which lists
/// them in `error.bypassed`, doesn't repeat them, while any other error
/// still names them.
static BLOCKED_FIREWALL_DOWNLOADS: FirewallBypassReport = FirewallBypassReport {
    record: std::sync::Mutex::new(FirewallBypassRecord {
        mode: None,
        bypassed: Vec::new(),
    }),
};

/// The notices this process printed for versions a rule let through, written
/// one at a time, so a command exiting on an error prints what its terminal
/// never showed before the error, and no install prints after it.
struct FirewallBypassNotices {
    state: std::sync::Mutex<FirewallBypassNoticeState>,
}

struct FirewallBypassNoticeState {
    exiting: bool,
    shown: std::collections::BTreeSet<(String, String)>,
}

impl FirewallBypassNotices {
    const fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(FirewallBypassNoticeState {
                exiting: false,
                shown: std::collections::BTreeSet::new(),
            }),
        }
    }

    /// Writes the notice for `verdicts` with `write`, unless the command is
    /// exiting, and notes them shown once it is written.
    fn show(
        &self,
        verdicts: &[firewall::BypassedVerdict],
        write: impl FnOnce(&[firewall::BypassedVerdict]),
    ) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.exiting {
            return;
        }
        write(verdicts);
        state.shown.extend(verdicts.iter().map(notice_key));
    }

    /// Writes the notice for verdicts in `verdicts` that have not already been
    /// shown, unless the command is exiting, and notes them shown once written.
    fn show_unshown(
        &self,
        verdicts: &[firewall::BypassedVerdict],
        write: impl FnOnce(&[firewall::BypassedVerdict]),
    ) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.exiting {
            return;
        }
        let unshown: Vec<_> = verdicts
            .iter()
            .filter(|verdict| !state.shown.contains(&notice_key(verdict)))
            .cloned()
            .collect();
        if unshown.is_empty() {
            return;
        }
        write(&unshown);
        state.shown.extend(unshown.iter().map(notice_key));
    }

    /// Notes `listed` as shown: a command printed them itself, as a block's
    /// `allowed` lines.
    fn note_listed(&self, listed: impl IntoIterator<Item = (String, String)>) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .shown
            .extend(listed);
    }

    /// Writes, with `write`, a notice for each of `recorded` never shown, and
    /// holds back every later notice: the command prints its error and exits
    /// next.
    fn close_for_exit(
        &self,
        recorded: &FirewallBypassRecord,
        write: impl FnOnce(&FirewallBypassRecord),
    ) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.exiting = true;
        let unshown = FirewallBypassRecord {
            mode: recorded.mode,
            bypassed: recorded
                .bypassed
                .iter()
                .filter(|verdict| !state.shown.contains(&notice_key(verdict)))
                .cloned()
                .collect(),
        };
        if unshown.bypassed.is_empty() {
            return;
        }
        write(&unshown);
        state.shown.extend(unshown.bypassed.iter().map(notice_key));
    }
}

fn notice_key(verdict: &firewall::BypassedVerdict) -> (String, String) {
    (
        verdict.decision.name.clone(),
        verdict.decision.version.clone(),
    )
}

static FIREWALL_BYPASS_NOTICES: FirewallBypassNotices = FirewallBypassNotices::new();

/// Before a command exits with `error`: adds what any install still running
/// handed to the downloader to the process record, and in a terminal prints
/// every version a rule let through that the command never showed, as when
/// Ctrl-C or an error ends a quiet install before its command prints it. No
/// install prints a notice after this. Returns what the error's JSON reports
/// under `security`, as of this moment.
pub fn settle_firewall_bypasses_before_exit(
    json_output: bool,
    error: &LpmError,
) -> FirewallBypassRecord {
    OPEN_RELEASES.close_all_into(&PROCESS_FIREWALL_BYPASSES);
    let snapshot = |report: &FirewallBypassReport| {
        report
            .record
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    };
    let recorded = exit_record(
        snapshot(&PROCESS_FIREWALL_BYPASSES),
        snapshot(&BLOCKED_FIREWALL_DOWNLOADS),
        error,
    );
    FIREWALL_BYPASS_NOTICES.close_for_exit(&recorded, |unshown| {
        if !json_output {
            unshown.write();
        }
    });
    recorded
}

/// What a command exiting with `error` reports as let through: everything
/// `let_through` holds, and what blocked checks downloaded unless `error`
/// lists it itself.
fn exit_record(
    mut let_through: FirewallBypassRecord,
    blocked_downloads: FirewallBypassRecord,
    error: &LpmError,
) -> FirewallBypassRecord {
    let unlisted = without_versions_the_error_lists(blocked_downloads, error);
    if let Some(mode) = unlisted.mode {
        let_through.add(mode, &unlisted.bypassed);
    }
    let_through
}

/// Notes the versions a block's `allowed` lines name, which a command prints
/// itself, so an exit doesn't print them again.
pub fn note_firewall_bypasses_listed(listed: &[lpm_common::NpmFirewallBypassedPackage]) {
    FIREWALL_BYPASS_NOTICES.note_listed(
        listed
            .iter()
            .map(|package| (package.name.clone(), package.version.clone())),
    );
}

/// `recorded` without the versions `error` reports itself: a block lists every
/// version its check lifted in `error.bypassed`.
fn without_versions_the_error_lists(
    mut recorded: FirewallBypassRecord,
    error: &LpmError,
) -> FirewallBypassRecord {
    if let LpmError::NpmFirewallBlocked(blocked) = error {
        recorded.bypassed.retain(|verdict| {
            !blocked.bypassed.iter().any(|listed| {
                listed.name == verdict.decision.name && listed.version == verdict.decision.version
            })
        });
    }
    recorded
}

impl FirewallBypassReport {
    fn record(&self, stats: &NpmFirewallPreflightStats) {
        self.record_verdicts(stats.mode, &stats.bypassed);
    }

    fn record_all(&self, other: &FirewallBypassRecord) {
        if let Some(mode) = other.mode {
            self.record_verdicts(mode, &other.bypassed);
        }
    }

    fn record_verdicts(
        &self,
        mode: crate::npm_firewall_config::NpmFirewallMode,
        verdicts: &[firewall::BypassedVerdict],
    ) {
        if verdicts.is_empty() {
            return;
        }
        self.record
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .add(mode, verdicts);
    }

    pub fn take(&self) -> FirewallBypassRecord {
        std::mem::take(
            &mut *self
                .record
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

/// The blocked versions bypass rules let through, and the firewall mode they
/// were checked in; in monitor mode nothing was blocked, so they are what the
/// rules would have let through.
#[derive(Clone, Debug, Default)]
pub struct FirewallBypassRecord {
    mode: Option<crate::npm_firewall_config::NpmFirewallMode>,
    bypassed: Vec<firewall::BypassedVerdict>,
}

impl FirewallBypassRecord {
    /// Adds `verdicts`, each version once: a command can run several
    /// installs over one project, each checking the same versions again.
    fn add<'a>(
        &mut self,
        mode: crate::npm_firewall_config::NpmFirewallMode,
        verdicts: impl IntoIterator<Item = &'a firewall::BypassedVerdict>,
    ) {
        for bypassed in verdicts {
            self.mode = Some(mode);
            if !self.bypassed.iter().any(|recorded| {
                recorded.decision.name == bypassed.decision.name
                    && recorded.decision.version == bypassed.decision.version
            }) {
                self.bypassed.push(bypassed.clone());
            }
        }
    }

    /// Each version as `security.firewall.bypassed` reports it.
    pub fn bypassed_json(&self) -> Vec<serde_json::Value> {
        self.bypassed
            .iter()
            .map(firewall::BypassedVerdict::to_json)
            .collect()
    }

    /// The `security` object a command adds to its JSON, or `None` when no
    /// rule let anything through.
    pub fn security_json(&self) -> Option<serde_json::Value> {
        if self.bypassed.is_empty() {
            return None;
        }
        let mode = self.mode?;
        Some(serde_json::json!({
            "firewall": {
                "mode": mode.as_str(),
                "bypassed": self.bypassed_json(),
            }
        }))
    }

    /// Prints the versions as an install does, for a command whose install
    /// ran without output.
    pub fn print(&self) {
        firewall::print_bypassed_verdicts(&self.bypassed, self.monitor());
    }

    /// Prints only the versions that have not already been shown in this process.
    fn print_unshown(&self) {
        firewall::print_unshown_bypassed_verdicts(&self.bypassed, self.monitor());
    }

    /// Writes the notice without noting it shown, for the exit's own report.
    fn write(&self) {
        firewall::write_bypassed_verdicts(&self.bypassed, self.monitor());
    }

    fn monitor(&self) -> bool {
        self.mode == Some(crate::npm_firewall_config::NpmFirewallMode::Monitor)
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_with_options_with_lpm_root<'fut>(
    client: &'fut RegistryClient,
    project_dir: &'fut Path,
    json_output: bool,
    offline: bool,
    frozen_lockfile: FrozenLockfileMode,
    force: bool,
    allow_new: bool,
    strict_integrity: bool,
    cli_no_engine_strict: bool,
    strict_peer_dependencies_override: Option<bool>,
    linker_override: Option<lpm_linker::LinkerMode>,
    lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference,
    no_security_summary: bool,
    auto_build: bool,
    target_set: Option<&'fut [String]>,
    direct_versions_out: Option<&'fut mut HashMap<String, lpm_semver::Version>>,
    requested_add_count: Option<usize>,
    script_policy_override: Option<crate::script_policy_config::ScriptPolicy>,
    advisor_override: Option<String>,
    min_release_age_override: Option<u64>,
    min_release_age_exclude: &'fut [String],
    drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy,
    verify_policy: crate::provenance_fetch::VerifyPolicy,
    omit_policy: InstallOmitPolicy,
    strict_sandbox: bool,
    no_sandbox: bool,
    verbose: bool,
    audit_after_install: bool,
    timing: bool,
    compatibility_bin_names: &'fut [String],
    emit_install_report: bool,
    // Internal stdio launchers reserve stdout for their child protocol.
    // Install diagnostics remain on stderr, but every stdout-only report
    // and lifecycle hint is suppressed until the child takes over.
    reserve_stdout: bool,
    caller_context: Option<InstallCallerContext<'fut>>,
    lpm_root: lpm_common::LpmRoot,
) -> lpm_common::BoxFuture<'fut, Result<InstallCompletion, LpmError>> {
    run_with_options_with_discovery_bypasses(
        client,
        project_dir,
        json_output,
        offline,
        frozen_lockfile,
        force,
        allow_new,
        strict_integrity,
        cli_no_engine_strict,
        strict_peer_dependencies_override,
        linker_override,
        lpm_skills_preference,
        no_security_summary,
        auto_build,
        target_set,
        direct_versions_out,
        requested_add_count,
        script_policy_override,
        advisor_override,
        min_release_age_override,
        min_release_age_exclude,
        drift_ignore_policy,
        verify_policy,
        omit_policy,
        strict_sandbox,
        no_sandbox,
        verbose,
        audit_after_install,
        timing,
        compatibility_bin_names,
        emit_install_report,
        reserve_stdout,
        caller_context,
        lpm_root,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_with_options_with_discovery_bypasses<'fut>(
    client: &'fut RegistryClient,
    project_dir: &'fut Path,
    json_output: bool,
    offline: bool,
    frozen_lockfile: FrozenLockfileMode,
    force: bool,
    allow_new: bool,
    strict_integrity: bool,
    cli_no_engine_strict: bool,
    strict_peer_dependencies_override: Option<bool>,
    linker_override: Option<lpm_linker::LinkerMode>,
    lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference,
    no_security_summary: bool,
    auto_build: bool,
    target_set: Option<&'fut [String]>,
    direct_versions_out: Option<&'fut mut HashMap<String, lpm_semver::Version>>,
    requested_add_count: Option<usize>,
    script_policy_override: Option<crate::script_policy_config::ScriptPolicy>,
    advisor_override: Option<String>,
    min_release_age_override: Option<u64>,
    min_release_age_exclude: &'fut [String],
    drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy,
    verify_policy: crate::provenance_fetch::VerifyPolicy,
    omit_policy: InstallOmitPolicy,
    strict_sandbox: bool,
    no_sandbox: bool,
    verbose: bool,
    audit_after_install: bool,
    timing: bool,
    compatibility_bin_names: &'fut [String],
    emit_install_report: bool,
    reserve_stdout: bool,
    caller_context: Option<InstallCallerContext<'fut>>,
    lpm_root: lpm_common::LpmRoot,
    discovery_firewall_bypasses: Option<cli_sources::DiscoveryFirewallBypasses>,
) -> lpm_common::BoxFuture<'fut, Result<InstallCompletion, LpmError>> {
    Box::pin(async move {
        let effective_target = lpm_common::platform::current_scoped_target_platform()
            .unwrap_or_else(|| {
                lpm_runtime::effective_runtime::detect_effective_runtime_for_project(project_dir)
                    .target
            });
        lpm_common::platform::scope_target_platform(
            effective_target,
            crate::install_recovery::with_discard_manifest_conflicts(force, async move {
                let member_installs = workspace::MemberInstallScope::enter();
                workspace::note_installed_project(project_dir);
                let closure_options = member_closure::MemberClosureOptions {
                    json_output: json_output || reserve_stdout,
                    offline,
                    frozen_lockfile,
                    force,
                    allow_new,
                    strict_integrity,
                    no_engine_strict: cli_no_engine_strict,
                    strict_peer_dependencies_override,
                    linker_override,
                    lpm_skills_preference,
                    no_security_summary,
                    auto_build,
                    script_policy_override,
                    advisor_override: advisor_override.clone(),
                    min_release_age_override,
                    min_release_age_exclude,
                    drift_ignore_policy: drift_ignore_policy.clone(),
                    verify_policy: verify_policy.clone(),
                    omit_policy,
                    strict_sandbox,
                    no_sandbox,
                    verbose,
                    audit_after_install,
                    skip_root_lifecycle: caller_context
                        .as_ref()
                        .is_some_and(|context| context.skip_root_lifecycle),
                    resolution_mode_override: caller_context
                        .as_ref()
                        .and_then(|context| context.resolution_mode_override),
                    before_cutoff_nanos: caller_context
                        .as_ref()
                        .and_then(|context| context.before_cutoff_nanos),
                };
                member_closure::validate_frozen_member_install(
                    project_dir,
                    FrozenPreflight {
                        frozen_lockfile,
                        omit_policy,
                        force,
                        // The caller runs the project's own hook, before this.
                        dev_preinstall_follows: false,
                        resolution_mode_override: closure_options.resolution_mode_override,
                    },
                )
                .await?;
                let had_unpublished_staged_manifest = caller_context
                    .as_ref()
                    .and_then(|ctx| ctx.manifest_finalizer.as_ref())
                    .is_some_and(|fin| {
                        fin.staged.has_unpublished_changes()
                            && !fin.finalized.load(std::sync::atomic::Ordering::Acquire)
                    });
                let staged_finalized_flag = caller_context
                    .as_ref()
                    .and_then(|ctx| ctx.manifest_finalizer.as_ref())
                    .map(|fin| fin.finalized);
                if !had_unpublished_staged_manifest {
                    boxed_future(|| {
                        member_closure::install_workspace_dependency_members(
                            client,
                            project_dir,
                            closure_options.clone(),
                        )
                    })
                    .await?;
                }
                let pipeline = workspace_lockfile::scope_standalone_repaired(boxed_future(|| {
                    run_install_pipeline(
                        client,
                        project_dir,
                        json_output,
                        offline,
                        frozen_lockfile,
                        force,
                        allow_new,
                        strict_integrity,
                        cli_no_engine_strict,
                        strict_peer_dependencies_override,
                        linker_override,
                        lpm_skills_preference,
                        no_security_summary,
                        auto_build,
                        target_set,
                        direct_versions_out,
                        requested_add_count,
                        script_policy_override,
                        advisor_override,
                        min_release_age_override,
                        min_release_age_exclude,
                        drift_ignore_policy,
                        verify_policy,
                        omit_policy,
                        strict_sandbox,
                        no_sandbox,
                        verbose,
                        audit_after_install,
                        timing,
                        compatibility_bin_names,
                        emit_install_report,
                        reserve_stdout,
                        caller_context,
                        lpm_root,
                        discovery_firewall_bypasses,
                    )
                }));
                if dependency_skills_deferred() {
                    let result = pipeline.await;
                    if result.is_ok()
                        && had_unpublished_staged_manifest
                        && staged_finalized_flag
                            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
                    {
                        boxed_future(|| {
                            member_closure::install_workspace_dependency_members(
                                client,
                                project_dir,
                                closure_options.clone(),
                            )
                        })
                        .await?;
                    }
                    return boxed_future(|| {
                        install_graph_linked_members_after(
                            client,
                            project_dir,
                            &member_installs,
                            closure_options,
                            result,
                        )
                    })
                    .await;
                }
                let capture = report_capture::new_capture();
                let result = report_capture::scope(capture.clone(), pipeline).await;
                let installed = result.is_ok();
                if installed
                    && had_unpublished_staged_manifest
                    && staged_finalized_flag
                        .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
                {
                    boxed_future(|| {
                        member_closure::install_workspace_dependency_members(
                            client,
                            project_dir,
                            closure_options.clone(),
                        )
                    })
                    .await?;
                }
                let result = boxed_future(|| {
                    install_graph_linked_members_after(
                        client,
                        project_dir,
                        &member_installs,
                        closure_options,
                        result,
                    )
                })
                .await;
                let report = report_capture::take(&capture);
                if let Ok(completion) = &result {
                    let reconciled = host::install_host().reconcile_dependency_skills(
                        project_dir,
                        lpm_skills_preference,
                        omit_policy,
                        offline,
                    );
                    if completion.is_confirmed() {
                        match report {
                            Some(mut report) => {
                                reconciled.attach_to_json(&mut report);
                                report_capture::emit_install_json(&report);
                            }
                            None if !json_output => reconciled.print(),
                            None => {}
                        }
                    }
                } else if let Some(report) = report
                    && !installed
                {
                    // A failed install reports itself; when the members it reached fail
                    // instead, their error is the command's one outcome.
                    report_capture::emit_install_json(&report);
                }
                report_capture::print_unreported_warnings(&capture);
                result
            }),
        )
        .await
    })
}

/// `make`'s future, built in this function's own frame, boxed and its type
/// erased: an async body that awaits a large future built inline can keep
/// room for it in its own state, which a recursive install holds once per
/// workspace target, and the install's future types contain each other.
#[inline(never)]
pub(super) fn boxed_future<'a, F>(
    make: impl FnOnce() -> F,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = F::Output> + Send + 'a>>
where
    F: std::future::Future + Send + 'a,
{
    Box::pin(make())
}

/// What a refresh of one consumer's copies of a member did (see
/// [`relink_local_copies`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Relinked {
    /// Its copies of the member hold the member's files as they are now.
    Refreshed,
    /// Its install under store v1 links the member: nothing to refresh.
    Linked,
    /// Left as it was.
    Skipped(RelinkSkip),
}

/// Why a refresh left a consumer as it was.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelinkSkip {
    /// Its install can't be repeated (see [`state::UnrepeatableInstall`]).
    Unrepeatable(state::UnrepeatableInstall),
    /// Its record doesn't say which store generation it used, and its
    /// `node_modules` doesn't show one.
    StoreGenerationUnknown,
    /// The replay stopped (see [`replay::ReplayStop`]).
    Stopped(replay::ReplayStop),
}

/// Links the lockfile graph of the project at `project_dir` again from the
/// store, offline, so its copies of the members `member_names`, whose
/// canonical folders are `member_folders`, hold the members' files as they
/// are now; every other copy it links stays as the store holds it. The
/// install repeats the one its record holds (store generation, linker,
/// policies and command options), installs no other workspace project,
/// leaves the lockfile and dependency skills alone, reports nothing, and is
/// recorded as current unless the replay withholds the record. It never
/// waits for another install to release the project.
pub fn relink_local_copies<'fut>(
    client: &'fut RegistryClient,
    project_dir: &'fut Path,
    member_names: &'fut [&'fut str],
    member_folders: &'fut [PathBuf],
) -> lpm_common::BoxFuture<'fut, Result<Relinked, LpmError>> {
    Box::pin(async move {
        let Some(record_text) = state::RecordedInstall::read_text(project_dir) else {
            return Ok(Relinked::Skipped(RelinkSkip::Unrepeatable(
                state::UnrepeatableInstall::NoRecord,
            )));
        };
        let recorded = match state::RecordedInstall::parse(&record_text) {
            Ok(recorded) => recorded,
            Err(problem) => return Ok(Relinked::Skipped(RelinkSkip::Unrepeatable(problem))),
        };
        let Some(store_version) = recorded
            .store_version
            .or_else(|| installed_store_generation(project_dir))
        else {
            return Ok(Relinked::Skipped(RelinkSkip::StoreGenerationUnknown));
        };
        if !store_version.uses_virtual_store() {
            return Ok(Relinked::Linked);
        }
        let lpm_root = lpm_common::LpmRoot::from_env()?;
        let options = recorded.options.clone();
        let linker_mode = recorded.linker_mode;
        let refresh = Arc::new(replay::RefreshReplay::new(
            member_names.iter().map(|name| (*name).to_owned()).collect(),
            member_folders.to_vec(),
            recorded,
            record_text,
        ));
        let _store_generation = store_version.replay_in_process();
        let _member_installs = workspace::MemberInstallScope::enter();
        workspace::note_replayed_project(project_dir);
        let replay_target =
            lpm_runtime::effective_runtime::detect_effective_runtime_for_project(project_dir)
                .target;
        // JSON mode with no report keeps the relink off the terminal; the
        // capture keeps its warnings, which the next install reports.
        let pipeline = lpm_common::platform::scope_target_platform(
            replay_target,
            report_capture::scope(
                report_capture::new_capture(),
                workspace_lockfile::scope_standalone_repaired(Box::pin(run_install_pipeline(
                    client,
                    project_dir,
                    true, // json_output
                    true, // offline
                    FrozenLockfileMode::Never,
                    false, // force
                    false, // allow_new
                    false, // strict_integrity
                    options.no_engine_strict,
                    options.strict_peer_dependencies,
                    Some(linker_mode),
                    crate::lpm_skills_config::LpmSkillsPreference::Config,
                    true,  // no_security_summary
                    false, // auto_build
                    None,  // target_set
                    None,  // direct_versions_out
                    None,  // requested_add_count
                    options.script_policy,
                    None, // advisor_override
                    None, // min_release_age_override
                    &[],
                    crate::provenance_fetch::DriftIgnorePolicy::default(),
                    crate::provenance_fetch::resolve_verify_policy_no_cli(),
                    InstallOmitPolicy::default(),
                    options.strict_sandbox,
                    options.no_sandbox,
                    false, // verbose
                    false, // audit_after_install
                    false, // timing
                    &[],   // compatibility_bin_names
                    false, // emit_install_report
                    false, // reserve_stdout
                    None,  // caller_context
                    lpm_root,
                    None,
                ))),
            ),
        );
        let lock_held = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let installed = workspace_lockfile::without_waiting_for_install_lock(
            Arc::clone(&lock_held),
            replay::with_refresh(Arc::clone(&refresh), pipeline),
        )
        .await;
        if lock_held.load(std::sync::atomic::Ordering::Acquire) {
            return Ok(Relinked::Skipped(RelinkSkip::Stopped(
                replay::ReplayStop::InstallRunning,
            )));
        }
        if let Some(stop) = refresh.stopped() {
            return Ok(Relinked::Skipped(RelinkSkip::Stopped(stop)));
        }
        installed?.into_result(lpm_common::PoolAttributionRetry::ProjectInstall)?;
        Ok(Relinked::Refreshed)
    })
}

/// The store generation the `node_modules` of the project at `project_dir`
/// links into, when every link into an LPM store there agrees on one.
fn installed_store_generation(project_dir: &Path) -> Option<lpm_store::StoreVersion> {
    let node_modules = std::fs::read_dir(project_dir.join("node_modules")).ok()?;
    let mut links = Vec::new();
    for entry in node_modules.flatten() {
        let path = entry.path();
        if entry.file_name().to_string_lossy().starts_with('@') {
            if let Ok(scoped) = std::fs::read_dir(&path) {
                links.extend(scoped.flatten().map(|entry| entry.path()));
            }
        } else {
            links.push(path);
        }
    }
    let mut found = None;
    for link in links {
        let Ok(target) = std::fs::read_link(&link) else {
            continue;
        };
        let components: Vec<_> = target
            .components()
            .map(|c| c.as_os_str().to_owned())
            .collect();
        let generation = components.windows(2).find_map(|pair| {
            (pair[0] == "store")
                .then(|| match pair[1].to_str() {
                    Some("v2") => Some(lpm_store::StoreVersion::V2),
                    Some("v3") => Some(lpm_store::StoreVersion::V3),
                    _ => None,
                })
                .flatten()
        });
        match (found, generation) {
            (_, None) => {}
            (None, Some(generation)) => found = Some(generation),
            (Some(seen), Some(generation)) if seen == generation => {}
            (Some(_), Some(_)) => return None,
        }
    }
    found
}

/// After the install of `project_dir` outside a recursive install, install
/// the workspace members it linked from its graph that this command hasn't
/// installed (see [`member_closure::install_graph_linked_members`]).
async fn install_graph_linked_members_after(
    client: &RegistryClient,
    project_dir: &Path,
    member_installs: &workspace::MemberInstallScope,
    options: member_closure::MemberClosureOptions<'_>,
    result: Result<InstallCompletion, LpmError>,
) -> Result<InstallCompletion, LpmError> {
    let completion = result?;
    if member_installs.is_outermost() && !workspace::in_recursive_install() {
        member_closure::install_graph_linked_members(
            client,
            project_dir,
            &options.recursive_options(),
        )
        .await?;
    }
    Ok(completion)
}

tokio::task_local! {
    static DEPENDENCY_SKILLS_DEFERRED: ();
}

/// Runs `future`, which installs, with reconciling dependency skills left
/// to the caller: a command that commits manifests after installing, or
/// installs workspace members one by one, reconciles once when it has
/// committed, through [`host::InstallHost::reconcile_dependency_skills`].
pub async fn defer_dependency_skills<F: std::future::Future>(future: F) -> F::Output {
    DEPENDENCY_SKILLS_DEFERRED.scope((), future).await
}

/// Whether an enclosing command reconciles dependency skills once it
/// commits, so the install running now must leave them alone.
pub fn dependency_skills_deferred() -> bool {
    DEPENDENCY_SKILLS_DEFERRED.try_with(|_| ()).is_ok()
}

#[allow(clippy::too_many_arguments)]
async fn run_install_pipeline(
    client: &RegistryClient,
    project_dir: &Path,
    json_output: bool,
    offline: bool,
    frozen_lockfile: FrozenLockfileMode,
    force: bool,
    allow_new: bool,
    strict_integrity: bool,
    cli_no_engine_strict: bool,
    strict_peer_dependencies_override: Option<bool>,
    linker_override: Option<lpm_linker::LinkerMode>,
    lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference,
    no_security_summary: bool,
    auto_build: bool,
    target_set: Option<&[String]>,
    direct_versions_out: Option<&mut HashMap<String, lpm_semver::Version>>,
    requested_add_count: Option<usize>,
    script_policy_override: Option<crate::script_policy_config::ScriptPolicy>,
    advisor_override: Option<String>,
    min_release_age_override: Option<u64>,
    min_release_age_exclude: &[String],
    drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy,
    verify_policy: crate::provenance_fetch::VerifyPolicy,
    omit_policy: InstallOmitPolicy,
    strict_sandbox: bool,
    no_sandbox: bool,
    verbose: bool,
    audit_after_install: bool,
    timing: bool,
    compatibility_bin_names: &[String],
    emit_install_report: bool,
    // Internal stdio launchers reserve stdout for their child protocol.
    // Install diagnostics remain on stderr, but every stdout-only report
    // and lifecycle hint is suppressed until the child takes over.
    reserve_stdout: bool,
    caller_context: Option<InstallCallerContext<'_>>,
    lpm_root: lpm_common::LpmRoot,
    discovery_firewall_bypasses: Option<cli_sources::DiscoveryFirewallBypasses>,
) -> Result<InstallCompletion, LpmError> {
    let policy_project_dir = caller_context
        .as_ref()
        .and_then(|context| context.policy_project_dir)
        .unwrap_or(project_dir);
    let resolution_mode_override = caller_context
        .as_ref()
        .and_then(|context| context.resolution_mode_override);
    let (preloaded_route_table, manifest_finalizer, integrity_source, mut expectations) =
        caller_context
            .map(|context| {
                (
                    context.route_table,
                    context.manifest_finalizer,
                    context.integrity_source,
                    InstallExpectations {
                        root: context.expected_root,
                        locked_integrities: None,
                        firewall_bypass_root: context.firewall_bypass_root.map(Path::to_path_buf),
                        firewall_bypass_report: context.firewall_bypass_report,
                        dedupe_options: context.dedupe_options,
                        before_cutoff_nanos: context.before_cutoff_nanos,
                        extra_declared_deps: context.extra_declared_deps,
                        suppress_phantom_warning: context.suppress_phantom_warning,
                        trusted_dependencies_override: context.trusted_dependencies_override,
                        allow_unused_patch_selectors: context.allow_unused_patch_selectors,
                        dedupe_identical_overlapping_range_patches: context
                            .dedupe_identical_overlapping_range_patches,
                    },
                )
            })
            .unwrap_or_default();
    let workspace_error =
        |error: lpm_workspace::WorkspaceError| LpmError::Workspace(error.to_string());
    let (workspace_root, workspace_project) = match &integrity_source {
        IntegritySource::Workspace(_) => (
            crate::workspace_discovery_cache::find_workspace_root(project_dir)
                .map_err(workspace_error)?,
            true,
        ),
        IntegritySource::Detect => {
            crate::workspace_discovery_cache::find_project_workspace(project_dir)
                .map_err(workspace_error)?
                .map_or((None, false), |workspace| {
                    (Some(workspace.root), workspace.declared)
                })
        }
    };
    let transaction_root = workspace_root
        .clone()
        .unwrap_or_else(|| project_dir.to_path_buf());
    if let IntegritySource::Workspace(locked) = integrity_source {
        expectations.locked_integrities = locked;
    } else {
        // The install writes the workspace's lockfile for a workspace project
        // and the project's own otherwise (see the setup's lockfile path).
        let lockfile_root = if workspace_project {
            transaction_root.as_path()
        } else {
            project_dir
        };
        expectations.locked_integrities = LockedIntegrities::detect(lockfile_root)?;
        let migrated_shared_lockfile = if workspace_project {
            // A workspace install that carries the integrities in installs
            // every member; one that finds them itself covers only part of
            // the workspace and couldn't replace the lockfile without
            // dropping them.
            expectations
                .locked_integrities
                .is_some()
                .then(|| lockfile_root.join(lpm_lockfile::LOCKFILE_NAME))
        } else if let Some(root) = workspace_root.as_deref() {
            migrated_lockfile_shared_by(project_dir, root)?
        } else {
            None
        };
        if let Some(lockfile) = migrated_shared_lockfile {
            // The root's install doesn't install a folder the workspace
            // doesn't declare.
            let then = if workspace_project {
                ""
            } else {
                ", then run it here again"
            };
            return Err(LpmError::Lockfile(format!(
                "{} was written by `lpm migrate`, and every workspace member must be checked \
                 against the integrities it recorded before it's replaced. Run `lpm install` \
                 from the workspace root, which installs every member{then}.",
                lockfile.display()
            )));
        }
    }
    let holds_install_lock =
        workspace_lockfile::current_task_holds_install_lock_for(&transaction_root);
    host::install_host()
        .ensure_no_pending_release_transaction_for_install(&transaction_root, holds_install_lock)?;
    validation::validate_project_layout(project_dir)?;
    if expectations
        .dedupe_options
        .as_ref()
        .is_none_or(|opts| opts.output_mode != InstallOutputMode::CaptureOnly)
    {
        workspace_project_state::sweep_stale_rollback_dirs(project_dir);
        crate::install_state::forget_copied_local_folders(project_dir);
    }
    // `--force` probes Node again, so a reinstall can always refresh the version.
    let mut node_versions = if force {
        crate::engine_check::NodeVersionReuse::refreshing()
    } else {
        crate::engine_check::NodeVersionReuse::recorded(state::observed_node_from_install_state(
            project_dir,
        ))
    };
    let mut refreshed_target_platform = None;
    let effective_frozen = match frozen_lockfile {
        FrozenLockfileMode::Always => true,
        FrozenLockfileMode::Never => false,
        FrozenLockfileMode::Auto => install_running_in_ci(),
    };
    // Rosetta / cross-arch PATH alignment: when the project explicitly pins a
    // Node version that is not yet installed locally and the ambient PATH Node
    // runs under a different CPU architecture than the host (for example x64
    // Node under Rosetta on Apple Silicon), prepare the pinned managed Node up
    // front so platform-specific optional dependencies match the runtime that
    // `lpm run` will execute.
    if !offline
        && expectations
            .dedupe_options
            .as_ref()
            .is_none_or(|opts| opts.output_mode != InstallOutputMode::CaptureOnly)
        && lpm_common::platform::detect_libc() != Some("musl")
        && crate::commands::run::has_explicit_node_runtime_selector(policy_project_dir)
    {
        let current_effective =
            lpm_runtime::effective_runtime::detect_effective_runtime_for_project(project_dir);
        if current_effective.target.cpu != lpm_common::platform::host_npm_cpu() {
            match crate::commands::run::prepare_node_runtime_for_engine_fallback(
                policy_project_dir,
                effective_frozen,
            )
            .await
            {
                Ok(lpm_runner::bin_path::ManagedRuntimeHint::Resolved(bins))
                    if !bins.is_empty() =>
                {
                    lpm_runtime::effective_runtime::invalidate_effective_runtime_cache();
                    refreshed_target_platform = Some(
                        lpm_runtime::effective_runtime::detect_effective_runtime_for_project_fresh(
                            project_dir,
                        )
                        .target,
                    );
                    node_versions = crate::engine_check::NodeVersionReuse::refreshing();
                }
                Ok(_) => {}
                Err(runtime_err) if should_propagate_cross_arch_runtime_error(&runtime_err) => {
                    return Err(runtime_err);
                }
                Err(error) => {
                    tracing::debug!(
                        "could not prepare pinned Node for cross-arch PATH alignment: {error}"
                    );
                }
            }
        }
    }
    let dependency_engine_policy = Arc::new(
        match crate::engine_check::prepare_dependency_policy_in_context(
            project_dir,
            policy_project_dir,
            cli_no_engine_strict,
            json_output,
            node_versions,
        ) {
            Ok(policy) => policy,
            Err(err @ LpmError::EngineMismatch(_))
                if matches!(&err, LpmError::EngineMismatch(ctx) if ctx.engine == "node")
                    && !offline
                    && expectations
                        .dedupe_options
                        .as_ref()
                        .is_none_or(|opts| opts.output_mode != InstallOutputMode::CaptureOnly)
                    && crate::commands::run::has_explicit_node_runtime_selector(
                        policy_project_dir,
                    ) =>
            {
                match crate::commands::run::prepare_node_runtime_for_engine_fallback(
                    policy_project_dir,
                    effective_frozen,
                )
                .await
                {
                    Ok(lpm_runner::bin_path::ManagedRuntimeHint::Resolved(bins))
                        if !bins.is_empty() =>
                    {
                        lpm_runtime::effective_runtime::invalidate_effective_runtime_cache();
                        refreshed_target_platform = Some(
                            lpm_runtime::effective_runtime::detect_effective_runtime_for_project_fresh(
                                project_dir,
                            )
                            .target,
                        );
                        crate::engine_check::prepare_dependency_policy_in_context(
                            project_dir,
                            policy_project_dir,
                            cli_no_engine_strict,
                            json_output,
                            crate::engine_check::NodeVersionReuse::refreshing(),
                        )?
                    }
                    Ok(_) => return Err(err),
                    Err(runtime_err) if should_propagate_cross_arch_runtime_error(&runtime_err) => {
                        return Err(runtime_err);
                    }
                    Err(runtime_err) if lpm_common::platform::detect_libc() == Some("musl") => {
                        return Err(runtime_err);
                    }
                    Err(_) => return Err(err),
                }
            }
            Err(err) => return Err(err),
        },
    );
    // Round 2: hold a shared lock on the store for the
    // entire install pipeline. Multiple concurrent installs share it
    // freely; `lpm cache prune --apply` and `lpm store clean` (which take it
    // exclusively) wait until every in-flight install releases. This
    // closes the read-vs-write race where gc could `remove_dir_all`
    // a CAS entry mid-`link_dir_recursive`.
    //
    // Acquired via the async helper so a contended lock doesn't block
    // the tokio reactor; the held handle lives for the lifetime of
    // the inner future and releases when the future returns.
    let store_lock_path = lpm_root.store_lock();
    if !in_recursive_install() {
        crate::prune_registration::register_before_use(project_dir)?;
    }
    let verification_route_table = preloaded_route_table.clone();
    let recorded_options = replay::ReplayedInstallOptions {
        no_engine_strict: cli_no_engine_strict,
        strict_peer_dependencies: strict_peer_dependencies_override,
        script_policy: script_policy_override,
        no_sandbox,
        strict_sandbox,
    };
    let released_firewall_bypasses = discovery_firewall_bypasses.map_or_else(
        || OPEN_RELEASES.open(),
        cli_sources::DiscoveryFirewallBypasses::into_released,
    );
    // Declared before the install so it reports after the install, and the
    // streaming check it owns, are dropped.
    let _unsettled_notice = UnsettledFirewallBypassNotice {
        released: &released_firewall_bypasses,
        command_report: expectations.firewall_bypass_report.as_deref(),
        json_output,
    };
    let install = lpm_common::with_shared_lock_async_readonly_fallback(
        store_lock_path,
        assert_send_install_future(run_with_options_under_store_lock(
            client,
            project_dir,
            policy_project_dir,
            &expectations,
            &released_firewall_bypasses,
            json_output,
            offline,
            frozen_lockfile,
            force,
            allow_new,
            strict_integrity,
            dependency_engine_policy,
            strict_peer_dependencies_override,
            linker_override,
            lpm_skills_preference,
            no_security_summary,
            auto_build,
            target_set,
            direct_versions_out,
            requested_add_count,
            script_policy_override,
            advisor_override,
            min_release_age_override,
            min_release_age_exclude,
            resolution_mode_override,
            drift_ignore_policy,
            verify_policy,
            omit_policy,
            strict_sandbox,
            no_sandbox,
            verbose,
            audit_after_install,
            timing,
            compatibility_bin_names,
            emit_install_report,
            reserve_stdout,
            preloaded_route_table,
            manifest_finalizer,
            &lpm_root,
        )),
    );
    // The transaction verifies the libc rows of the lockfiles it loads, under
    // its lock and before its coordinator snapshots them.
    let allow_member_conflict_repair = frozen_lockfile != FrozenLockfileMode::Always
        && !(frozen_lockfile == FrozenLockfileMode::Auto && validation::install_running_in_ci());
    let verified: std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<InstallCompletion, LpmError>> + Send + '_>,
    > = Box::pin(lockfile_libc::scope_verification(
        client,
        verification_route_table.as_ref(),
        offline,
        json_output,
        crate::trust_snapshot::scope_install(
            workspace_lockfile::scope_member_install_with_options(
                project_dir,
                install,
                true,
                allow_member_conflict_repair,
                json_output,
                frozen_lockfile,
            ),
        ),
    ));
    let remainder = replay::with_install_options(recorded_options, verified);
    maybe_scope_target_platform(refreshed_target_platform, remainder).await
}

async fn maybe_scope_target_platform<F: std::future::Future>(
    target: Option<lpm_common::platform::TargetPlatform>,
    fut: F,
) -> F::Output {
    if let Some(target) = target {
        lpm_common::platform::scope_target_platform(target, fut).await
    } else {
        fut.await
    }
}

/// The lockfile `lpm migrate` wrote that `project_dir`, a folder the
/// workspace at `root` doesn't declare, shares: the nearest lockfile above it
/// that still records its path, which its install reads and replaces. Only
/// a lockfile up to `root` counts. The heads of those lockfiles say whether
/// any was migrated before anything else is read.
fn migrated_lockfile_shared_by(
    project_dir: &Path,
    root: &Path,
) -> Result<Option<PathBuf>, LpmError> {
    let mut migrated = Vec::new();
    for dir in project_dir.ancestors().skip(1) {
        // One that can't be read is read again below if it's the one shared.
        if !matches!(LockedIntegrities::detect(dir), Ok(None)) {
            migrated.push(dir);
        }
        if lpm_workspace::is_same_directory(dir, root) {
            break;
        }
    }
    if migrated.is_empty() {
        return Ok(None);
    }
    let shared = match lpm_lockfile::Lockfile::locate_for_project(project_dir) {
        Ok(shared) => shared,
        Err(lpm_lockfile::LockfileError::NotFound(_)) => return Ok(None),
        Err(error) => return Err(LpmError::Lockfile(error.to_string())),
    };
    let Some(owner) = shared.parent() else {
        return Ok(None);
    };
    if !migrated
        .iter()
        .any(|dir| lpm_workspace::is_same_directory(dir, owner))
    {
        return Ok(None);
    }
    Ok(LockedIntegrities::detect(owner)?.map(|_| shared))
}

/// Adds what the command's libc verification found to its JSON `report`.
pub fn attach_lockfile_libc_report(report: &mut serde_json::Value) {
    lockfile_libc::attach_to_report(report);
}

/// Verify `candidates`, libc rows of a lockfile already read, for `lpm
/// fetch`, so a later install can apply the saved answers. Starts the
/// command's report counts from zero and words its messages for a fetch.
pub fn verify_read_lockfile_libc<'fut>(
    candidates: Vec<lpm_lockfile::LibcVerificationCandidate>,
    project_dir: &'fut std::path::Path,
    client: &'fut RegistryClient,
    route_table: &'fut lpm_registry::RouteTable,
    json_output: bool,
) -> lpm_common::BoxFuture<'fut, ()> {
    Box::pin(async move {
        lockfile_libc::reset_report();
        lockfile_libc::report_for_fetch();
        lockfile_libc::verify_candidates(
            candidates,
            project_dir,
            client,
            Some(route_table),
            false,
            json_output,
        )
        .await;
    })
}

/// Run a workspace mutation that installs, so its transaction verifies the
/// libc rows of the lockfiles it loads before loading them.
pub async fn scope_lockfile_libc_verification<F: std::future::Future>(
    client: &RegistryClient,
    json_output: bool,
    future: F,
) -> F::Output {
    lockfile_libc::scope_verification(client, None, false, json_output, future).await
}

/// The versions past a block that an install's streaming firewall check has
/// handed to the downloader, kept until the check reports them itself. Once
/// the install closes it, nothing more is handed off, so what the install
/// reports is exactly what reached the downloader.
#[derive(Debug, Default)]
pub struct ReleasedFirewallBypasses {
    state: std::sync::Mutex<ReleasedFirewallBypassState>,
}

#[derive(Debug, Default)]
struct ReleasedFirewallBypassState {
    closed: bool,
    record: FirewallBypassRecord,
}

impl ReleasedFirewallBypasses {
    /// Records `lifted` and sends `event` through `permit` as one step,
    /// unless the install has closed the record or the downloader has
    /// stopped. Returns whether `event` was sent.
    fn hand_off<'a>(
        &self,
        mode: crate::npm_firewall_config::NpmFirewallMode,
        lifted: impl IntoIterator<Item = &'a firewall::BypassedVerdict>,
        permit: tokio::sync::mpsc::Permit<'_, lpm_resolver::SelectedPackageEvent>,
        event: lpm_resolver::SelectedPackageEvent,
        downloader: &tokio::sync::mpsc::Sender<lpm_resolver::SelectedPackageEvent>,
    ) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed || downloader.is_closed() {
            return false;
        }
        state.record.add(mode, lifted);
        permit.send(event);
        true
    }

    /// Records `lifted` as reaching a download outside the streaming check,
    /// as a tarball URL dependency downloads before resolution, unless the
    /// install has closed the record. Returns whether it was recorded.
    fn record_released<'a>(
        &self,
        mode: crate::npm_firewall_config::NpmFirewallMode,
        lifted: impl IntoIterator<Item = &'a firewall::BypassedVerdict>,
    ) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            return false;
        }
        state.record.add(mode, lifted);
        true
    }

    /// Stops any further hand-off and returns what was handed off.
    fn close(&self) -> FirewallBypassRecord {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.closed = true;
        std::mem::take(&mut state.record)
    }

    /// Closes the record once the install's check has a clean result, adding
    /// what was handed off and what `settled` let through to `into`, unless
    /// an exiting command closed it first. Returns whether the install may go
    /// on to report and download.
    fn settle_into(
        &self,
        into: &FirewallBypassReport,
        settled: &NpmFirewallPreflightStats,
    ) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            return false;
        }
        state.closed = true;
        into.record_all(&std::mem::take(&mut state.record));
        into.record(settled);
        true
    }

    /// [`Self::close`], adding what was handed off to `into` before anyone
    /// else can see the record closed, so whoever closes it second finds it
    /// in `into`.
    fn close_into(&self, into: &FirewallBypassReport) -> FirewallBypassRecord {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.closed = true;
        let record = std::mem::take(&mut state.record);
        into.record_all(&record);
        record
    }
}

/// Settles the install's record once its check has a clean result, before
/// the check reports it. A command that started exiting first, as when
/// another workspace member failed, has already reported what this install
/// let through, so it reports and downloads nothing more.
fn settle_released_firewall_bypasses(
    released: &ReleasedFirewallBypasses,
    settled: &NpmFirewallPreflightStats,
) -> Result<(), LpmError> {
    if released.settle_into(&PROCESS_FIREWALL_BYPASSES, settled) {
        Ok(())
    } else {
        Err(command_exiting_error())
    }
}

/// Closes `released` for an install ending with `error`: into the record of
/// what blocked checks let through, which a block's own list leaves out, or
/// else into what the process let through. A command keeping its own
/// `command_report`, as one that reports a failed install and goes on does,
/// gets what reached the download that `error` doesn't list itself.
fn close_released_firewall_bypasses(
    released: &ReleasedFirewallBypasses,
    error: &LpmError,
    command_report: Option<&FirewallBypassReport>,
) {
    let record = released.close_into(if matches!(error, LpmError::NpmFirewallBlocked(_)) {
        &BLOCKED_FIREWALL_DOWNLOADS
    } else {
        &PROCESS_FIREWALL_BYPASSES
    });
    if let Some(report) = command_report {
        report.record_all(&without_versions_the_error_lists(record, error));
    }
}

/// Why an install stops before it downloads once its command has started
/// exiting.
fn command_exiting_error() -> LpmError {
    LpmError::Io(std::io::Error::new(
        std::io::ErrorKind::Interrupted,
        "the command is exiting, so this install stops before it downloads",
    ))
}

/// Reports what the streaming firewall check handed to the downloader past a
/// block when the install ends before that check reports it: on an error,
/// such as a failed resolution or access check while verdicts are still
/// arriving, or when the install is cancelled, as Ctrl-C does. A terminal
/// prints it; a JSON error and the command's report carry it.
struct UnsettledFirewallBypassNotice<'a> {
    released: &'a ReleasedFirewallBypasses,
    command_report: Option<&'a FirewallBypassReport>,
    json_output: bool,
}

impl Drop for UnsettledFirewallBypassNotice<'_> {
    fn drop(&mut self) {
        let released = self.released.close_into(&PROCESS_FIREWALL_BYPASSES);
        if released.bypassed.is_empty() {
            return;
        }
        if let Some(report) = self.command_report {
            report.record_all(&released);
        }
        if !self.json_output {
            released.print();
        }
    }
}

fn assert_send_install_future<F>(future: F) -> F
where
    F: Future + Send,
{
    future
}

/// Body of [`run_with_options`] — the actual install pipeline. Lives
/// in a private fn so the outer wrapper can hold the store-lock
/// handle for its full duration via `with_shared_lock_async`.
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(
    target = "lpm_install_timeline",
    level = "debug",
    name = "install_pipeline",
    skip_all
)]
async fn run_with_options_under_store_lock(
    client: &RegistryClient,
    project_dir: &Path,
    policy_project_dir: &Path,
    expectations: &InstallExpectations,
    released_firewall_bypasses: &Arc<ReleasedFirewallBypasses>,
    json_output: bool,
    offline: bool,
    frozen_lockfile: FrozenLockfileMode,
    force: bool,
    allow_new: bool,
    strict_integrity: bool,
    dependency_engine_policy: Arc<crate::engine_check::DependencyEnginePolicy>,
    strict_peer_dependencies_override: Option<bool>,
    linker_override: Option<lpm_linker::LinkerMode>,
    lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference,
    no_security_summary: bool,
    auto_build: bool,
    target_set: Option<&[String]>,
    direct_versions_out: Option<&mut HashMap<String, lpm_semver::Version>>,
    requested_add_count: Option<usize>,
    script_policy_override: Option<crate::script_policy_config::ScriptPolicy>,
    // see `run_with_options` for the contract.
    advisor_override: Option<String>,
    min_release_age_override: Option<u64>,
    min_release_age_exclude: &[String],
    resolution_mode_override: Option<lpm_resolver::ResolutionMode>,
    drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy,
    // see `run_with_options` for the contract.
    verify_policy: crate::provenance_fetch::VerifyPolicy,
    omit_policy: InstallOmitPolicy,
    // Threaded down so the auto-build call below honors the user's
    // CLI sandbox-mode override.
    strict_sandbox: bool,
    no_sandbox: bool,
    // Forwarded `--verbose` flag from the CLI entry. Used only by the
    // Done-block footer; the rest of the pipeline ignores it.
    verbose: bool,
    // Resolved audit-after-install boolean — see [`run_with_options`].
    audit_after_install: bool,
    timing: bool,
    compatibility_bin_names: &[String],
    emit_install_report: bool,
    // See `run_with_options_with_lpm_root` for the stdio contract.
    reserve_stdout: bool,
    preloaded_route_table: Option<RouteTable>,
    manifest_finalizer: Option<manifest::AddManifestFinalizer<'_>>,
    lpm_root: &lpm_common::LpmRoot,
) -> Result<InstallCompletion, LpmError> {
    run_with_options_under_store_lock_inner(
        client,
        project_dir,
        policy_project_dir,
        expectations,
        released_firewall_bypasses,
        json_output,
        offline,
        frozen_lockfile,
        force,
        allow_new,
        strict_integrity,
        dependency_engine_policy,
        strict_peer_dependencies_override,
        linker_override,
        lpm_skills_preference,
        no_security_summary,
        auto_build,
        target_set,
        direct_versions_out,
        requested_add_count,
        script_policy_override,
        advisor_override,
        min_release_age_override,
        min_release_age_exclude,
        resolution_mode_override,
        drift_ignore_policy,
        verify_policy,
        omit_policy,
        strict_sandbox,
        no_sandbox,
        verbose,
        audit_after_install,
        timing,
        compatibility_bin_names,
        emit_install_report,
        reserve_stdout,
        preloaded_route_table,
        manifest_finalizer,
        lpm_root,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_with_options_under_store_lock_inner(
    client: &RegistryClient,
    project_dir: &Path,
    policy_project_dir: &Path,
    expectations: &InstallExpectations,
    released_firewall_bypasses: &Arc<ReleasedFirewallBypasses>,
    json_output: bool,
    offline: bool,
    frozen_lockfile: FrozenLockfileMode,
    force: bool,
    allow_new: bool,
    strict_integrity: bool,
    dependency_engine_policy: Arc<crate::engine_check::DependencyEnginePolicy>,
    strict_peer_dependencies_override: Option<bool>,
    linker_override: Option<lpm_linker::LinkerMode>,
    lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference,
    no_security_summary: bool,
    auto_build: bool,
    target_set: Option<&[String]>,
    direct_versions_out: Option<&mut HashMap<String, lpm_semver::Version>>,
    requested_add_count: Option<usize>,
    script_policy_override: Option<crate::script_policy_config::ScriptPolicy>,
    advisor_override: Option<String>,
    min_release_age_override: Option<u64>,
    min_release_age_exclude: &[String],
    resolution_mode_override: Option<lpm_resolver::ResolutionMode>,
    drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy,
    verify_policy: crate::provenance_fetch::VerifyPolicy,
    omit_policy: InstallOmitPolicy,
    strict_sandbox: bool,
    no_sandbox: bool,
    verbose: bool,
    audit_after_install: bool,
    timing: bool,
    compatibility_bin_names: &[String],
    emit_install_report: bool,
    reserve_stdout: bool,
    preloaded_route_table: Option<RouteTable>,
    mut manifest_finalizer: Option<manifest::AddManifestFinalizer<'_>>,
    lpm_root: &lpm_common::LpmRoot,
    allow_cold_empty_tarball_replay: bool,
) -> Result<InstallCompletion, LpmError> {
    let start = Instant::now();
    let install_accounting = ManagedInstallAccounting;
    struct PostFetchManifestGuard<'b> {
        staged: Option<&'b manifest::StagedManifest>,
        rebased_original: Option<&'b std::sync::Mutex<Option<Vec<u8>>>>,
        written: Option<manifest::PreFetchWrittenManifest>,
    }
    impl PostFetchManifestGuard<'_> {
        fn take(&mut self) -> Option<manifest::PreFetchWrittenManifest> {
            self.written.take()
        }
    }
    impl Drop for PostFetchManifestGuard<'_> {
        fn drop(&mut self) {
            if let (Some(staged), Some(pre_fetch)) = (self.staged, self.written.take()) {
                manifest::reconcile_post_fetch_concurrent_manifest_edit_on_failure(
                    staged,
                    &pre_fetch,
                    |bytes| {
                        if let Some(slot) = self.rebased_original {
                            *slot
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                Some(bytes.to_vec());
                        }
                    },
                );
            }
        }
    }
    let inherited_pre_fetch_written = manifest_finalizer
        .as_mut()
        .and_then(|f| f.pre_fetch_written.take());
    let mut pre_fetch_written_manifest = PostFetchManifestGuard {
        staged: manifest_finalizer.as_ref().map(|f| f.staged),
        rebased_original: manifest_finalizer.as_ref().and_then(|f| f.rebased_original),
        written: inherited_pre_fetch_written,
    };
    let has_unpublished_staged_manifest = manifest_finalizer.as_ref().is_some_and(|finalizer| {
        finalizer.staged.has_unpublished_changes()
            && !finalizer
                .finalized
                .load(std::sync::atomic::Ordering::Acquire)
    });
    let staged_declared_names: Vec<String> = if has_unpublished_staged_manifest {
        manifest_finalizer
            .as_ref()
            .map(|finalizer| {
                finalizer
                    .staged
                    .entries
                    .iter()
                    .map(|entry| entry.name.clone())
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let InstallSetupContext {
        timing_detail_mode,
        emit_timing,
        global_config,
        object_integrity_policy,
        verify_registry_signatures,
        registry_signature_timings,
        provenance_timings,
        npm_firewall_lookup_mode,
        npm_firewall_policy_profile,
        npm_firewall_bypass,
        npm_firewall_chunk_size,
        policy_extension_configs,
        force_security_floor,
        pkg_json_path,
        lockfile_path,
        frozen_lockfile_active,
        mut pkg,
        npm_firewall_mode,
        socket_firewall,
        effective_min_age_secs,
        resolver_min_age_secs,
        release_age_policy,
        release_age_strict,
        release_age_checks_locked_versions,
        release_age_managed_cooldown_active,
        release_age_allow_unverifiable_registries,
        release_age_setting,
        effective_posture,
        resolver_trust_policy,
        trust_policy_exclude,
        trust_policy_ignore_after_secs,
        block_exotic_subdeps,
        minimum_release_age_exclude,
        resolution_mode,
        auto_install_peers,
        strict_peer_dependencies,
        pubgrub_opt_out,
        configured_linker_mode,
        package_import_method,
        peer_conflict_auto_isolation_allowed,
        auto_isolated_peer_conflicts,
        linker_mode,
        store_version,
        mut manifest_deps,
        mut root_optional_dependency_names,
        mut production_dependency_names,
        strict_deps_imports,
    } = strict_deps::with_staged_declared_deps(&staged_declared_names, || {
        prepare_install_setup_context(InstallSetupInput {
            project_dir,
            policy_project_dir,
            firewall_bypass_root: expectations.firewall_bypass_root.as_deref(),
            json_output,
            frozen_lockfile,
            allow_new,
            strict_peer_dependencies_override,
            linker_override,
            min_release_age_override,
            min_release_age_exclude,
            resolution_mode_override,
            timing,
            extra_declared_deps: &expectations.extra_declared_deps,
            emit_notices: true,
            trusted_dependencies_override: expectations.trusted_dependencies_override.as_ref(),
        })
    })?;
    if let Some(finalizer) = manifest_finalizer.as_ref()
        && has_unpublished_staged_manifest
    {
        finalizer.staged.overlay_staged_package(&mut pkg)?;
        manifest_deps = manifest::manifest_install_deps(&pkg);
        manifest::normalize_jsr_manifest_deps(&mut manifest_deps)?;
        root_optional_dependency_names = pkg.optional_dependencies.keys().cloned().collect();
        production_dependency_names = pkg
            .dependencies
            .keys()
            .chain(pkg.optional_dependencies.keys())
            .chain(pkg.peer_dependencies.keys().filter(|name| {
                !pkg.dev_dependencies.contains_key(*name)
                    && !pkg
                        .peer_dependencies_meta
                        .get(*name)
                        .is_some_and(|meta| meta.optional)
            }))
            .cloned()
            .collect();
        reject_remote_tarball_url_deps_with_policy_extensions(
            &policy_extension_configs,
            &manifest_deps,
        )?;
    }
    if frozen_lockfile_active {
        workspace_lockfile::mark_active_install_frozen();
    }
    if !workspace::in_recursive_install() {
        if !workspace_lockfile::active() {
            report_capture::clear_pending_structured_warnings();
        }
        maybe_warn_node_env_production_ignored(
            omit_policy,
            !pkg.dev_dependencies.is_empty(),
            json_output,
        );
        maybe_warn_cli_registry_lpm_only(json_output);
    }
    let caller_policy_package = if policy_project_dir != project_dir
        && policy_project_dir.join("package.json").is_file()
    {
        Some(
            lpm_workspace::read_package_json(&policy_project_dir.join("package.json")).map_err(
                |error| LpmError::PackageJson(format!("failed to read caller policy: {error}")),
            )?,
        )
    } else {
        None
    };
    let policy_package = caller_policy_package.as_ref().unwrap_or(&pkg);
    // A refresh replays the install with the policies its record holds.
    let refresh_replay = replay::refresh_replay();
    let object_integrity_policy = refresh_replay
        .as_ref()
        .map_or(object_integrity_policy, |replay| {
            replay.planned.object_integrity_policy
        });
    let security_analysis_policy = if let Some(replay) = refresh_replay.as_ref() {
        replay.planned.security_analysis_policy
    } else if crate::source_analysis_config::resolve_install_time_source_analysis(
        &global_config,
        policy_project_dir,
        json_output,
    )? {
        lpm_store::SecurityAnalysisPolicy::Enabled
    } else {
        lpm_store::SecurityAnalysisPolicy::Disabled
    };
    let fetch_lpm_security_insights =
        crate::lpm_insights_config::read_fetch_lpm_security_insights(&global_config)?;
    let requested_v2_mode = store_version.uses_virtual_store();
    let no_skills = !lpm_skills_preference.resolve(&global_config)?;
    let restore_managed_skills = !offline
        && lpm_skills_preference != crate::lpm_skills_config::LpmSkillsPreference::Disabled;
    let mut slow_package_timings = SlowPackageTimings::default();
    let mut wf_tail_audit_after_install_ms = 0u128;

    let before_cutoff_nanos = crate::before_config::resolve_effective_before_cutoff_nanos(
        expectations.before_cutoff_nanos,
    )?;
    let release_age_policy_key = crate::install_state::release_age_freshness_key(
        effective_min_age_secs,
        release_age_checks_locked_versions,
        &minimum_release_age_exclude,
        &release_age_allow_unverifiable_registries,
        allow_new,
        resolution_mode,
        before_cutoff_nanos,
    );
    let security_verification_freshness =
        crate::install_state::build_security_verification_freshness(
            &effective_posture,
            &global_config,
            verify_registry_signatures,
            resolver_trust_policy,
            trust_policy_ignore_after_secs,
            &trust_policy_exclude,
            false,
        )?;
    let recorded_security_verification_key_owned =
        if crate::install_state::security_verification_proof_withheld_for_exceptions(
            &effective_posture,
            &verify_policy,
            &drift_ignore_policy,
        ) {
            crate::install_state::security_verification_withheld_key(
                &security_verification_freshness.key,
            )
        } else {
            security_verification_freshness.key.clone()
        };
    let recorded_security_verification_key = recorded_security_verification_key_owned.as_str();
    let bypass_lockfile_reuse = expectations
        .dedupe_options
        .as_ref()
        .is_some_and(|opts| opts.bypass_lockfile_reuse);
    let reuse_fresh_lockfile = expectations
        .dedupe_options
        .as_ref()
        .is_some_and(|opts| opts.reuse_fresh_lockfile);
    let output_mode = expectations
        .dedupe_options
        .as_ref()
        .map_or(InstallOutputMode::Full, |opts| opts.output_mode);
    let skip_node_modules_mutation = output_mode != InstallOutputMode::Full;
    let InstallFreshnessResult {
        setup_install_state_ms: wf_setup_install_state_ms,
        cleanup_catalogs_in_pipeline,
        completed: freshness_completion,
        direct_versions: freshness_direct_versions,
    } = run_install_freshness_phase(InstallFreshnessInput {
        client,
        lpm_root,
        project_dir,
        pkg_json_path: &pkg_json_path,
        lockfile_path: &lockfile_path,
        package: &pkg,
        auto_install_peers,
        resolution_mode,
        manifest_deps: &manifest_deps,
        root_optional_dependency_names: &root_optional_dependency_names,
        production_dependency_names: &production_dependency_names,
        policy_extension_configs: &policy_extension_configs,
        force: force
            || bypass_lockfile_reuse
            || skip_node_modules_mutation
            || has_unpublished_staged_manifest,
        offline,
        frozen_lockfile: frozen_lockfile_active,
        no_skills,
        restore_managed_skills,
        omit_policy,
        strict_integrity,
        strict_peer_dependencies,
        block_exotic_subdeps,
        linker_mode,
        object_integrity_policy,
        security_analysis_policy,
        dependency_engine_policy: dependency_engine_policy.as_ref(),
        release_age_policy_key: release_age_policy_key.as_deref(),
        security_verification_freshness: &security_verification_freshness,
        store_version,
        compatibility_bin_names,
        requested_add_count,
        script_policy_override,
        auto_build,
        audit_after_install,
        global_config: &global_config,
        json_output,
        emit_timing,
        timing_detail_mode,
        force_security_floor,
        target_set,
        emit_install_report,
        install_accounting,
        start,
    })
    .await?;
    if let Some(completion) = freshness_completion {
        if let Some(out) = direct_versions_out {
            out.extend(freshness_direct_versions);
        }
        return Ok(completion);
    }
    if !skip_node_modules_mutation {
        workspace_project_state::enter(project_dir).map_err(|error| {
            LpmError::Io(std::io::Error::other(format!(
                "failed to begin workspace project-state transaction for {}: {error}",
                project_dir.display()
            )))
        })?;
    }

    let pkg_name = pkg.name.as_deref().unwrap_or("(unnamed)");
    // The persistent `› Resolving …` phase line is emitted below after
    // the route table is built so it can name the actual registry hosts
    // (e.g. `lpm.dev`, `npmjs.org`) the resolver will hit. The previously
    // `Installing dependencies for X` line was redundant with that.

    // + hoisted-symmetry — legacy linker-state migration.
    // Detects upgrade-in-place users (binary upgraded but
    // `node_modules/` not wiped) and wipes any legacy state subtrees
    // — the pre-61.1 isolated wrapper root at `node_modules/.lpm/`
    // and/or the pre-symmetry hoisted state at
    // `node_modules/.lpm-metadata.json` + `node_modules/.lpm/nested/`
    // — so the rest of the install pipeline rebuilds at the new
    // `<project>/.lpm/{wrappers,hoisted}/` locations. The fast-lane
    // gate in `install_state::needs_layout_migration` already forced
    // a real install when either migration is owed; here we just
    // clear the old state. Idempotent — calling on a project without
    // legacy state is a no-op.
    let defer_project_linker_layout_maintenance =
        workspace_resolution::active() || skip_node_modules_mutation;
    if !defer_project_linker_layout_maintenance {
        maintain_project_linker_layout(project_dir, json_output);
    }

    // Surface silent additions to `trustedDependencies`
    // BEFORE the install pipeline does any work.
    // A "bump dep" PR that quietly grew the trust list would otherwise
    // slip past review; this diff is the local safety net.
    // Emission is suppressed in --json mode (no stable JSON
    // schema for this surface yet — callers will learn the additions
    // via `lpm trust diff` once that lands in chunk C).
    if !json_output {
        let empty_trusted = lpm_workspace::TrustedDependencies::Legacy(Vec::new());
        let effective_trusted = expectations
            .trusted_dependencies_override
            .as_ref()
            .unwrap_or_else(|| {
                policy_package
                    .lpm
                    .as_ref()
                    .map_or(&empty_trusted, |l| &l.trusted_dependencies)
            });
        let current_snapshot =
            crate::trust_snapshot::TrustSnapshot::capture_current(effective_trusted);
        let previous_snapshot = crate::trust_snapshot::read_snapshot(project_dir);
        let additions = current_snapshot.diff_additions(previous_snapshot.as_ref());
        if let Some(notice) = crate::trust_snapshot::format_new_bindings_notice(&additions) {
            let lines: Vec<&str> = notice.lines().collect();
            install_ui::phase_untrusted_lines(&lines);
        }
    }

    // — shared gate counters. Populated by the lockfile
    // fast path (Change 1) when a stored URL fails the scheme/shape/
    // origin gate, and (in follow-up commits) by the stale-URL retry
    // path. Surfaced on `timing.fetch_breakdown.tarball_url_gate`.
    let gate_stats = Arc::new(GateStats::default());

    let mut deps = manifest_deps.clone();
    validate_workspace_self_dependencies(&pkg, &mut deps)?;

    let declared_deps = {
        let mut declared = deps.clone();
        for (name, range) in &pkg.dev_dependencies {
            declared
                .entry(name.clone())
                .or_insert_with(|| range.clone());
        }
        for (name, range) in &pkg.optional_dependencies {
            declared
                .entry(name.clone())
                .or_insert_with(|| range.clone());
        }
        for (name, range) in &pkg.peer_dependencies {
            declared
                .entry(name.clone())
                .or_insert_with(|| range.clone());
        }
        if pkg.engines.contains_key("vscode") {
            declared
                .entry("vscode".to_string())
                .or_insert_with(|| "*".to_string());
        }
        if let Some(self_name) = pkg.name.as_ref() {
            declared
                .entry(self_name.clone())
                .or_insert_with(|| pkg.version.clone().unwrap_or_else(|| "*".to_string()));
        }
        declared
    };

    let WorkspaceInstallContext {
        workspace,
        mut workspace_member_deps,
        direct_workspace_member_deps,
        member_copy_folders,
        mut own_workspace_peers,
        all_workspace_members: workspace_member_index,
        mut catalog_resolutions,
    } = prepare_workspace_install_context(
        project_dir,
        &pkg,
        &mut deps,
        requested_v2_mode,
        omit_policy,
        json_output,
    )?;
    workspace::distrust_clone_guards_if_links_may_be_edited(
        [project_dir, policy_project_dir],
        workspace.as_deref(),
        no_sandbox,
        &global_config,
    );
    let _member_copy_registration =
        workspace::MemberCopyRegistration::register(project_dir, &member_copy_folders);
    let member_copies =
        ExpectedMemberCopies::new(&direct_workspace_member_deps, member_copy_folders);
    let all_workspace_members = workspace_member_index.members();
    for member in workspace_member_deps
        .iter()
        .filter(|member| !member.optional)
    {
        root_optional_dependency_names.remove(&member.link_name);
    }
    let required_member_sources: HashSet<String> = direct_workspace_member_deps
        .iter()
        .filter(|member| !root_optional_dependency_names.contains(&member.link_name))
        .map(|member| workspace::workspace_member_source(project_dir, member.resolution_dir()))
        .collect();
    if omit_policy.optional {
        own_workspace_peers.links.retain(|peer| !peer.optional);
    }
    enforce_required_workspace_member_engines(
        &mut own_workspace_peers.links,
        dependency_engine_policy.as_ref(),
    )?;
    own_workspace_peers.report_warnings(json_output);
    reject_remote_tarball_url_deps_with_policy_extensions(&policy_extension_configs, &deps)?;

    let direct_dependency_snapshot = deps.clone();
    let own_required_registry_peers = collect_own_required_registry_peers(
        &pkg,
        &deps,
        &own_workspace_peers,
        workspace.as_deref(),
    );
    let minimum_release_age_exclude: std::collections::HashSet<_> =
        crate::release_age_config::parse_release_age_exclusions(
            "resolved minimum-release-age exclusions",
            &minimum_release_age_exclude,
        )?
        .into_iter()
        .collect();

    let has_dollar_override = |p: &lpm_workspace::PackageJson| {
        p.lpm
            .as_ref()
            .is_some_and(|lpm| lpm.overrides.values().any(|v| v.trim().starts_with('$')))
            || p.overrides.values().any(|v| v.trim().starts_with('$'))
            || p.resolutions.values().any(|v| v.trim().starts_with('$'))
            || p.pnpm_overrides_map()
                .values()
                .any(|v| v.trim().starts_with('$'))
    };
    let workspace_root_for_overrides: Option<std::borrow::Cow<'_, lpm_workspace::PackageJson>> =
        workspace.as_deref().map(|ws| {
            if ws.root == project_dir
                && (has_dollar_override(&pkg) || has_dollar_override(&ws.root_package))
            {
                let mut root_pkg = ws.root_package.clone();
                root_pkg.dependencies = pkg.dependencies.clone();
                root_pkg.dev_dependencies = pkg.dev_dependencies.clone();
                root_pkg.optional_dependencies = pkg.optional_dependencies.clone();
                root_pkg.peer_dependencies = pkg.peer_dependencies.clone();
                std::borrow::Cow::Owned(root_pkg)
            } else {
                std::borrow::Cow::Borrowed(&ws.root_package)
            }
        });
    let OverrideResolutionState {
        lpm_overrides,
        overrides,
        resolutions,
        pnpm_overrides,
        override_catalogs,
        mut override_catalog_resolutions,
        mut dependency_catalog_resolution_count,
        mut override_set,
        package_extensions,
        local_override_targets,
        unsupported_warnings: override_resolution_warnings,
    } = lockfile::prepare_override_resolution_state_with_warnings(
        OverrideResolutionInput {
            package: &pkg,
            workspace_root: workspace_root_for_overrides.as_deref(),
            workspace: workspace.as_deref(),
            project_dir: Some(project_dir),
            catalog_resolutions: &mut catalog_resolutions,
        },
        !json_output && !expectations.suppress_phantom_warning,
    )?;

    // Manifest-side compatibility warnings (pnpm overrides / patches
    // / peer rules drift, ignored other-PM `engines.*` keys) fire from
    // dependency-engine policy preflight, which runs before this point
    // in install / rebuild / add. The shared
    // source of truth is `PackageJson::manifest_compat_issues` in
    // `lpm-workspace`. Automation pipelines pull the same signals
    // from `lpm doctor --json`, where every issue lands as a
    // `Check::warn` with a stable code.

    let is_add_invocation = requested_add_count.is_some();
    let InstallRoutingContext {
        route_table,
        eager_origins,
        setup_route_table_ms: wf_setup_route_table_ms,
    } = prepare_install_routing_context(
        project_dir,
        &deps,
        client,
        pkg_name,
        is_add_invocation,
        json_output,
        preloaded_route_table,
    )?;

    // `linker_mode` was resolved above — before `check_install_state` —
    // so it covers both validation (fail-loud on invalid values) and
    // freshness (post-install env/config flips invalidate the cache).
    // No re-resolution here.

    let LockfileValidationState {
        current_patches,
        allow_unused_patches,
        current_patch_fingerprint,
        mut current_lockfile_patches,
        mut current_importer_snapshot,
        prior_verified_provenance,
        workspace_root_provider_state_changed,
        importer_snapshot_changed,
        overrides_match_lockfile,
        changed_override_set,
        loaded_lockfile: validated_lockfile,
    } = validate_install_lockfile_state(LockfileValidationInput {
        project_dir,
        lockfile_path: &lockfile_path,
        package: &pkg,
        workspace_root_package: workspace_root_for_overrides.as_deref(),
        workspace_root_dir: workspace.as_deref().map(|ws| ws.root.as_path()),
        lpm_overrides: &lpm_overrides,
        overrides: overrides.as_ref(),
        resolutions: resolutions.as_ref(),
        pnpm_overrides: pnpm_overrides.as_ref(),
        catalogs: override_catalogs,
        package_extensions_fingerprint: package_extensions.fingerprint(),
        resolution_mode: crate::resolution_mode_config::lockfile_resolution_mode(resolution_mode),
        auto_install_peers,
        frozen_lockfile_active,
        offline,
        force,
        json_output,
    })?;

    if (force || !omit_policy.is_default()) && !skip_node_modules_mutation {
        lpm_common::try_remove_project_state_file_nofollow(project_dir, "install-hash")
            .map_err(LpmError::Io)?;
        if let Some(ws) = workspace.as_deref() {
            sync_noop::remove_workspace_sync_noop_state_checked(&ws.root)?;
        } else if let Ok(Some(ws_root)) =
            crate::workspace_discovery_cache::find_workspace_root(project_dir)
        {
            sync_noop::remove_workspace_sync_noop_state_checked(&ws_root)?;
        }
    } else if !workspace::in_recursive_install() && !skip_node_modules_mutation {
        // A non-recursive install inside a workspace mutates one importer's
        // ownership manifest without rewriting the workspace-wide sync-noop
        // snapshot; clear that snapshot so read-only freshness checks fall
        // through to per-importer content hashes.
        if let Some(ws) = workspace.as_deref() {
            sync_noop::remove_workspace_sync_noop_state_checked(&ws.root)?;
        } else if let Ok(Some(ws_root)) =
            crate::workspace_discovery_cache::find_workspace_root(project_dir)
        {
            sync_noop::remove_workspace_sync_noop_state_checked(&ws_root)?;
        }
    }

    if deps.is_empty()
        && own_required_registry_peers.is_empty()
        && workspace_member_deps.is_empty()
        && direct_workspace_member_deps.is_empty()
    {
        let mut empty_unused_patches = Vec::new();
        let prior_patch_state = patch_state::read_state(project_dir);
        if !current_patches.is_empty() {
            let patch_ctx = workspace_lockfile::PatchBaseContext::for_project(project_dir);
            let mut sorted_keys: Vec<&String> = current_patches.keys().collect();
            sorted_keys.sort();
            let mut verified_sha256: HashMap<(std::path::PathBuf, &str), String> = HashMap::new();
            for key in &sorted_keys {
                let entry = &current_patches[*key];
                let deferred = patch_ctx.is_deferred(key);
                let allowed_selector = expectations
                    .allow_unused_patch_selectors
                    .contains(key.as_str());
                if !deferred && !allow_unused_patches && !allowed_selector {
                    return Err(LpmError::NotFound(format!(
                        "{key} declared in lpm.patchedDependencies but this project has no dependencies — remove the stale registration with `lpm patch-remove {key}`"
                    )));
                }
                let base_dir = patch_ctx.patch_base_dir(key);
                let cache_key = (base_dir.to_path_buf(), entry.path.as_str());
                let actual_sha256 = match verified_sha256.get(&cache_key) {
                    Some(sha256) => sha256.as_str(),
                    None => {
                        let computed =
                            crate::patch_fs::patch_artifact_sha256(base_dir, &entry.path)?;
                        verified_sha256.insert(cache_key.clone(), computed);
                        verified_sha256[&cache_key].as_str()
                    }
                };
                if let Some(record) = current_lockfile_patches.get(*key)
                    && actual_sha256 != record.sha256
                {
                    return Err(LpmError::Patch(format!(
                        "patch file `{}` for {key} changed on disk (expected sha256 {}, got {})",
                        entry.path, record.sha256, actual_sha256
                    )));
                }
                if !deferred {
                    empty_unused_patches.push((*key).clone());
                    if !allowed_selector && !json_output {
                        output::warn(&format!(
                            "unused patch `{key}` declared in lpm.patchedDependencies did not match any installed package (allowed by allowUnusedPatches)"
                        ));
                    }
                }
            }
            if !frozen_lockfile_active && !offline {
                for record in current_lockfile_patches.values_mut() {
                    if record.original_integrity.is_none() {
                        record.applied.clear();
                    }
                }
            }
        }
        if !skip_node_modules_mutation {
            persist_patch_state(project_dir, &current_patches, &prior_patch_state, &[]);
        }
        workspace_resolution::publish_root_peer_providers_for_empty_install(
            project_dir,
            omit_policy,
        );
        workspace_resolution::enter_commit();
        if skip_node_modules_mutation {
            if !offline || workspace_lockfile::active() {
                let mut empty_lockfile = lpm_lockfile::Lockfile::default();
                empty_lockfile
                    .importers
                    .insert(".".to_string(), current_importer_snapshot.clone());
                empty_lockfile.metadata.scoped_peers =
                    empty_lockfile.has_peer_or_local_directory_state();
                if workspace_lockfile::active() || output_mode == InstallOutputMode::LockfileOnly {
                    let wrote = lockfile::persist_lockfile_without_linking(
                        &empty_lockfile,
                        &lockfile_path,
                    )?;
                    if wrote
                        && !workspace_lockfile::active()
                        && let Some(opts) = expectations.dedupe_options.as_ref()
                    {
                        opts.updated_lockfile
                            .store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                }
                if !workspace_lockfile::active()
                    && let Some(slot) = expectations
                        .dedupe_options
                        .as_ref()
                        .and_then(|opts| opts.captured_lockfile.as_ref())
                {
                    *slot
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some(Arc::new(empty_lockfile));
                }
            }
            return Ok(InstallCompletion::confirmed());
        }
        if defer_project_linker_layout_maintenance {
            maintain_project_linker_layout(project_dir, json_output);
        }
        let mut warnings = install_project_skills(ProjectSkills {
            client,
            project_dir,
            dependencies: &[],
            direct: &Default::default(),
            package_skills: !offline && !no_skills,
            managed_skills: restore_managed_skills,
            json_output,
        })
        .await;
        if json_output {
            warnings.extend(override_resolution_warnings);
        }
        let wrote_empty_lockfile =
            run_empty_dependency_install_phase(EmptyDependencyInstallInput {
                project_dir,
                lpm_root,
                store_version,
                policy_extension_configs: &policy_extension_configs,
                cleanup_catalogs_in_pipeline,
                json_output,
                start,
                timing_detail_mode,
                setup_install_state_ms: wf_setup_install_state_ms,
                setup_route_table_ms: wf_setup_route_table_ms,
                emit_timing,
                target_set,
                emit_install_report,
                force_security_floor,
                override_set: &override_set,
                linker_mode,
                object_integrity_policy,
                security_analysis_policy,
                dependency_engine_policy: dependency_engine_policy.as_ref(),
                current_importer_snapshot: &current_importer_snapshot,
                current_lockfile_patches: &current_lockfile_patches,
                unused_patches: &empty_unused_patches,
                warnings: &warnings,
                project_name: pkg.name.as_deref(),
                own_workspace_peers: &own_workspace_peers,
                omit_policy,
                release_age_policy_key: release_age_policy_key.as_deref(),
                security_verification_key: Some(recorded_security_verification_key),
                resolution_mode,
            })
            .await?;
        if let Some(opts) = expectations.dedupe_options.as_ref() {
            opts.linked_node_modules
                .store(true, std::sync::atomic::Ordering::Relaxed);
            if wrote_empty_lockfile && !workspace_lockfile::active() {
                opts.updated_lockfile
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }
            if !workspace_lockfile::active()
                && let Some(slot) = opts.captured_lockfile.as_ref()
            {
                let mut empty_lockfile = lpm_lockfile::Lockfile::default();
                empty_lockfile
                    .importers
                    .insert(".".to_string(), current_importer_snapshot.clone());
                empty_lockfile.patches = current_lockfile_patches.clone();
                empty_lockfile.metadata.scoped_peers =
                    empty_lockfile.has_peer_or_local_directory_state();
                *slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some(Arc::new(empty_lockfile));
            }
        }
        return Ok(InstallCompletion::confirmed());
    }

    let LockfileDriftState {
        prior_overrides_state,
        override_drift,
        prior_patch_state,
        pre_install_direct_versions,
    } = prepare_lockfile_drift_state(LockfileDriftInput {
        project_dir,
        lockfile_path: &lockfile_path,
        pkg: &pkg,
        override_set: &override_set,
        overrides_match_lockfile,
    });

    let arc_client = Arc::new(configure_install_client_for_routing(
        client,
        &route_table,
        &eager_origins,
        json_output,
    )?);
    let client = arc_client.as_ref();

    let v2_workspace_root_pre_resolve = if requested_v2_mode {
        pre_resolve_v2_direct_workspace_member_deps(
            project_dir,
            &mut deps,
            &direct_workspace_member_deps,
            all_workspace_members,
            &root_optional_dependency_names,
            json_output,
            auto_install_peers,
            block_exotic_subdeps,
        )?
    } else {
        V2WorkspaceRootPreResolveResult {
            optional_registry_roots: root_optional_dependency_names.clone(),
            ..V2WorkspaceRootPreResolveResult::default()
        }
    };
    let promoted_workspace_registry_roots: HashSet<String> = if requested_v2_mode {
        deps.keys()
            .filter(|name| !direct_dependency_snapshot.contains_key(name.as_str()))
            .cloned()
            .collect()
    } else {
        HashSet::new()
    };

    let resolver_excludes = minimum_release_age_exclude.iter().cloned();
    let release_age_reference_unix = workspace_resolution::release_age_reference_unix();
    let resolver_policy = if release_age_policy.is_strict() {
        match release_age_reference_unix {
            Some(now_unix) => lpm_resolver::ResolverPolicy::new_with_release_age_excludes_at_unix(
                resolver_min_age_secs,
                resolver_trust_policy,
                resolver_excludes,
                now_unix,
            ),
            None => lpm_resolver::ResolverPolicy::new_with_release_age_excludes(
                resolver_min_age_secs,
                resolver_trust_policy,
                resolver_excludes,
            ),
        }
    } else {
        let direct_canonicals = direct_release_age_canonicals(&direct_dependency_snapshot);
        match release_age_reference_unix {
            Some(now_unix) => {
                lpm_resolver::ResolverPolicy::new_with_release_age_excludes_and_packages_at_unix(
                    resolver_min_age_secs,
                    resolver_trust_policy,
                    resolver_excludes,
                    direct_canonicals,
                    now_unix,
                )
            }
            None => lpm_resolver::ResolverPolicy::new_with_release_age_excludes_and_packages(
                resolver_min_age_secs,
                resolver_trust_policy,
                resolver_excludes,
                direct_canonicals,
            ),
        }
    }
    .with_release_age_strict(release_age_strict)
    .with_trust_policy_excludes(trust_policy_exclude)
    .with_trust_policy_ignore_after_secs(trust_policy_ignore_after_secs, release_age_reference_unix)
    .with_block_exotic_subdeps(block_exotic_subdeps)
    .with_skip_incompatible_platform(force && !frozen_lockfile_active)
    .with_package_extensions(Arc::clone(&package_extensions))
    .with_resolution_mode(resolution_mode)
    .with_before_cutoff_nanos(before_cutoff_nanos);
    let mut resolver_policy = if let Some(preferred_versions) = expectations
        .dedupe_options
        .as_ref()
        .and_then(|opts| opts.preferred_versions.as_ref())
    {
        apply_preferred_versions_with_patches(resolver_policy, preferred_versions, &current_patches)
    } else {
        resolver_policy
    };

    if offline {
        return run_offline_install_phase(OfflineInstallInput {
            client,
            project_dir,
            deps: &deps,
            lockfile_deps: &direct_dependency_snapshot,
            pkg: &pkg,
            lockfile_path: &lockfile_path,
            catalog_resolutions: lockfile::CatalogResolutions::new(
                &catalog_resolutions,
                dependency_catalog_resolution_count,
            ),
            gate_stats: &gate_stats,
            override_set: &override_set,
            package_extensions: &package_extensions,
            override_drift: &override_drift,
            current_patches: &current_patches,
            current_lockfile_patches: &current_lockfile_patches,
            allow_unused_patches,
            auto_install_peers,
            strict_peer_dependencies,
            block_exotic_subdeps,
            all_workspace_members,
            omit_policy,
            root_optional_dependency_names: &root_optional_dependency_names,
            production_dependency_names: &production_dependency_names,
            required_member_sources: &required_member_sources,
            store_version,
            object_integrity_policy,
            security_analysis_policy,
            lpm_root,
            json_output,
            verify_registry_signatures,
            registry_signature_timings: registry_signature_timings.clone(),
            arc_client: &arc_client,
            route_table: &route_table,
            npm_firewall_mode,
            npm_firewall_lookup_mode,
            npm_firewall_policy_profile,
            socket_firewall: socket_firewall.clone(),
            npm_firewall_bypass: &npm_firewall_bypass,
            policy_extension_configs: &policy_extension_configs,
            workspace_member_deps: &mut workspace_member_deps,
            own_workspace_peers: &own_workspace_peers,
            v2_workspace_root_pre_resolve: &v2_workspace_root_pre_resolve,
            member_copies: &member_copies,
            start,
            linker_mode,
            force,
            script_policy_override,
            auto_build,
            no_sandbox,
            strict_sandbox,
            emit_timing,
            global_config: &global_config,
            strict_integrity,
            compatibility_bin_names,
            dependency_engine_policy: dependency_engine_policy.as_ref(),
            emit_install_report,
            current_importer_snapshot: &current_importer_snapshot,
            resolution_mode,
            firewall_bypass_report: expectations.firewall_bypass_report.as_deref(),
            before_cutoff_nanos,
            skip_node_modules_mutation: expectations
                .dedupe_options
                .as_ref()
                .is_some_and(|opts| opts.output_mode != InstallOutputMode::Full),
            resolver_policy: &resolver_policy,
            security_verification_key: Some(recorded_security_verification_key),
        })
        .await
        // An offline install sends no Pool report.
        .map(|()| InstallCompletion::confirmed());
    }

    let mut lockfile_result =
        lockfile::select_lockfile_install_plan_deferring_frozen_before(LockfileSelectionInput {
            lockfile_path: &lockfile_path,
            deps: &direct_dependency_snapshot,
            optional_root_names: &root_optional_dependency_names,
            catalog_resolutions: lockfile::CatalogResolutions::new(
                &catalog_resolutions,
                dependency_catalog_resolution_count,
            ),
            workspace: workspace.as_deref(),
            route_table: &route_table,
            client,
            gate_stats: &gate_stats,
            frozen_lockfile_active,
            force: (force && !reuse_fresh_lockfile)
                || bypass_lockfile_reuse
                || root_versions::active(project_dir),
            overrides_changed: override_drift.changed(),
            workspace_root_provider_state_changed,
            importer_snapshot_changed,
            required_member_sources: &required_member_sources,
            linked_member_dirs: &|| workspace::project_linked_member_dirs(project_dir),
            member_copies: &member_copies,
            members_copies_reach: requested_v2_mode.then_some(all_workspace_members),
            is_add_invocation,
            overrides: Some(&override_set),
            auto_install_peers,
            allow_cold_empty_tarball_replay,
            lpm_root,
            store_version,
            block_exotic_subdeps,
            before_cutoff_nanos,
            workspace_members: all_workspace_members,
            json_output,
        })?;
    if frozen_lockfile_active
        && before_cutoff_nanos.is_some()
        && let Some(candidate) = lockfile_result.as_mut()
    {
        lockfile::hydrate_and_enforce_before_cutoff(
            &mut candidate.packages,
            client,
            &route_table,
            before_cutoff_nanos,
        )
        .await?;
    }
    let _withheld_record = lockfile_result
        .as_ref()
        .filter(|fast| !fast.linked_member_copies.is_empty())
        .map(|fast| {
            workspace::report_linked_member_copies(&fast.linked_member_copies, json_output);
            workspace::WithheldInstallRecord::new(project_dir)
        });
    if let Some(fast) = lockfile_result.as_ref()
        && requested_v2_mode
    {
        warn_missing_link_folders(
            &missing_link_folders(&fast.packages, project_dir),
            json_output,
        );
    }
    // The fetch semaphore is hoisted out of the fetch loop so the optional
    // speculative dispatcher can share the download pool with the
    // post-resolve real-fetch loop. Without sharing, a
    // spec dispatcher racing alongside the later real loop would
    // saturate the network for no wall-clock win. One pool,
    // used first by speculation, then drained by real fetch.
    let workspace_materialization = workspace_materialization::current();
    let (fetch_semaphore, download_concurrency) = workspace_materialization.as_ref().map_or_else(
        || {
            let download_concurrency = max_concurrent_downloads();
            (
                Arc::new(Semaphore::new(download_concurrency)),
                download_concurrency,
            )
        },
        |coordinator| {
            (
                coordinator.fetch_semaphore(),
                coordinator.download_concurrency(),
            )
        },
    );
    let v2_streaming_lane = workspace_materialization.as_ref().map_or_else(
        || Arc::new(V2StreamingLane::default()),
        |coordinator| coordinator.v2_streaming_lane(),
    );
    let fetch_extract_limiter = workspace_materialization.as_ref().map_or_else(
        || configured_fetch_extract_limiter(requested_v2_mode),
        |coordinator| coordinator.fetch_extract_limiter(requested_v2_mode),
    );
    // `LPM_STREAM_FETCH=0` falls back to the temp-file spool path for both
    // early overlap fetches and the post-resolve fetch loop.
    let streaming_fetch = std::env::var("LPM_STREAM_FETCH").map_or(true, |v| v != "0");
    // Hoist the `PackageStore` so the speculative dispatcher can write
    // tarballs into the real store during the resolve phase. Post-resolve,
    // the fetch loop rebinds to the same handle (cheap Arc-style clone
    // underneath).
    let store =
        PackageStore::from_root_with_security_analysis_policy(lpm_root, security_analysis_policy);
    // `lpm_root` stays in function scope so post-install helpers can reach
    // the virtual stores via `find_installed_package_baseline`. Those helpers
    // need the actual install root to find scripted packages for
    // auto-build and build-hint decisions.
    // The store-version flag was resolved once during install setup.
    // The v2 handle is constructed eagerly when that selection is
    // active, then wrapped in `Arc` so per-package spawn tasks can
    // capture a cheap clone alongside the v1 `store_ref`. Holding
    // it as `Option<Arc<…>>` keeps the v1 rollback path
    // allocation-free.
    let store_v2_handle: Option<std::sync::Arc<lpm_store::v2::Store>> =
        if store_version.uses_virtual_store() {
            Some(
                if let Some(coordinator) = workspace_materialization::current() {
                    let shared = coordinator.shared_v2_store_with_import_method(
                        lpm_root,
                        store_version,
                        object_integrity_policy,
                        security_analysis_policy,
                        package_import_method,
                    );
                    if force {
                        std::sync::Arc::new(
                            shared
                                .as_ref()
                                .clone()
                                .with_warm_link_index_bypassed(true)
                                .with_force_reverify(true),
                        )
                    } else {
                        shared
                    }
                } else {
                    std::sync::Arc::new(
                        lpm_store::v2::Store::from_lpm_root_for_version_with_policies(
                            lpm_root,
                            store_version,
                            object_integrity_policy,
                            security_analysis_policy,
                        )
                        .with_package_import_method(package_import_method)
                        .with_warm_link_index_bypassed(force)
                        .with_force_reverify(force),
                    )
                },
            )
        } else {
            None
        };
    if store_v2_handle.is_some() {
        tracing::info!(store_version = %store_version, "routing object extracts to virtual store");
    }

    // Silent v1 → v2 layout migration on the first virtual-store
    // install in this project.
    //
    // Detection (design): the project is on v1 if either
    // `<project>/.lpm/wrappers/` or `<project>/.lpm/hoisted/` exists.
    // Both are wiped during migration so the v2 install can populate
    // a clean slate. The store-side `~/.lpm/store/v1/` is NOT touched
    // here — it may still serve other projects on the same machine.
    // `lpm store clean` is the blunt-wipe escape hatch.
    //
    // Migration is idempotent: re-running on partial state succeeds
    // (every `rm -rf` is a no-op on already-clean state). A crash
    // mid-migration leaves a half-wiped project; the next install
    // re-runs the same wipes and re-attempts the v2 install.
    let project_needs_virtual_store_migration =
        store_v2_handle.is_some() && needs_virtual_store_migration(project_dir);

    let experimental_resolver_requested = experimental_resolver::enabled()
        && policy_project_dir == project_dir
        && !expectations
            .locked_integrities
            .as_deref()
            .is_some_and(LockedIntegrities::is_migrated)
        && !bypass_lockfile_reuse
        && !skip_node_modules_mutation
        && !resolver_policy.has_preferred_versions()
        && resolution_mode == lpm_resolver::ResolutionMode::Highest;
    let experimental_resolver_script_policy_is_default = if experimental_resolver_requested {
        let script_policy_cfg =
            crate::script_policy_config::ScriptPolicyConfig::try_from_package_json(project_dir)?;
        let effective_policy = crate::script_policy_config::resolve_script_policy_with_security(
            project_dir,
            script_policy_override,
            &script_policy_cfg,
            json_output,
        )?;
        script_policy_cfg == crate::script_policy_config::ScriptPolicyConfig::default()
            && effective_policy == crate::script_policy_config::ScriptPolicy::Deny
    } else {
        true
    };

    if experimental_resolver_requested
        && package_extensions.is_empty()
        && !override_set.has_removals()
        && !override_set.has_parent_ranges()
        && !override_set.has_workspace_targets()
        && !override_set.has_local_targets()
        && !workspace_resolution::active()
        && !root_versions::active(project_dir)
        && experimental_resolver::should_run(
            experimental_resolver::ExperimentalResolverAdmission {
                json_output,
                frozen_lockfile_active,
                omit_policy,
                has_workspace_member_deps: !workspace_member_deps.is_empty()
                    || !direct_workspace_member_deps.is_empty(),
                has_v2_workspace_member_deps: !v2_workspace_root_pre_resolve
                    .install_pkgs
                    .is_empty()
                    || !v2_workspace_root_pre_resolve
                        .additional_workspace_links
                        .is_empty(),
                has_tarball_source_deps: experimental_resolver::has_tarball_source_deps(
                    project_dir,
                    &deps,
                ),
                verify_registry_signatures,
                strict_integrity,
                force_security_floor,
                npm_firewall_enabled: npm_firewall_mode.is_enabled(),
                socket_firewall_enabled: socket_firewall.is_on(),
                policy_extensions_enabled: !policy_extension_configs.is_empty(),
                auto_build,
                script_policy_override,
                script_policy_is_default: experimental_resolver_script_policy_is_default,
                has_trusted_dependencies: pkg
                    .lpm
                    .as_ref()
                    .is_some_and(|lpm| !lpm.trusted_dependencies.is_empty()),
                strict_release_age_replay: release_age_checks_locked_versions
                    && effective_min_age_secs > 0,
                before_cutoff_active: before_cutoff_nanos.is_some(),
                allow_new,
                is_add_invocation,
                has_direct_versions_out: direct_versions_out.is_some(),
                has_target_set: target_set.is_some(),
                audit_after_install,
                no_skills,
                no_security_summary,
                verbose,
                drift_ignore_policy_is_default: matches!(
                    &drift_ignore_policy,
                    crate::provenance_fetch::DriftIgnorePolicy::EnforceAll
                ),
                verify_policy_is_default: matches!(
                    verify_policy.enforce,
                    crate::provenance_fetch::EnforceMode::Deny
                ) && matches!(
                    &verify_policy.skip,
                    crate::provenance_fetch::SkipPolicy::None
                ),
            },
        )?
    {
        let is_update = expectations
            .dedupe_options
            .as_ref()
            .is_some_and(|opts| opts.is_update);
        if resolve::online::should_pin_unchanged_locked_git_roots(force, is_update)
            && let Some(pinned) =
                resolve::online::pin_unchanged_locked_git_roots_from_lockfile(&lockfile_path, &deps)
        {
            deps = pinned;
        }
        let NonRegistryPreResolveResult {
            install_pkgs: mut spike_pre_resolved_install_pkgs,
            source_deps: mut spike_pre_resolved_source_deps,
            additional_workspace_links,
            optional_registry_roots,
            resolved_git_sources,
            fresh_non_registry_materialized: _,
            socket_precheck: _,
        } = pre_resolve_non_registry_deps_with_optional_registry_roots(
            &arc_client,
            &store,
            store_v2_handle.as_deref(),
            project_dir,
            &mut deps,
            json_output,
            strict_integrity,
            all_workspace_members,
            &v2_workspace_root_pre_resolve.optional_registry_roots,
            &v2_workspace_root_pre_resolve.promoted_git_root_names,
            auto_install_peers,
            block_exotic_subdeps,
            None,
            &HashSet::new(),
            &TarballFirewalls {
                npm: None,
                socket: &socket_firewall,
            },
        )
        .await?;

        merge_workspace_member_links(
            &mut workspace_member_deps,
            additional_workspace_links.into_iter().chain(
                v2_workspace_root_pre_resolve
                    .additional_workspace_links
                    .iter()
                    .cloned(),
            ),
        );
        if omit_policy.optional {
            filter_optional_workspace_member_links(&mut workspace_member_deps);
        }
        enforce_required_workspace_member_engines(
            &mut workspace_member_deps,
            dependency_engine_policy.as_ref(),
        )?;
        spike_pre_resolved_install_pkgs
            .extend(v2_workspace_root_pre_resolve.install_pkgs.iter().cloned());
        for (source, deps) in &v2_workspace_root_pre_resolve.source_deps {
            spike_pre_resolved_source_deps
                .entry(source.clone())
                .or_insert_with(|| deps.clone());
        }
        bind_resolved_git_source_dependencies(
            &mut spike_pre_resolved_source_deps,
            &resolved_git_sources,
        );

        workspace_resolution::enter_commit();
        if defer_project_linker_layout_maintenance {
            maintain_project_linker_layout(project_dir, json_output);
        }
        apply_virtual_store_migration(
            project_dir,
            project_needs_virtual_store_migration,
            store_version,
            json_output,
        )?;
        workspace_lockfile::mark_active_importer_non_persisting();
        return experimental_resolver::run(
            arc_client.clone(),
            project_dir,
            &deps,
            &pkg,
            route_table.clone(),
            json_output,
            start,
            linker_mode,
            force,
            lpm_root,
            store_v2_handle.clone(),
            compatibility_bin_names,
            override_set.clone(),
            resolver_policy.clone(),
            auto_install_peers,
            !omit_policy.optional,
            &optional_registry_roots,
            &spike_pre_resolved_install_pkgs,
            &spike_pre_resolved_source_deps,
            &workspace_member_deps,
            all_workspace_members,
            &own_workspace_peers,
            lockfile::CatalogResolutions::new(
                &catalog_resolutions,
                dependency_catalog_resolution_count,
            ),
            &current_patches,
            &current_lockfile_patches,
            frozen_lockfile_active || offline,
            allow_unused_patches,
            &prior_patch_state,
            &current_patch_fingerprint,
            dependency_engine_policy.as_ref(),
            install_accounting,
            emit_install_report,
        )
        .await;
    }

    let fetch_coord: Arc<FetchCoordinator> = workspace_materialization::current()
        .map_or_else(FetchCoordinator::new_install_session, |coordinator| {
            coordinator.fetch_coordinator()
        });

    let standalone_lockfile_is_migrated = validated_lockfile.as_ref().is_some_and(|lf| {
        lf.metadata.resolved_with.as_deref() == Some(lpm_migrate::MIGRATED_LOCKFILE_RESOLVER)
    });
    let pre_migrate_locked_versions: Option<
        std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    > = (standalone_lockfile_is_migrated
        && !workspace_lockfile::active()
        && !json_output
        && emit_install_report
        && !expectations.suppress_phantom_warning)
        .then(|| {
            validated_lockfile
                .as_ref()
                .map(|lf| locked_version_map_from_lockfile(lf))
        })
        .flatten();
    let lockfile_is_migrated =
        workspace_lockfile::has_migrated_staging() || standalone_lockfile_is_migrated;
    if lockfile_result.is_none() {
        let has_lockfile = workspace_lockfile::exists(&lockfile_path)
            || workspace_lockfile::has_migrated_staging();
        let needs_release_age_kept = release_age_setting.is_some()
            && resolver_min_age_secs > 0
            && !release_age_checks_locked_versions;
        let needs_implicit_locked_preferred = !force
            && !bypass_lockfile_reuse
            && !resolver_policy.has_preferred_versions()
            && has_lockfile
            && locked_importer_resolution_mode_matches(project_dir, resolution_mode);

        if let Some(setting) = release_age_setting
            && resolver_min_age_secs > 0
            && !json_output
        {
            crate::package_manager_release_age::announce(setting, resolver_min_age_secs);
        }

        if needs_release_age_kept || needs_implicit_locked_preferred {
            let locked_sets = locked_and_preferred_versions(
                project_dir,
                &lockfile_path,
                &route_table,
                &arc_client,
            )?;
            if needs_release_age_kept {
                resolver_policy =
                    resolver_policy.with_release_age_kept_versions(Arc::clone(&locked_sets.exact));
            }
            if needs_implicit_locked_preferred && !locked_sets.preferred.is_empty() {
                let mut excluded_staged = HashSet::new();
                if let Some(finalizer) = manifest_finalizer.as_ref() {
                    for entry in &finalizer.staged.entries {
                        if matches!(entry.kind, manifest::StagedKind::Skipped) {
                            continue;
                        }
                        excluded_staged
                            .insert(lpm_resolver::CanonicalKey::from_dep_name(&entry.name));
                        if let Some(spec) = deps.get(&entry.name)
                            && let Some(alias) = lpm_resolver::ranges::parse_npm_alias(spec)
                        {
                            excluded_staged
                                .insert(lpm_resolver::CanonicalKey::from_dep_name(&alias.target));
                        }
                    }
                }
                let preferred = locked_sets
                    .preferred
                    .without_packages(&excluded_staged)
                    .map(Arc::new)
                    .unwrap_or(locked_sets.preferred);
                // Keep locked-version enforcement active globally for exact-registry
                // `(package, version)` pairs, while allowing cross-mirror versions to
                // act as soft preferences so partial or full mirror switches resolve
                // cleanly without weakening anti-downgrade checks on active registries.
                resolver_policy = apply_preferred_versions_with_patches(
                    resolver_policy,
                    &preferred,
                    &current_patches,
                )
                .with_enforced_locked_versions(true);
                if locked_sets.has_cross_mirror {
                    let enforced = locked_sets
                        .exact
                        .without_packages(&excluded_staged)
                        .map(Arc::new)
                        .unwrap_or(locked_sets.exact);
                    resolver_policy = resolver_policy.with_enforced_locked_versions_set(enforced);
                }
                if let Some(direct_pins) = load_direct_pins_for_install(
                    project_dir,
                    &deps,
                    validated_lockfile.as_deref(),
                    lockfile_is_migrated,
                    &preferred,
                    &excluded_staged,
                ) {
                    resolver_policy =
                        resolver_policy.with_direct_preferred_versions(Arc::new(direct_pins));
                }
                if let Some(edge_pins) = load_edge_pins_for_install(
                    project_dir,
                    &lockfile_path,
                    &route_table,
                    &arc_client,
                    validated_lockfile.as_deref(),
                    &excluded_staged,
                ) && let Some(edge_pins) = filter_edge_pins_for_override_drift(
                    edge_pins,
                    changed_override_set.as_ref(),
                    lockfile_is_migrated,
                    &override_drift,
                ) {
                    resolver_policy = resolver_policy.with_edge_preferred_versions(edge_pins);
                }
            }
        }
    }
    let online_resolution = run_online_resolution_phase(OnlineResolutionPhaseInput {
        start,
        lockfile_result,
        arc_client: arc_client.clone(),
        install_accounting,
        route_table: route_table.clone(),
        project_dir,
        lockfile_path: &lockfile_path,
        current_importer_snapshot: &current_importer_snapshot,
        catalog_resolutions: &catalog_resolutions,
        dependency_catalog_resolution_count,
        overrides_changed: override_drift.changed(),
        workspace_root_provider_state_changed,
        deps: &mut deps,
        pkg: &pkg,
        requested_add_count,
        json_output,
        requested_v2_mode,
        v2_workspace_root_pre_resolve: &v2_workspace_root_pre_resolve,
        promoted_workspace_registry_roots: &promoted_workspace_registry_roots,
        workspace_member_deps: &mut workspace_member_deps,
        all_workspace_members,
        local_override_targets: &local_override_targets,
        store: store.clone(),
        store_v2_handle: store_v2_handle.clone(),
        fetch_semaphore: fetch_semaphore.clone(),
        fetch_extract_limiter: fetch_extract_limiter.clone(),
        v2_streaming_lane: v2_streaming_lane.clone(),
        fetch_coord: fetch_coord.clone(),
        gate_stats: gate_stats.clone(),
        npm_firewall_mode,
        npm_firewall_lookup_mode,
        npm_firewall_policy_profile,
        npm_firewall_bypass: npm_firewall_bypass.clone(),
        npm_firewall_chunk_size,
        npm_firewall_released_bypasses: Arc::clone(released_firewall_bypasses),
        socket_firewall: socket_firewall.clone(),
        locked_integrities: expectations.locked_integrities.as_deref(),
        validated_lockfile: validated_lockfile.as_deref(),
        tarball_prefetch_held: expectations.hold_tarball_prefetch(&policy_extension_configs),
        force,
        bypass_lockfile_reuse,
        pin_unchanged_locked_roots: expectations
            .dedupe_options
            .as_ref()
            .is_some_and(|opts| opts.pin_unchanged_locked_roots),
        is_update: expectations
            .dedupe_options
            .as_ref()
            .is_some_and(|opts| opts.is_update),
        skip_tarball_prefetch: skip_node_modules_mutation,
        offline,
        omit_policy,
        root_optional_dependency_names: &root_optional_dependency_names,
        production_dependency_names: &production_dependency_names,
        own_peer_links: &own_workspace_peers.links,
        own_required_registry_peers: &own_required_registry_peers,
        pubgrub_opt_out,
        auto_install_peers,
        resolver_policy: resolver_policy.clone(),
        strict_peer_dependencies,
        peer_conflict_auto_isolation_allowed,
        configured_linker_mode,
        auto_isolated_peer_conflicts,
        linker_mode,
        strict_integrity,
        verify_registry_signatures,
        streaming_fetch,
        needs_packages_for_lockfile: expectations.locked_integrities.is_some()
            || !current_patches.is_empty()
            || manifest_finalizer.is_some()
            || skip_node_modules_mutation,
        has_patches: !current_patches.is_empty(),
        dependency_engine_policy: dependency_engine_policy.clone(),
        resolver_min_age_secs,
        override_set: override_set.clone(),
    })
    .await;
    workspace_resolution::finish_resolution();
    let OnlineResolutionPhaseResult {
        mut packages,
        mut packages_for_lockfile,
        resolve_ms,
        used_lockfile,
        platform_skipped,
        latest_versions,
        applied_overrides,
        peer_conflicts,
        peer_warnings,
        workspace_root_peer_providers_fingerprint,
        ambient_peer_installs_for_lockfile,
        removed_peers_for_lockfile,
        spec_tracker,
        speculation_join,
        mut fetch_overlap_join,
        mut npm_firewall_preflight_join,
        socket_firewall_gate,
        post_firewall_fetch_overlap_allowed,
        resolved_with,
        streaming_metrics,
        initial_batch_ms,
        resolver_stage_timing,
        fast_path_lockfile,
        lockfile_peer_context_authoritative,
        obsolete_binary_lockfile,
        verified_local_archives,
        fresh_non_registry_materialized,
        wf_setup_ms,
        wf_resolve_end_ms,
        auto_isolated_peer_conflicts,
        linker_mode,
        deferred_engine_check,
        link_preclone_guard,
        lazy_locked_integrities,
        unverified_empty_deps_remote_tarballs,
    } = online_resolution?;
    let _signing_secret =
        (!skip_node_modules_mutation).then(crate::build_state::SigningSecretPreparation::start);
    if let Some(finalizer) = manifest_finalizer.as_ref()
        && finalizer.staged.has_deferred_buffer()
        && !finalizer
            .finalized
            .load(std::sync::atomic::Ordering::Acquire)
    {
        finalizer.staged.validate_deferred_disk_manifest()?;
    }
    let mut concurrent_manifest_dep_drift = false;
    let mut pre_fetch_structured_warnings: Vec<serde_json::Value> = Vec::new();
    if let Some(finalizer) = manifest_finalizer.as_ref()
        && finalizer.staged.has_deferred_buffer()
        && !finalizer
            .finalized
            .load(std::sync::atomic::Ordering::Acquire)
    {
        let mut direct_versions = packages_for_lockfile
            .as_deref()
            .map(collect_direct_versions)
            .unwrap_or_default();
        direct_versions.extend(collect_direct_versions(&packages));
        direct_versions.extend(workspace::declared_member_versions(
            &workspace_member_deps,
            &own_workspace_peers.declared,
        ));
        let finalized =
            manifest::finalize_packages_in_manifest_with_catalog_policy_changed_with_hook(
                finalizer.staged,
                &direct_versions,
                finalizer.save_flags,
                finalizer.save_config,
                finalizer.catalog_policy,
                json_output,
                |bytes| finalizer.rebase_rollback_snapshot(bytes),
                || finalizer.mark_manifest_written(),
            )?;
        pre_fetch_structured_warnings.extend(finalized.warnings);
        if let (Some(written_doc), Some(written_fingerprint)) =
            (finalized.written_doc, finalized.written_fingerprint)
        {
            pre_fetch_written_manifest.written = Some(manifest::PreFetchWrittenManifest {
                baseline_doc: finalized.baseline_doc,
                written_doc,
                written_fingerprint,
            });
        }
        if finalized.concurrent_dep_drift {
            concurrent_manifest_dep_drift = true;
        } else if finalized.doc_mutated {
            manifest::refresh_finalized_manifest_lockfile_state(
                client,
                &route_table,
                project_dir,
                &pkg_json_path,
                workspace.as_deref(),
                false,
                auto_install_peers,
                packages_for_lockfile.as_deref().unwrap_or(&packages),
                &applied_overrides,
                &mut override_catalog_resolutions,
                &mut current_importer_snapshot,
                &mut catalog_resolutions,
                &mut dependency_catalog_resolution_count,
                &mut override_set,
            )
            .await?;
        }
        finalizer
            .finalized
            .store(true, std::sync::atomic::Ordering::Release);
    }
    if let Some(finalizer) = manifest_finalizer.as_ref() {
        finalizer.mark_disk_mutated();
    }
    let active_locked_integrities = expectations
        .locked_integrities
        .as_deref()
        .or(lazy_locked_integrities.as_deref());
    if !used_lockfile && requested_add_count.is_none() {
        warn_lowest_direct_unbounded_ranges(
            &direct_dependency_snapshot,
            resolution_mode,
            json_output,
        );
    }
    if let Some(fingerprint) = workspace_root_peer_providers_fingerprint {
        current_importer_snapshot.workspace_root_peer_providers_fingerprint = Some(fingerprint);
    }

    let manifest_tarball_fragments =
        locked_integrity::collect_manifest_tarball_fragments(&direct_dependency_snapshot);
    let changed_manifest_tarballs = locked_integrity::changed_manifest_tarball_urls(
        &direct_dependency_snapshot,
        validated_lockfile.as_deref(),
        active_locked_integrities,
    );

    // Registry signatures cover the integrity the registry published, which
    // a recorded integrity may replace below for the fetch to verify.
    // On warm/cold replay of a non-migrated recorded lockfile, the packages
    // already came straight from `lpm.lock`, so skip `locked.apply` and its
    // `packages.clone()` overhead.
    let should_apply_locked_integrities =
        active_locked_integrities.is_some_and(|locked| !used_lockfile || locked.is_migrated());
    let mut packages_as_published =
        (verify_registry_signatures && should_apply_locked_integrities).then(|| packages.clone());
    let (published_integrities, mut also_verify_integrities) =
        if should_apply_locked_integrities && let Some(locked) = active_locked_integrities {
            let lockfile_snapshot = packages_for_lockfile.get_or_insert_with(|| packages.clone());
            let (published, also_verify) = locked.apply(
                &mut packages,
                lockfile_snapshot,
                &changed_manifest_tarballs,
                verify_registry_signatures,
                !skip_node_modules_mutation,
            )?;
            (Some(published), also_verify)
        } else {
            (None, locked_integrity::AlsoVerifyIntegrities::default())
        };
    // For replayed remote tarball URLs whose manifest declares `#sha1-` /
    // `#sha256-` / `#sha384-` (including multiple aliases with distinct
    // fragments) while `lpm.lock` stores `sha512-...`, verify downloaded bytes
    // against EVERY declared fragment in addition to the locked hash.
    if used_lockfile && !manifest_tarball_fragments.is_empty() {
        for package in &packages {
            let Ok(lpm_lockfile::Source::Tarball { url }) = package.source_kind() else {
                continue;
            };
            let Some(fragments) = manifest_tarball_fragments.get(&url) else {
                continue;
            };
            for declared in fragments {
                let already_contained = package.integrity.as_deref().is_some_and(|locked| {
                    let Ok(declared_sri) = lpm_common::Sri::parse(declared) else {
                        return false;
                    };
                    let Ok(locked_sri) = lpm_common::Sri::parse(locked) else {
                        return false;
                    };
                    locked_sri.strongest_digests_contained_in(&declared_sri)
                });
                if !already_contained {
                    also_verify_integrities.insert(install_pkg_key(package), declared.clone());
                }
            }
        }
    }
    if let Some(expected) = &expectations.root {
        let matches = packages.iter().any(|package| {
            package.is_direct
                && package.name == expected.name
                && package.version == expected.version
                && expected.source.as_deref() == Some(package.source.as_str())
                && expected
                    .integrity
                    .as_ref()
                    .is_none_or(|integrity| package.integrity.as_ref() == Some(integrity))
        });
        if !matches {
            return Err(LpmError::Exec(format!(
                "dlx installation of '{}' differs from the project lockfile version, source, or integrity",
                expected.name
            )));
        }
    }

    let socket_firewall_on = socket_firewall.is_on();
    let socket_releases = if socket_firewall.is_active() {
        socket_firewall::socket_packages(&packages, &route_table, arc_client.as_ref())?
    } else {
        Vec::new()
    };
    let socket_check = match socket_firewall_gate {
        Some(gate) => gate.finish(socket_releases, offline),
        None => socket_firewall::spawn_check(socket_firewall, socket_releases, offline),
    };
    let mut install_warnings =
        verify_lpm_install_access(arc_client.as_ref(), &packages, json_output).await?;
    if json_output {
        install_warnings.extend(override_resolution_warnings);
    }

    let policy_extension_stats = run_policy_extensions(
        &policy_extension_configs,
        policy_project_dir,
        &packages,
        json_output,
    )
    .await?;
    let monitor_only = matches!(npm_firewall_mode, NpmFirewallMode::Monitor);
    if matches!(npm_firewall_mode, NpmFirewallMode::Enforce) {
        firewall::refuse_unrecognized_npm_tarballs(&packages)?;
    }
    let npm_firewall = match npm_firewall_preflight_join.take() {
        Some(join) if monitor_only => NpmFirewallOutcome::Pending(join),
        Some(join) => {
            let result = join.drain().await?;
            if npm_firewall_preflight_lets_through(&result) {
                settle_released_firewall_bypasses(released_firewall_bypasses, &result.stats)?;
            }
            match finish_npm_firewall_preflight_into(
                result,
                json_output,
                expectations.firewall_bypass_report.as_deref(),
            ) {
                Ok(stats) => NpmFirewallOutcome::Settled(Box::new(stats)),
                Err(error) => {
                    // What reached the downloader stays reported whichever
                    // error the command ends with; a block lists it itself.
                    close_released_firewall_bypasses(
                        released_firewall_bypasses,
                        &error,
                        expectations.firewall_bypass_report.as_deref(),
                    );
                    return Err(error);
                }
            }
        }
        None => {
            let request = NpmFirewallPreflightRequest {
                mode: npm_firewall_mode,
                lookup_mode: npm_firewall_lookup_mode,
                policy_profile: npm_firewall_policy_profile,
                bypass: &npm_firewall_bypass,
                client: &arc_client,
                route_table: &route_table,
                packages: &packages,
                offline,
                force,
                json_output,
                firewall_bypass_report: expectations.firewall_bypass_report.as_deref(),
                released_bypasses: Some(released_firewall_bypasses),
            };
            if monitor_only {
                NpmFirewallOutcome::Pending(spawn_npm_firewall_preflight(request))
            } else {
                NpmFirewallOutcome::Settled(Box::new(run_npm_firewall_preflight(request).await?))
            }
        }
    };
    // What enforce mode let through downloads from here on, so it is reported
    // even when a later step fails.
    if let (NpmFirewallOutcome::Settled(stats), Some(report)) =
        (&npm_firewall, &expectations.firewall_bypass_report)
    {
        report.record(stats);
    }
    let socket_verdicts = socket_check.settle().await.report(json_output)?;
    // Hydrate any locked registry rows that are missing `integrity` BEFORE
    // spawning `fetch_overlap_join` or running signature verification, so both
    // signature checks and tarball downloads verify the exact same digest.
    let repaired_integrity_keys = if used_lockfile {
        let missing = manifest::hydrate_missing_lockfile_integrities(
            &arc_client,
            &route_table,
            &mut packages,
            packages_for_lockfile.as_deref_mut(),
            packages_as_published.as_deref_mut(),
            strict_integrity,
            frozen_lockfile_active,
            json_output,
        )
        .await?;
        enforce_registry_integrity_policy(&packages, strict_integrity, json_output)?;
        // Preserve hydrated signed metadata (e.g. sha384 or multi-hash
        // `dist.integrity` paired with registry signatures) on mutable repair
        // so fetch writebacks do not overwrite a signed pin with sha512.
        if !missing.is_empty() && !frozen_lockfile_active && packages_for_lockfile.is_none() {
            packages_for_lockfile = Some(packages.clone());
        }
        missing
    } else {
        HashSet::new()
    };

    // When a single-project lockfile replay can fuse cold tarball extraction
    // straight into `links/<graph-key>/` inside `run_online_fetch_phase` (which
    // starts immediately below with `v2_plan` built), skip the pre-plan
    // `fetch_overlap` task when registry signature verification isn't running,
    // so every package takes the zero-double-staging fused path.
    let defer_for_unverified_tarball_check =
        used_lockfile && !unverified_empty_deps_remote_tarballs.is_empty();
    let defer_to_fused_v2_fetch = !verify_registry_signatures
        && !(used_lockfile && resolver_trust_policy.is_no_downgrade())
        && !skip_node_modules_mutation
        && !force
        && used_lockfile
        && lockfile_peer_context_authoritative
        && !(used_lockfile && strict_peer_dependencies)
        && !defer_for_unverified_tarball_check
        && current_patches.is_empty()
        && std::env::var("LPM_SERIAL_LINK").as_deref() != Ok("1")
        && packages.iter().all(|p| {
            matches!(
                p.source_kind(),
                Ok(lpm_lockfile::Source::Directory { .. }) | Ok(lpm_lockfile::Source::Link { .. })
            ) || p
                .integrity
                .as_deref()
                .is_some_and(linking::names_stored_object)
        })
        && lpm_linker::v2::LinkPlanV2::supports_fused_cold_extract()
        && store_v2_handle
            .as_deref()
            .is_some_and(lpm_store::v2::Store::fused_cold_extract_supported);
    let release_age_may_reject_unverifiable = !allow_new
        && release_age_strict
        && effective_min_age_secs > 0
        && (!used_lockfile || release_age_checks_locked_versions)
        && packages.iter().any(|p| {
            !p.is_lpm
                && release_age_policy_applies_to_install_package(release_age_policy, p)
                && install_package_is_registry_source(p)
                && matches!(
                    p.publish_time_evidence(),
                    lpm_resolver::PublishTimeEvidence::MissingTimestamp
                )
        });
    if post_firewall_fetch_overlap_allowed
        && also_verify_integrities.is_empty()
        && !release_age_may_reject_unverifiable
        && !(used_lockfile && resolver_trust_policy.is_no_downgrade())
        && !defer_to_fused_v2_fetch
        && fetch_overlap_join.is_none()
        && !packages.is_empty()
        && !workspace_resolution::active()
    {
        fetch_overlap_join = Some(spawn_fetch_overlap_for_packages(
            packages.clone(),
            arc_client.clone(),
            route_table.clone(),
            store.clone(),
            store_v2_handle.clone(),
            fetch_semaphore.clone(),
            fetch_coord.clone(),
            project_dir.to_path_buf(),
            gate_stats.clone(),
            fetch_extract_limiter.clone(),
            install_accounting,
            streaming_fetch,
            ArtifactSelection::from_lockfile_state(
                used_lockfile,
                workspace_lockfile::active_lockfile_path(project_dir).exists(),
            ),
            streaming_fetch.then(|| v2_streaming_lane.clone()),
            None,
        ));
    }

    append_workspace_links_from_local_packages(
        project_dir,
        &packages,
        &mut workspace_member_deps,
        all_workspace_members,
        &direct_workspace_member_deps,
        store_version.uses_virtual_store(),
    );

    if verify_registry_signatures {
        if let Some(published) = packages_as_published.as_deref_mut() {
            enforce_registry_signature_policy(
                Arc::clone(&arc_client),
                &route_table,
                published,
                json_output,
                true,
                registry_signature_timings.clone(),
            )
            .await?;
            for (pkg, pub_pkg) in packages.iter_mut().zip(published.iter()) {
                if pkg.integrity.is_none()
                    && let Some(sri) = pub_pkg.integrity.as_ref()
                {
                    pkg.integrity = Some(sri.clone());
                }
            }
        } else {
            enforce_registry_signature_policy(
                Arc::clone(&arc_client),
                &route_table,
                &mut packages,
                json_output,
                true,
                registry_signature_timings.clone(),
            )
            .await?;
        }
    }
    if used_lockfile && resolver_trust_policy.is_no_downgrade() {
        let trust_candidates: Vec<crate::trust_policy_config::TrustPolicyCandidate> = packages
            .iter()
            .map(|p| crate::trust_policy_config::TrustPolicyCandidate {
                name: p.name.clone(),
                version: p.version.clone(),
                source: p.source.clone(),
                published_at: p.registry_published_at.clone(),
                is_lpm: p.is_lpm,
            })
            .collect();
        crate::trust_policy_config::enforce_trust_policy_on_candidates(
            Arc::clone(&arc_client),
            &route_table,
            &trust_candidates,
            &resolver_policy,
            false,
        )
        .await?;
    }
    drop(packages_as_published);
    let is_update = expectations
        .dedupe_options
        .as_ref()
        .is_some_and(|opts| opts.is_update);
    if bypass_lockfile_reuse && !is_update && !current_patches.is_empty() {
        let patch_ctx = workspace_lockfile::PatchBaseContext::for_project(project_dir);
        let lockfile_pkgs = packages_for_lockfile.as_deref().unwrap_or(&packages);
        for key in current_patches.keys() {
            let present = key.rsplit_once('@').is_some_and(|(name, version)| {
                lockfile_pkgs
                    .iter()
                    .any(|pkg| pkg.name == name && pkg.version == version)
            });
            let deferred = patch_ctx.is_deferred(key);
            if present {
                if deferred {
                    workspace_lockfile::record_matched_root_patch(key);
                }
            } else if !deferred {
                return Err(LpmError::Lockfile(format!(
                    "{key} declared in lpm.patchedDependencies would be removed by deduplication — remove the stale registration with `lpm patch-remove {key}`"
                )));
            }
        }
    }
    if !current_patches.is_empty() {
        let lockfile_pkgs = packages_for_lockfile.as_deref().unwrap_or(&packages);
        let allowed_unused_selectors = (!expectations.allow_unused_patch_selectors.is_empty())
            .then_some(&expectations.allow_unused_patch_selectors);
        check_unused_patches_for_lockfile(
            &current_patches,
            lockfile_pkgs.iter(),
            None,
            Some(&current_lockfile_patches),
            allowed_unused_selectors,
            expectations.dedupe_identical_overlapping_range_patches,
            allow_unused_patches,
            json_output || !skip_node_modules_mutation,
        )?;
    }
    if skip_node_modules_mutation {
        if let Some(check) = deferred_engine_check {
            for warning in check.verdict().await? {
                dependency_engine_policy.warn_dependency_mismatch(&warning);
            }
        }
        let mut lockfile_pkgs = packages_for_lockfile.unwrap_or(packages);
        workspace_lockfile::with_existing_workspace_packages(&lockfile_path, |prior_packages| {
            let mut prior_index: HashMap<(&str, &str, Option<&str>), &lpm_lockfile::LockedPackage> =
                HashMap::with_capacity(prior_packages.len());
            for existing in prior_packages {
                prior_index
                    .entry((
                        existing.name.as_str(),
                        existing.version.as_str(),
                        existing.source.as_deref(),
                    ))
                    .and_modify(|current| {
                        if let Some(candidate_sri) = existing.integrity.as_deref()
                            && locked_integrity::sri_is_strictly_stronger(
                                candidate_sri,
                                current.integrity.as_deref(),
                            )
                        {
                            *current = existing;
                        }
                    })
                    .or_insert(existing);
            }
            for pkg in &mut lockfile_pkgs {
                if let Some(locked) = prior_index.get(&(
                    pkg.name.as_str(),
                    pkg.version.as_str(),
                    Some(pkg.source.as_str()),
                )) {
                    if let Some(locked_sri) = locked.integrity.as_deref()
                        && locked_integrity::sri_is_strictly_stronger(
                            locked_sri,
                            pkg.integrity.as_deref(),
                        )
                    {
                        pkg.integrity = Some(locked_sri.to_string());
                    }
                    if pkg.tarball_url.is_none()
                        && let Some(resolved_url) = locked.tarball.as_deref()
                    {
                        pkg.tarball_url = Some(resolved_url.to_string());
                    }
                }
            }
        });
        if let Some(locked_integrities) = active_locked_integrities {
            for pkg in &mut lockfile_pkgs {
                if let Some(held) = locked_integrities
                    .held_integrity_for_lockfile_only(pkg, &changed_manifest_tarballs)?
                {
                    if pkg.integrity.as_deref() != Some(held.as_str()) {
                        pkg.registry_signatures.clear();
                    }
                    pkg.integrity = Some(held);
                }
            }
        }
        let mut verified_provenance_for_lockfile = BTreeMap::new();
        if !prior_verified_provenance.is_empty() {
            for pkg in &lockfile_pkgs {
                let lockfile_id = fetch::provenance_lockfile_id(pkg)?;
                let Some(evidence) = prior_verified_provenance.get(&lockfile_id) else {
                    continue;
                };
                crate::provenance_bundle::validate_locked_provenance(
                    &pkg.name,
                    &pkg.version,
                    pkg.integrity.as_deref(),
                    evidence,
                )?;
                verified_provenance_for_lockfile.insert(lockfile_id, evidence.clone());
            }
        }
        let linked_member_versions: HashMap<String, String> = workspace_member_deps
            .iter()
            .map(|member| (member.link_name.clone(), member.version.clone()))
            .collect();
        let empty_urls = HashMap::new();
        let empty_pins = HashMap::new();
        let empty_repaired = HashMap::new();
        let record_publish_times = before_cutoff_nanos.is_some()
            || effective_min_age_secs > 0
            || release_age_checks_locked_versions
            || verify_registry_signatures
            || resolver_trust_policy.is_no_downgrade();
        let lockfile = lockfile::build_fresh_resolved_lockfile_with_publish_time_policy(
            &OnlineLockfileWritePhaseInput {
                project_dir,
                lockfile_path: &lockfile_path,
                used_lockfile: false,
                resolved_with,
                auto_isolated_peer_conflicts,
                packages_for_lockfile: &lockfile_pkgs,
                deps: &deps,
                ambient_peer_installs_for_lockfile: &ambient_peer_installs_for_lockfile,
                removed_peers_for_lockfile: &removed_peers_for_lockfile,
                catalog_resolutions: &catalog_resolutions,
                dependency_catalog_resolution_count,
                linked_member_versions: &linked_member_versions,
                override_catalog_resolutions: &override_catalog_resolutions,
                applied_overrides: &applied_overrides,
                current_lockfile_patches: &current_lockfile_patches,
                current_importer_snapshot: &current_importer_snapshot,
                verified_provenance: &verified_provenance_for_lockfile,
                frozen_lockfile_active,
                fast_path_lockfile: None,
                fresh_urls: &empty_urls,
                proven_pins: &empty_pins,
                repaired_integrities: &empty_repaired,
                unrecordable_tarball_hints: gate_stats
                    .query_string
                    .load(std::sync::atomic::Ordering::Relaxed),
                obsolete_binary_lockfile,
                skip_write_when_unchanged: true,
                json_output,
            },
            record_publish_times,
        )?;
        if workspace_lockfile::active() || output_mode == InstallOutputMode::LockfileOnly {
            let wrote = lockfile::persist_lockfile_without_linking(&lockfile, &lockfile_path)?;
            if wrote
                && !workspace_lockfile::active()
                && let Some(opts) = expectations.dedupe_options.as_ref()
            {
                opts.updated_lockfile
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        if !workspace_lockfile::active()
            && let Some(slot) = expectations
                .dedupe_options
                .as_ref()
                .and_then(|opts| opts.captured_lockfile.as_ref())
        {
            *slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(lockfile));
        }
        return Ok(InstallCompletion::confirmed());
    }
    let lockfile_provenance = prior_verified_provenance;
    let workspace_fetch_is_shared = fetch_overlap_join
        .as_ref()
        .is_some_and(FetchOverlapJoin::workspace_shared);
    let wf_materialization_wait_ms = if workspace_resolution::active() && !workspace_fetch_is_shared
    {
        workspace_resolution::wait_for_materialization().await
    } else {
        0
    };
    // Drain the workspace-shared union download stream BEFORE taking one of
    // the bounded post-union materialization permits, so the importer carrying
    // the shared join (often a tiny member) does not hold a materialization
    // lane idle while every member's tarballs finish downloading.
    let preclassification_overlap_drain = if workspace_fetch_is_shared {
        if !force
            && let (Some(coordinator), Some(store_v2)) = (
                workspace_materialization::current().as_ref(),
                store_v2_handle.as_ref(),
            )
        {
            let (virtual_store_root, is_shared_store) =
                lpm_linker::v2::resolve_installed_virtual_store_root(project_dir);
            if !crate::linker_config::should_trust_existing_local_store(
                project_dir,
                &virtual_store_root,
                is_shared_store,
            ) {
                coordinator.start_union_object_validation(Arc::clone(store_v2));
            }
        }
        Some(
            fetch_overlap_join
                .take()
                .expect("workspace-shared overlap join is present")
                .drain()
                .await?,
        )
    } else {
        None
    };
    // Bound concurrent post-union fetch+link materializations after all
    // cross-member resolution coordination (union barrier, root peer
    // reconciliation, finish_resolution) has completed so 300+ members don't
    // hold LinkPlanV2/LinkTarget allocations simultaneously.
    let post_union_materialization_permit = if workspace_fetch_is_shared {
        workspace_resolution::acquire_post_union_materialization_permit().await
    } else {
        None
    };

    struct BackgroundSourceScanGuard {
        cancel: Arc<std::sync::atomic::AtomicBool>,
        handle: Option<tokio::task::JoinHandle<Vec<crate::intelligence::SourceImport>>>,
    }
    impl Drop for BackgroundSourceScanGuard {
        fn drop(&mut self) {
            self.cancel
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }
    let mut background_source_scan = {
        let explicit_strict_deps = pkg.lpm.as_ref().and_then(|l| l.strict_deps.as_deref());
        let strict_deps_mode = explicit_strict_deps.unwrap_or("warn");
        let skip_phantom_scan_in_frozen = frozen_lockfile_active && explicit_strict_deps.is_none();
        if strict_deps_mode != "loose"
            && !skip_phantom_scan_in_frozen
            && !json_output
            && (!expectations.suppress_phantom_warning || strict_deps_mode == "strict")
            && strict_deps_imports.is_none()
        {
            let scan_dir = project_dir.to_path_buf();
            let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let cancel_worker = Arc::clone(&cancel);
            let handle = tokio::task::spawn_blocking(move || {
                crate::intelligence::scan_source_imports_cancellable(&scan_dir, &cancel_worker)
            });
            Some(BackgroundSourceScanGuard {
                cancel,
                handle: Some(handle),
            })
        } else {
            None
        }
    };

    let (defer_script_detach, defer_hidden_fallback) = {
        let script_policy_cfg =
            crate::script_policy_config::ScriptPolicyConfig::try_from_package_json(
                policy_project_dir,
            )
            .ok();
        // Use the side-effect-free raw resolver (`resolve_script_policy_with_security`
        // can only tighten, never loosen, past `Deny`, and can emit warnings or
        // prompt for an unlock before fetch starts).
        let effective_policy = script_policy_cfg.as_ref().map(|cfg| {
            crate::script_policy_config::resolve_script_policy_raw_with_global(
                script_policy_override,
                cfg,
                &global_config,
            )
            .effective
        });
        let has_trusted_deps = pkg
            .lpm
            .as_ref()
            .is_some_and(|lpm| !lpm.trusted_dependencies.is_empty());
        let policy_dir_has_trusted = match &expectations.trusted_dependencies_override {
            Some(trusted) => !trusted.is_empty(),
            None => {
                policy_project_dir != project_dir
                    && lpm_workspace::read_package_json(&policy_project_dir.join("package.json"))
                        .ok()
                        .and_then(|root_pkg| root_pkg.lpm)
                        .is_some_and(|lpm| !lpm.trusted_dependencies.is_empty())
            }
        };
        let defer_detach = matches!(
            effective_policy,
            Some(crate::script_policy_config::ScriptPolicy::Deny)
        ) && script_policy_cfg
            .as_ref()
            .is_some_and(|cfg| !cfg.auto_build && cfg.trusted_scopes.is_empty())
            && !auto_build
            && !has_trusted_deps
            && !policy_dir_has_trusted;
        let member_has_lifecycle_scripts =
            crate::commands::root_lifecycle::RootProjectLifecycle::from_package(project_dir, &pkg)
                .has_scripts();
        let workspace_allows_defer_fallback = workspace_materialization::current()
            .is_some_and(|coordinator| coordinator.allow_defer_hidden_fallback());
        (
            defer_detach,
            defer_detach
                && !member_has_lifecycle_scripts
                && !audit_after_install
                && workspace_allows_defer_fallback,
        )
    };
    let workspace_member_names: HashSet<String> = all_workspace_members
        .iter()
        .map(|member| member.name.clone())
        .collect();
    let retry_drift_ignore_policy = (defer_for_unverified_tarball_check && !frozen_lockfile_active)
        .then(|| drift_ignore_policy.clone());
    let retry_verify_policy = (defer_for_unverified_tarball_check && !frozen_lockfile_active)
        .then(|| verify_policy.clone());
    let fetch_phase = Box::pin(run_online_fetch_phase(OnlineFetchPhaseInput {
        start,
        arc_client: arc_client.clone(),
        route_table: route_table.clone(),
        project_dir,
        policy_project_dir,
        trusted_dependencies_override: expectations.trusted_dependencies_override.as_ref(),
        self_package_name: pkg.name.as_deref(),
        packages,
        packages_for_lockfile,
        store: store.clone(),
        store_v2_handle: store_v2_handle.clone(),
        fetch_semaphore,
        download_concurrency,
        fetch_extract_limiter,
        v2_streaming_lane,
        fetch_coord,
        install_accounting,
        speculation_join,
        fetch_overlap_join,
        preclassification_overlap_drain,
        spec_tracker,
        gate_stats: gate_stats.clone(),
        current_patches: &current_patches,
        current_lockfile_patches: &current_lockfile_patches,
        require_locked_applied_patches: frozen_lockfile_active || offline,
        dedupe_identical_overlapping_range_patches: expectations
            .dedupe_identical_overlapping_range_patches,
        lockfile_provenance: &lockfile_provenance,
        trust_policy: &resolver_policy,
        used_lockfile,
        verified_local_archives,
        fresh_non_registry_materialized,
        lockfile_peer_context_authoritative,
        defer_link_for_peer_validation: (used_lockfile && strict_peer_dependencies)
            || defer_for_unverified_tarball_check,
        force,
        force_security_floor,
        allow_new,
        effective_min_age_secs,
        release_age_policy,
        release_age_strict,
        release_age_checks_locked_versions,
        release_age_managed_cooldown_active,
        release_age_allow_unverifiable_registries: &release_age_allow_unverifiable_registries,
        release_age_setting,
        minimum_release_age_exclude: &minimum_release_age_exclude,
        drift_ignore_policy,
        verify_policy,
        global_config: &global_config,
        lpm_root,
        provenance_timings: &provenance_timings,
        json_output,
        streaming_fetch,
        timing_detail_mode,
        slow_package_timings: &mut slow_package_timings,
        linker_mode,
        compatibility_bin_names,
        defer_script_detach,
        defer_hidden_fallback,
        omit_policy_is_default: omit_policy.is_default(),
        strict_peer_dependencies,
        removed_peers_empty: removed_peers_for_lockfile.is_empty(),
        allow_unify_under_security_gates: !npm_firewall_mode.disables_tarball_prefetch()
            && !socket_firewall_on
            && !policy_extensions_disable_tarball_prefetch(&policy_extension_configs)
            && !verify_registry_signatures,
        workspace_member_names: &workspace_member_names,
        also_verify_integrities: Arc::new(also_verify_integrities.into_map()),
        unverified_empty_deps_remote_tarballs: &unverified_empty_deps_remote_tarballs,
        override_set: &override_set,
        auto_install_peers,
        frozen_lockfile_active,
        ambient_peer_installs: &ambient_peer_installs_for_lockfile,
    }));
    let OnlineFetchPhaseResult {
        packages,
        mut packages_for_lockfile,
        link_targets,
        unified_optional_peer_ids,
        event_driven_link,
        event_link_handles,
        v2_mode,
        v2_event_driven,
        v2_plan,
        mut v2_event_link_handles,
        mut v2_link_task_timings,
        fetch_ms,
        waterfall_start_ms: wf_fetch_start_ms,
        waterfall_end_ms: wf_fetch_end_ms,
        fetch_stage_timings,
        cached,
        downloaded,
        fetch_breakdown,
        walker_summary_final,
        spec_stats,
        install_provenance_status_map,
        verified_provenance_for_lockfile,
        fresh_urls,
        proven_pins,
        blocked_set_prefetch,
        mut structured_warnings,
        needs_fresh_resolution_for_tarball_deps,
        skipped_optional_downloads,
    } = match deferred_engine_check {
        // A mismatch fails the install without waiting for the downloads.
        Some(check) => {
            let (engine_warnings, fetched) = tokio::try_join!(check.verdict(), fetch_phase)?;
            for warning in &engine_warnings {
                dependency_engine_policy.warn_dependency_mismatch(warning);
            }
            fetched
        }
        None => fetch_phase.await?,
    };
    if needs_fresh_resolution_for_tarball_deps {
        if !allow_cold_empty_tarball_replay {
            return Err(LpmError::Lockfile(
                "locked remote tarball still requires fresh resolution after bounded retry".into(),
            ));
        }
        // A legacy empty-deps remote tarball row in `lpm.lock` was fetched into
        // the store and found to declare required unbundled dependencies. Re-run
        // once with cold empty-tarball replay disabled so fresh resolution
        // discovers its dependencies and updates `lpm.lock`.
        drop(link_preclone_guard);
        drop(_withheld_record);
        let retry_released = OPEN_RELEASES.open();
        let _retry_bypass_notice = UnsettledFirewallBypassNotice {
            released: &retry_released,
            command_report: expectations.firewall_bypass_report.as_deref(),
            json_output,
        };
        return Box::pin(run_with_options_under_store_lock_inner(
            client,
            project_dir,
            policy_project_dir,
            expectations,
            &retry_released,
            json_output,
            offline,
            frozen_lockfile,
            force,
            allow_new,
            strict_integrity,
            dependency_engine_policy,
            strict_peer_dependencies_override,
            linker_override,
            lpm_skills_preference,
            no_security_summary,
            auto_build,
            target_set,
            direct_versions_out,
            requested_add_count,
            script_policy_override,
            advisor_override,
            min_release_age_override,
            min_release_age_exclude,
            resolution_mode_override,
            retry_drift_ignore_policy.expect("captured when defer_for_unverified_tarball_check"),
            retry_verify_policy.expect("captured when defer_for_unverified_tarball_check"),
            omit_policy,
            strict_sandbox,
            no_sandbox,
            verbose,
            audit_after_install,
            timing,
            compatibility_bin_names,
            emit_install_report,
            reserve_stdout,
            Some(route_table),
            {
                if let Some(finalizer) = manifest_finalizer.as_mut() {
                    finalizer.pre_fetch_written = pre_fetch_written_manifest.take();
                }
                manifest_finalizer
            },
            lpm_root,
            false,
        ))
        .await;
    }
    if let Some(published) = &published_integrities {
        let lockfile_packages = packages_for_lockfile.get_or_insert_with(|| packages.clone());
        published.restore(lockfile_packages);
    }

    if used_lockfile && strict_peer_dependencies {
        enforce_replayed_peer_dependencies(
            &packages,
            &pkg,
            PeerReplayContext {
                client: &arc_client,
                route_table: &route_table,
                offline: false,
                project_dir,
                lpm_root,
                store_version,
                package_extensions: &package_extensions,
                overrides: &override_set,
                removed_peers: &removed_peers_for_lockfile,
            },
        )
        .await?;
    }

    let prepared_v2_link_tasks = if workspace_resolution::active() && v2_event_driven {
        let handles = std::mem::take(&mut v2_event_link_handles);
        Some(
            prepare_v2_link_tasks(
                handles,
                &mut v2_link_task_timings,
                &mut slow_package_timings,
                timing_detail_mode,
                &unified_optional_peer_ids,
            )
            .await?,
        )
    } else {
        None
    };
    let wf_commit_wait_ms = workspace_resolution::enter_commit();
    if defer_project_linker_layout_maintenance {
        maintain_project_linker_layout(project_dir, json_output);
    }
    apply_virtual_store_migration(
        project_dir,
        project_needs_virtual_store_migration,
        store_version,
        json_output,
    )?;

    let omitted_patch_targets = if let Some(all_packages) = packages_for_lockfile.as_deref()
        && all_packages.len() != packages.len()
    {
        let mut targets = registered_patch_targets(
            &current_patches,
            all_packages.iter(),
            Some(&current_lockfile_patches),
            expectations.dedupe_identical_overlapping_range_patches,
        )?;
        retain_omitted_patch_targets(&mut targets, packages.iter());
        targets
    } else {
        HashMap::new()
    };

    let link_phase = run_online_link_phase(OnlineLinkPhaseInput {
        start,
        project_dir,
        lpm_root,
        package_name: pkg.name.as_deref(),
        packages: &packages,
        link_targets: &link_targets,
        event_driven_link,
        event_link_handles,
        v2_mode,
        store_v2: store_v2_handle.clone(),
        v2_event_driven,
        v2_plan: v2_plan.clone(),
        v2_event_link_handles,
        prepared_v2_link_tasks,
        v2_link_task_timings: &mut v2_link_task_timings,
        slow_package_timings: &mut slow_package_timings,
        timing_detail_mode,
        linker_mode,
        force,
        compatibility_bin_names,
        store_version,
        authoritative_peer_context: !used_lockfile || lockfile_peer_context_authoritative,
        current_patches: &current_patches,
        current_lockfile_patches: &current_lockfile_patches,
        require_locked_applied_patches: frozen_lockfile_active || offline,
        dedupe_identical_overlapping_range_patches: expectations
            .dedupe_identical_overlapping_range_patches,
        unified_optional_peer_ids: &unified_optional_peer_ids,
    })
    .await?;
    // Every link entry this install needs is populated; copies made for it
    // that no entry took go once no other pipeline in the process uses them.
    if let Some(guard) = link_preclone_guard {
        let _ = tokio::task::spawn_blocking(move || guard.finish()).await;
    }
    let mut link_result = link_phase.link_result;
    if !unified_optional_peer_ids.is_empty() {
        link_result.materialized.retain(|mat| {
            mat.instance_id
                .is_none_or(|id| !unified_optional_peer_ids.contains(&id))
        });
    }
    let pre_sealed_patch_counts = link_phase.pre_sealed_patch_counts;
    let link_ms = link_phase.link_ms;
    let wf_link_start_ms = link_phase.waterfall_start_ms;
    let wf_link_end_ms = link_phase.waterfall_end_ms;
    let wf_link_await_ms = link_phase.await_ms;
    let wf_link_finalize_ms = link_phase.finalize_ms;
    let wf_link_reconcile_ms = link_phase.reconcile_ms;
    let wf_link_root_symlinks_ms = link_phase.root_symlinks_ms;
    let wf_link_compatibility_ms = link_phase.compatibility_ms;
    let wf_link_bin_shims_ms = link_phase.bin_shims_ms;
    // `link_ms` lands in the verbose footer and the JSON timing object;
    // no dedicated "Linked in Xms" line.

    // invariant: link workspace member dependencies AFTER
    // the regular linker run. The linker's stale-symlink cleanup pass at the
    // top of `link_packages` would otherwise wipe these symlinks on every
    // install (they're not in `direct_names` because workspace members were
    // stripped from `deps` before resolution by `extract_workspace_protocol_deps`).
    // Re-creating them here every time keeps the layout consistent.
    let workspace_links =
        link_workspace_members(project_dir, &workspace_member_deps, &own_workspace_peers)?;
    workspace_links.report(pkg.name.as_deref(), project_dir, json_output);
    if workspace_links.linked > 0 && !json_output {
        output::info_line(crate::install_ui::terminal_line!(
            "Linked {} workspace member(s)",
            install_ui::bold(&workspace_links.linked.to_string())
        ));
    }

    //
    //
    // Run AFTER both the regular linker pass AND the workspace-member
    // linker pass, so every materialized destination is in place. Run
    // BEFORE the build-state capture so the patched bytes
    // are what `lpm rebuild` and `lpm approve-scripts` see.
    //
    // Apply is unconditional even on the lockfile fast path: see the
    // module-level comment in `patch_engine.rs` for why.
    let ApplyPatchesOutcome {
        applied: applied_patches,
        unused: unused_patches,
    } = apply_patches_for_install(
        &current_patches,
        &current_lockfile_patches,
        &link_result,
        &pre_sealed_patch_counts,
        &store,
        project_dir,
        &omitted_patch_targets,
        store_version.uses_virtual_store(),
        object_integrity_policy,
        lpm_root,
        frozen_lockfile_active || offline,
        allow_unused_patches,
        (!expectations.allow_unused_patch_selectors.is_empty())
            .then_some(&expectations.allow_unused_patch_selectors),
        expectations.dedupe_identical_overlapping_range_patches,
        json_output,
    )?;
    if !frozen_lockfile_active && !offline {
        record_applied_range_patch_integrities(
            &mut current_lockfile_patches,
            &applied_patches,
            &omitted_patch_targets,
            expectations.dedupe_identical_overlapping_range_patches,
        );
    }

    if !applied_patches.is_empty()
        && let Some(store_v2) = store_v2_handle.as_deref()
        && let Some(bin_linked) = refresh_links_after_patches(
            project_dir,
            &packages,
            &link_targets,
            store_v2,
            linker_mode,
            compatibility_bin_names,
            v2_plan.as_deref(),
            !used_lockfile || lockfile_peer_context_authoritative,
            &applied_patches,
        )?
    {
        link_result.bin_linked = bin_linked;
        // Refreshing the patched packages' links can relink the root
        // symlinks the workspace links replaced.
        link_workspace_members(project_dir, &workspace_member_deps, &own_workspace_peers)?;
    }
    let uses_virtual_store = store_version.uses_virtual_store();
    let baseline_index_cell: std::sync::OnceLock<lpm_store::V2BaselineIndex> =
        std::sync::OnceLock::new();
    let get_baseline_index = || -> Option<&lpm_store::V2BaselineIndex> {
        uses_virtual_store.then(|| {
            baseline_index_cell.get_or_init(|| {
                linking::build_materialized_baseline_index(
                    &packages,
                    &link_result.materialized,
                    store_v2_handle.as_deref(),
                    !applied_patches.is_empty(),
                )
            })
        })
    };

    drop(post_union_materialization_permit);

    let scriptless_store = applied_patches
        .is_empty()
        .then_some(store_v2_handle.as_deref())
        .flatten();

    let OnlineLifecyclePrepareResult {
        policy,
        capture_packages,
        blocked_set_metadata,
        requested_capabilities: install_requested_capabilities,
        user_bound: install_user_bound,
        effective_policy: lifecycle_effective_policy,
        advisor_session,
        auto_build_attempted,
        blocked_capture,
        blocked_metadata_ms: wf_tail_blocked_metadata_ms,
        trust_snapshot_ms: wf_tail_trust_snapshot_ms,
    } = run_online_lifecycle_prepare_phase(OnlineLifecyclePrepareInput {
        client: arc_client.as_ref(),
        route_table: &route_table,
        project_dir,
        policy_project_dir,
        packages: &packages,
        materialized: &link_result.materialized,
        package: policy_package,
        store: &store,
        uses_virtual_store,
        baseline_index: &get_baseline_index,
        used_lockfile,
        script_policy_override,
        advisor_override: advisor_override.as_deref(),
        global_config: &global_config,
        auto_build,
        json_output,
        lpm_root,
        scriptless_store,
        blocked_set_prefetch: blocked_set_prefetch.as_deref(),
        trusted_dependencies_override: expectations.trusted_dependencies_override.as_ref(),
    })
    .await?;

    // Step 7: LPM-Native Intelligence
    let git_prepare_warnings =
        lifecycle::collect_git_prepare_script_warnings(&packages, &capture_packages);
    if !json_output {
        for warning in &git_prepare_warnings {
            install_ui::warn_untrusted(warning);
        }
    }
    install_warnings.extend(git_prepare_warnings);

    // Read strictness from package.json "lpm" config
    let explicit_strict_deps = pkg.lpm.as_ref().and_then(|l| l.strict_deps.as_deref());
    let strict_deps = explicit_strict_deps.unwrap_or("warn");

    let skip_phantom_scan_in_frozen = frozen_lockfile_active && explicit_strict_deps.is_none();
    if strict_deps != "loose"
        && !skip_phantom_scan_in_frozen
        && !json_output
        && (!expectations.suppress_phantom_warning || strict_deps == "strict")
    {
        let installed_names: std::collections::HashSet<String> = packages
            .iter()
            .map(|p| p.name.clone())
            .chain(
                workspace_member_deps
                    .iter()
                    .chain(&own_workspace_peers.links)
                    .map(|link| link.link_name.clone()),
            )
            .collect();
        let scanned_imports = if let Some(existing) = strict_deps_imports {
            existing
        } else if let Some(handle) = background_source_scan
            .as_mut()
            .and_then(|guard| guard.handle.take())
        {
            handle
                .await
                .unwrap_or_else(|_| crate::intelligence::scan_source_imports(project_dir))
        } else {
            crate::intelligence::scan_source_imports(project_dir)
        };

        // Phantom dependency detection
        let extra_declared_set: HashSet<&str> = expectations
            .extra_declared_deps
            .iter()
            .map(String::as_str)
            .collect();
        let imports_for_phantom_check = strict_deps::filter_imports_for_check(
            project_dir,
            &pkg,
            &extra_declared_set,
            &scanned_imports,
        );
        let phantom_result = crate::intelligence::detect_phantom_deps_from_imports(
            &imports_for_phantom_check,
            &declared_deps,
            &installed_names,
        );
        let mut declared_name_set: HashSet<&str> =
            declared_deps.keys().map(String::as_str).collect();
        declared_name_set.extend(extra_declared_set.iter().copied());
        let mut excluded_for_extra: HashSet<&str> = HashSet::new();
        if let Some(self_name) = pkg.name.as_deref() {
            excluded_for_extra.insert(self_name);
        }
        if pkg.engines.contains_key("vscode") {
            excluded_for_extra.insert("vscode");
        }
        let mut combined_phantoms: Vec<crate::intelligence::PhantomImport> =
            phantom_result.phantom_imports;
        let mut seen_phantom_names: HashSet<String> = combined_phantoms
            .iter()
            .map(|p| p.package_name.clone())
            .collect();
        for extra in crate::intelligence::detect_missing_transitive_types_phantoms(
            project_dir,
            &imports_for_phantom_check,
            &declared_name_set,
            &excluded_for_extra,
            &installed_names,
        )
        .into_iter()
        .chain(
            crate::intelligence::detect_browser_polyfill_builtin_phantoms(
                project_dir,
                &imports_for_phantom_check,
                &declared_name_set,
                &excluded_for_extra,
                &installed_names,
            ),
        ) {
            if seen_phantom_names.insert(extra.package_name.clone()) {
                combined_phantoms.push(extra);
            }
        }
        combined_phantoms.sort_by(|a, b| {
            b.import_count
                .cmp(&a.import_count)
                .then_with(|| a.package_name.cmp(&b.package_name))
        });
        let reportable_phantoms: Vec<&crate::intelligence::PhantomImport> =
            combined_phantoms.iter().collect();

        if !reportable_phantoms.is_empty() && !expectations.suppress_phantom_warning {
            eprintln!();
            let member_label = if policy_project_dir != project_dir {
                let rel_member = project_dir
                    .strip_prefix(policy_project_dir)
                    .unwrap_or(project_dir)
                    .display()
                    .to_string();
                match pkg.name.as_deref() {
                    Some(name) => format!(" in {name} ({rel_member})"),
                    None => format!(" in {rel_member}"),
                }
            } else {
                String::new()
            };
            install_ui::warn_untrusted(&format!(
                "{} phantom dependency import(s) detected{member_label}:",
                reportable_phantoms.len()
            ));
            for phantom in reportable_phantoms.iter().take(5) {
                let rel_file = phantom
                    .file
                    .strip_prefix(project_dir)
                    .unwrap_or(&phantom.file);
                eprintln!(
                    "{}",
                    crate::install_ui::terminal_line!(
                        "    {} ({}:{})",
                        install_ui::bold(&phantom.package_name),
                        install_ui::dim(&rel_file.display().to_string()),
                        phantom.line,
                    )
                );
                if let Some(via) = &phantom.available_via {
                    eprintln!(
                        "{}",
                        crate::install_ui::terminal_line!("      {}", install_ui::dim(via))
                    );
                }
                if extra_declared_set.contains(phantom.package_name.as_str()) {
                    eprintln!(
                        "{}",
                        crate::install_ui::terminal_line!(
                            "      {}",
                            install_ui::dim(
                                "Declared in source package.json but omitted from deploy output by the selected dependency mode (e.g. --prod, --dev, or --no-optional)"
                            )
                        )
                    );
                } else {
                    let fix_cmd = if phantom.package_name.starts_with("@types/") {
                        format!("lpm install -D {}", phantom.package_name)
                    } else {
                        format!("lpm install {}", phantom.package_name)
                    };
                    eprintln!(
                        "{}",
                        crate::install_ui::terminal_line!(
                            "      Fix: {}",
                            install_ui::dim(&fix_cmd)
                        )
                    );
                }
            }
            if reportable_phantoms.len() > 5 {
                eprintln!("    ... and {} more", reportable_phantoms.len() - 5);
            }
        }

        // Import verification (only in strict mode)
        if strict_deps == "strict" {
            let verification = crate::intelligence::verify_imports_from_imports(
                &imports_for_phantom_check,
                &installed_names,
                &deps,
            );
            if !verification.unresolved.is_empty() {
                eprintln!();
                install_ui::warn_untrusted(&format!(
                    "{} import(s) will fail at runtime:",
                    verification.unresolved.len()
                ));
                for unresolved in &verification.unresolved {
                    let rel_file = unresolved
                        .file
                        .strip_prefix(project_dir)
                        .unwrap_or(&unresolved.file);
                    eprintln!(
                        "{}",
                        crate::install_ui::terminal_line!(
                            "    {}:{} → {}",
                            install_ui::dim(&rel_file.display().to_string()),
                            unresolved.line,
                            install_ui::bold(&format!("import \"{}\"", unresolved.specifier)),
                        )
                    );
                    eprintln!(
                        "{}",
                        crate::install_ui::terminal_line!(
                            "      {}",
                            install_ui::dim(&unresolved.suggestion)
                        )
                    );
                }
            }
        }
    }

    if strict_deps != "loose" && !json_output {
        // Quality warnings for LPM packages (always active outside loose/json mode,
        // even when advisory phantom source scanning is skipped in frozen installs).
        let lpm_packages: Vec<(String, String)> = packages
            .iter()
            .filter(|p| p.is_lpm)
            .map(|p| (p.name.clone(), p.version.clone()))
            .collect();

        if !reserve_stdout && !lpm_packages.is_empty() {
            let quality_threshold = pkg
                .lpm
                .as_ref()
                .and_then(|l| l.strict_deps.as_deref()) // reuse as quality gate
                .map_or(30, |_| 50u32); // default: only warn below 30

            // Use the injected client directly so empty bearer tokens are
            // filtered and refresh-eligible sessions are preserved.
            let warnings = crate::intelligence::check_install_quality(
                client,
                &lpm_packages,
                quality_threshold,
            )
            .await;

            for warning in &warnings {
                let icon = match warning.severity {
                    crate::intelligence::WarningSeverity::Critical => "✗".to_string(),
                    crate::intelligence::WarningSeverity::Warning => "!".to_string(),
                    crate::intelligence::WarningSeverity::Info => "ℹ".to_string(),
                };
                println!(
                    "  {icon} {}@{}: {}",
                    lpm_common::sanitize_terminal_inline(&warning.package_name),
                    lpm_common::sanitize_terminal_inline(&warning.version),
                    lpm_common::sanitize_terminal_inline(&warning.message)
                );
            }
        }
    }

    if !json_output && !reserve_stdout && !no_security_summary {
        let all_packages: Vec<crate::security_check::SecuritySummaryPackage> = packages
            .iter()
            .map(|package| crate::security_check::SecuritySummaryPackage {
                instance_id: package.instance_id,
                name: package.name.clone(),
                version: package.version.clone(),
                source: package.source.clone(),
                integrity: package.integrity.clone(),
                is_lpm: package.is_lpm,
            })
            .collect();
        crate::security_check::post_install_security_summary(
            client,
            &all_packages,
            &link_result.materialized,
            security_analysis_policy,
            false,
            verbose,
            fetch_lpm_security_insights,
        )
        .await;
    }

    let package_skills = !offline && !no_skills;
    let dependency_skills = if package_skills {
        selected_package_skills(&packages)?
    } else {
        Vec::new()
    };
    let direct = dependency_skills.iter().map(|(name, _)| *name).collect();
    install_warnings.extend(
        install_project_skills(ProjectSkills {
            client,
            project_dir,
            dependencies: &dependency_skills,
            direct: &direct,
            package_skills,
            managed_skills: restore_managed_skills,
            json_output,
        })
        .await,
    );

    if !pre_fetch_structured_warnings.is_empty() {
        structured_warnings.extend(pre_fetch_structured_warnings);
    }
    let mut finalized_in_pipeline = manifest_finalizer.as_ref().is_some_and(|finalizer| {
        finalizer
            .finalized
            .load(std::sync::atomic::Ordering::Acquire)
    });
    if let Some(ref finalizer) = manifest_finalizer {
        let doc_mutated = if !finalized_in_pipeline {
            let mut direct_versions = packages_for_lockfile
                .as_deref()
                .map(collect_direct_versions)
                .unwrap_or_default();
            direct_versions.extend(collect_direct_versions(&packages));
            direct_versions.extend(workspace::declared_member_versions(
                &workspace_member_deps,
                &own_workspace_peers.declared,
            ));
            let finalized =
                manifest::finalize_packages_in_manifest_with_catalog_policy_changed_with_hook(
                    finalizer.staged,
                    &direct_versions,
                    finalizer.save_flags,
                    finalizer.save_config,
                    finalizer.catalog_policy,
                    json_output,
                    |bytes| finalizer.rebase_rollback_snapshot(bytes),
                    || finalizer.mark_manifest_written(),
                )?;
            structured_warnings.extend(finalized.warnings);
            if finalized.concurrent_dep_drift {
                concurrent_manifest_dep_drift = true;
            }
            finalized.doc_mutated
        } else if let Some(ref pre_fetch) = pre_fetch_written_manifest.take() {
            let reconciled = manifest::reconcile_post_fetch_concurrent_manifest_edit(
                finalizer.staged,
                pre_fetch,
                json_output,
                |bytes| finalizer.rebase_rollback_snapshot(bytes),
            )?;
            structured_warnings.extend(reconciled.warnings);
            if reconciled.concurrent_dep_drift {
                concurrent_manifest_dep_drift = true;
            }
            reconciled.doc_mutated
        } else {
            false
        };
        let cleaned = if finalizer.cleanup_unused_catalogs {
            cleanup_unused_catalogs_after_install_with_hook(project_dir, |written_path| {
                if catalog::same_manifest_path(written_path, &finalizer.staged.pkg_json_path) {
                    finalizer.mark_manifest_written();
                } else {
                    finalizer.mark_disk_mutated();
                }
            })?
        } else {
            false
        };
        if (doc_mutated || cleaned) && !concurrent_manifest_dep_drift {
            manifest::refresh_finalized_manifest_lockfile_state(
                client,
                &route_table,
                project_dir,
                &pkg_json_path,
                workspace.as_deref(),
                cleaned,
                auto_install_peers,
                packages_for_lockfile.as_deref().unwrap_or(&packages),
                &applied_overrides,
                &mut override_catalog_resolutions,
                &mut current_importer_snapshot,
                &mut catalog_resolutions,
                &mut dependency_catalog_resolution_count,
                &mut override_set,
            )
            .await?;
        }
        finalized_in_pipeline = true;
        finalizer
            .finalized
            .store(true, std::sync::atomic::Ordering::Release);
    }

    let linked_member_versions: HashMap<String, String> = workspace_member_deps
        .iter()
        .map(|member| (member.link_name.clone(), member.version.clone()))
        .collect();
    let repaired_integrities: HashMap<String, String> = if repaired_integrity_keys.is_empty() {
        HashMap::new()
    } else {
        packages_for_lockfile
            .as_deref()
            .unwrap_or(&packages)
            .iter()
            .filter_map(|p| {
                let key = install_pkg_key(p);
                if !repaired_integrity_keys.contains(&key) {
                    return None;
                }
                let sri = p.integrity.as_ref()?;
                Some((key, sri.clone()))
            })
            .collect()
    };
    let record_publish_times = before_cutoff_nanos.is_some()
        || effective_min_age_secs > 0
        || release_age_checks_locked_versions
        || verify_registry_signatures
        || resolver_trust_policy.is_no_downgrade();
    let lockfile_write_result = lockfile::run_online_lockfile_write_phase_with_publish_time_policy(
        OnlineLockfileWritePhaseInput {
            project_dir,
            lockfile_path: &lockfile_path,
            used_lockfile,
            resolved_with,
            auto_isolated_peer_conflicts,
            packages_for_lockfile: packages_for_lockfile.as_deref().unwrap_or(&packages),
            deps: &deps,
            ambient_peer_installs_for_lockfile: &ambient_peer_installs_for_lockfile,
            removed_peers_for_lockfile: &removed_peers_for_lockfile,
            catalog_resolutions: &catalog_resolutions,
            dependency_catalog_resolution_count,
            linked_member_versions: &linked_member_versions,
            override_catalog_resolutions: &override_catalog_resolutions,
            applied_overrides: &applied_overrides,
            current_lockfile_patches: &current_lockfile_patches,
            current_importer_snapshot: &current_importer_snapshot,
            verified_provenance: &verified_provenance_for_lockfile,
            frozen_lockfile_active,
            fast_path_lockfile,
            fresh_urls: &fresh_urls,
            proven_pins: &proven_pins,
            repaired_integrities: &repaired_integrities,
            unrecordable_tarball_hints: gate_stats
                .query_string
                .load(std::sync::atomic::Ordering::Relaxed),
            obsolete_binary_lockfile,
            skip_write_when_unchanged: expectations.dedupe_options.is_some(),
            json_output,
        },
        record_publish_times,
    )?;
    drop(packages_for_lockfile);
    let wf_tail_lockfile_write_ms = lockfile_write_result.write_ms;
    let wf_tail_lockfile_write_count = lockfile_write_result.write_count;
    if wf_tail_lockfile_write_count > 0
        && !workspace_lockfile::active()
        && standalone_lockfile_is_migrated
    {
        lpm_migrate::remove_migrate_pins(project_dir);
        if let Some(pre) = pre_migrate_locked_versions.as_ref()
            && let Some(committed) = lockfile_write_result.committed_lockfile.as_ref()
        {
            let post = locked_version_map_from_lockfile(committed);
            let (kept, changed, changed_entries) = compute_locked_version_retention(pre, &post);
            if kept > 0 || changed > 0 {
                let detail = format_changed_version_detail(&changed_entries);
                crate::install_ui::done_untrusted(&format!(
                    "Migrated lockfile finalized · {kept} kept, {changed} changed{detail}"
                ));
            }
        }
    }
    if let Some(opts) = expectations.dedupe_options.as_ref() {
        opts.linked_node_modules
            .store(true, std::sync::atomic::Ordering::Relaxed);
        if lockfile_write_result.write_count > 0 && !workspace_lockfile::active() {
            opts.updated_lockfile
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        if !workspace_lockfile::active()
            && let Some(slot) = opts.captured_lockfile.as_ref()
            && let Some(committed) = lockfile_write_result.committed_lockfile.as_ref()
        {
            *slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::clone(committed));
        }
    }

    if auto_build_attempted {
        workspace_lockfile::validate_active_frozen_preflight()?;
    }
    let OnlineAutoBuildPhaseResult {
        blocked_capture,
        bin_linked,
        optional_failures,
        omitted_optional_indices,
    } = run_online_auto_build_phase(OnlineAutoBuildPhaseInput {
        project_dir,
        policy_project_dir,
        packages: &packages,
        link_targets: &link_targets,
        package_name: pkg.name.as_deref(),
        store: &store,
        lpm_root,
        store_version,
        object_integrity_policy,
        linker_mode,
        compatibility_bin_names,
        authoritative_peer_context: !used_lockfile || lockfile_peer_context_authoritative,
        v2_plan: v2_plan.as_deref(),
        json_output,
        no_sandbox,
        strict_sandbox,
        auto_build_attempted,
        effective_policy: lifecycle_effective_policy,
        advisor_session: advisor_session.as_ref(),
        blocked_capture,
        capture_packages: &capture_packages,
        policy: &policy,
        blocked_set_metadata: &blocked_set_metadata,
        requested_capabilities: &install_requested_capabilities,
        user_bound: &install_user_bound,
        trusted_dependencies_override: expectations.trusted_dependencies_override.as_ref(),
    })
    .await?;
    drop(v2_plan);
    drop(link_targets);
    let filtered_packages_after_optional: Option<Vec<InstallPackage>> =
        if optional_failures.is_empty() && omitted_optional_indices.is_empty() {
            None
        } else {
            for opt_fail in &optional_failures {
                install_warnings.push(opt_fail.warning_message());
                structured_warnings.push(opt_fail.structured_warning_json());
            }
            Some(
                packages
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| !omitted_optional_indices.contains(idx))
                    .map(|(_, pkg)| pkg.clone())
                    .collect(),
            )
        };
    let effective_packages: &[InstallPackage] = filtered_packages_after_optional
        .as_deref()
        .unwrap_or(&packages);
    if let Some(bin_linked) = bin_linked {
        link_result.bin_linked = bin_linked;
        // The relink after the build reconciled node_modules, which drops
        // the links made after linking.
        link_workspace_members(project_dir, &workspace_member_deps, &own_workspace_peers)?;
    }

    // persist `.lpm/overrides-state.json`. Three
    // cases:
    // 1. Override set is non-empty → write the fresh state (or, on the
    // lockfile fast path, preserve the previously-recorded apply
    // trace so `lpm graph --why` doesn't go blind).
    // 2. Override set is empty AND a stale state file exists → delete
    // it so introspection commands don't pick up old data.
    // 3. Override set is empty AND no state file → no-op.
    if !override_set.is_empty() {
        let state = if used_lockfile {
            // Lockfile fast path: nothing was re-resolved, so preserve
            // whatever the previous fresh-resolve recorded.
            let prior_applied = prior_overrides_state
                .as_ref()
                .map(|s| s.applied.clone())
                .unwrap_or_default();
            overrides_state::OverridesState::capture_preserving_applied(
                &override_set,
                prior_applied,
            )
        } else {
            overrides_state::OverridesState::capture(&override_set, applied_overrides.clone())
        };
        if let Err(e) = overrides_state::write_state(project_dir, &state) {
            tracing::warn!("failed to write overrides-state.json: {e}");
        }
    } else if prior_overrides_state.is_some()
        && let Err(e) = overrides_state::delete_state(project_dir)
    {
        tracing::warn!("failed to delete stale overrides-state.json: {e}");
    }

    // persist `.lpm/patch-state.json`.
    // invariant : preserve the prior `applied` trace on
    // idempotent reruns so `lpm graph --why` doesn't lose provenance
    // when an install does no work. See `persist_patch_state`.
    persist_patch_state(
        project_dir,
        &current_patches,
        &prior_patch_state,
        &applied_patches,
    );

    let catalogs_cleaned = if cleanup_catalogs_in_pipeline {
        cleanup_unused_catalogs_after_install(project_dir)?
    } else {
        false
    };

    // Audit-after-install: run a silent audit pass and stash the
    // resulting counts. Both the JSON envelope and the human Done
    // block consume `audit_summary_for_envelope` below; computing
    // once here keeps the two surfaces in sync.
    //
    // Failure mode: never fails the install — audit findings are
    // informational only, per the opt-in contract. Errors degrade to
    // `None` and the install pipeline carries on. The error is logged
    // for operators tailing `LPM_LOG`.
    let audit_summary_for_envelope: Option<host::InstallAuditSummary> = if audit_after_install {
        let audit_start = std::time::Instant::now();
        let summary = if maybe_test_audit_after_install_should_fail() {
            tracing::warn!(
                "audit-after-install failed: test-injected failure \
                 (LPM_TEST_AUDIT_AFTER_INSTALL_FAIL=1)"
            );
            None
        } else {
            match host::install_host()
                .run_audit_install_summary(client, project_dir, store_version)
                .await
            {
                Ok(opt) => opt,
                Err(e) => {
                    tracing::warn!("audit-after-install failed: {e}");
                    None
                }
            }
        };
        wf_tail_audit_after_install_ms = audit_start.elapsed().as_millis();
        summary
    } else {
        None
    };

    let attribution = report_pool_install_attribution(
        arc_client.as_ref(),
        &packages,
        install_accounting,
        json_output && emit_install_report,
    )
    .await;
    install_warnings.extend(attribution.warning);
    let completion = attribution.completion;

    // Settle monitor-mode verdicts after independent tail work (patches,
    // lifecycle prepare, skills, lockfile write, state persistence) so slow
    // verdict responses overlap with the entire install tail. Enforce-mode
    // verdicts already settled before downloads began.
    let npm_firewall_stats = npm_firewall.settle(json_output).await?;
    if let Some(report) = &expectations.firewall_bypass_report {
        report.record(&npm_firewall_stats);
    }
    let elapsed = start.elapsed();

    // An unconfirmed attribution is the command's error, so the install
    // reports nothing of its own: `--json` prints only that error.
    if emit_install_report && completion.is_confirmed() {
        let staged_add_names: Option<Vec<String>> = manifest_finalizer.as_ref().map(|finalizer| {
            finalizer
                .staged
                .entries
                .iter()
                .filter(|entry| !matches!(entry.kind, manifest::StagedKind::Skipped))
                .map(|entry| entry.name.clone())
                .collect()
        });
        emit_online_install_report(OnlineInstallReportInput {
            project_dir,
            lockfile_path: &lockfile_path,
            packages: effective_packages,
            warnings: &install_warnings,
            structured_warnings: &structured_warnings,
            downloaded,
            cached,
            link_result: &link_result,
            used_lockfile,
            elapsed,
            emit_timing,
            json_output,
            target_set,
            workspace_member_deps: &workspace_member_deps,
            own_workspace_peers: &own_workspace_peers,
            applied_overrides: &applied_overrides,
            override_set: &override_set,
            peer_warnings: &peer_warnings,
            peer_conflicts: &peer_conflicts,
            current_patches: &current_patches,
            current_patch_fingerprint: &current_patch_fingerprint,
            applied_patches: &applied_patches,
            unused_patches: &unused_patches,
            blocked_capture: &blocked_capture,
            install_provenance_status_map: &install_provenance_status_map,
            audit_summary_for_envelope: &audit_summary_for_envelope,
            force_security_floor,
            timing_detail_mode,
            resolve_ms,
            fetch_ms,
            link_ms,
            npm_firewall_stats: &npm_firewall_stats,
            socket_verdicts: &socket_verdicts,
            policy_extension_stats: &policy_extension_stats,
            gate_stats: gate_stats.as_ref(),
            wf_setup_ms,
            wf_resolve_end_ms,
            wf_materialization_wait_ms,
            wf_commit_wait_ms,
            wf_fetch_start_ms,
            wf_fetch_end_ms,
            wf_link_start_ms,
            wf_link_end_ms,
            wf_link_await_ms,
            wf_link_finalize_ms,
            wf_link_reconcile_ms,
            wf_link_root_symlinks_ms,
            wf_link_compatibility_ms,
            wf_link_bin_shims_ms,
            wf_setup_install_state_ms,
            wf_setup_route_table_ms,
            wf_tail_blocked_metadata_ms,
            wf_tail_trust_snapshot_ms,
            wf_tail_lockfile_write_ms,
            wf_tail_lockfile_write_count,
            wf_tail_audit_after_install_ms,
            registry_signature_timings: &registry_signature_timings,
            provenance_timings: &provenance_timings,
            fetch_stage_timings,
            fetch_breakdown,
            walker_summary_final: &walker_summary_final,
            streaming_metrics: &streaming_metrics,
            initial_batch_ms,
            resolver_stage_timing: &resolver_stage_timing,
            platform_skipped,
            spec_stats,
            v2_link_task_timings,
            slow_package_timings: &slow_package_timings,
            pre_install_direct_versions: &pre_install_direct_versions,
            staged_add_names: staged_add_names.as_deref(),
            latest_versions: &latest_versions,
            is_add_invocation,
            verbose,
        });
    }

    if !reserve_stdout && policy_project_dir == project_dir {
        let hint_baseline = (!json_output && !blocked_capture.state.blocked_packages.is_empty())
            .then(get_baseline_index)
            .flatten();
        maybe_emit_post_install_lifecycle_hint(
            lpm_root,
            &packages,
            &policy,
            project_dir,
            script_policy_override,
            &install_requested_capabilities,
            &install_user_bound,
            &blocked_capture,
            hint_baseline,
            json_output,
        )?;
    }

    // Write install-hash so `lpm dev` knows deps are up to date.
    // uses the shared compute_install_hash from install_state.
    // Must re-read because save semantics may have modified both
    // package.json and lpm.lock during install (e.g., replacing "*" with "^4.3.6").
    //
    // delegated to `write_install_hash`, which also captures
    // manifest mtimes into the v2 file format so the next up-to-date
    // check can take the mtime fast path.
    if skipped_optional_downloads || concurrent_manifest_dep_drift {
        // Skip recording an up-to-date install-hash, omit-state, or workspace
        // sync-noop record when optional packages were transiently skipped or
        // `package.json` dependencies changed concurrently, so the next install
        // reconciles cleanly instead of reporting up-to-date.
        let _ = std::fs::remove_file(project_dir.join(".lpm").join("install-hash"));
        crate::install_state::remove_omit_install_state(project_dir);
        workspace::mark_recursive_install_records_withheld();
    } else if omit_policy.is_default() {
        let proof_context = if !catalogs_cleaned
            && (direct_versions_out.is_none() || finalized_in_pipeline)
            && policy_project_dir == project_dir
        {
            let parsed_lockfile = if !auto_build_attempted {
                lockfile_write_result
                    .committed_lockfile
                    .as_deref()
                    .zip(lockfile_write_result.committed_stamp)
            } else {
                None
            };
            Some(PostInstallSyncNoopProofContext {
                routes: &route_table,
                auto_install_peers,
                resolution_mode,
                parsed_lockfile,
            })
        } else {
            None
        };
        write_post_install_hash_with_proof(
            project_dir,
            linker_mode,
            object_integrity_policy,
            security_analysis_policy,
            dependency_engine_policy.as_ref(),
            release_age_policy_key.as_deref(),
            Some(recorded_security_verification_key),
            proof_context,
        );
        crate::install_state::remove_omit_install_state(project_dir);
    } else if !workspace::withhold_install_record(project_dir) {
        crate::install_state::record_omit_install_state(
            project_dir,
            omit_policy,
            linker_mode,
            object_integrity_policy,
            security_analysis_policy,
            resolution_mode,
            Some(recorded_security_verification_key),
        );
    }

    // Register the project in the machine-global known-projects registry.
    // `lpm cache prune` walks this set to
    // determine which v2-store link entries are reachable. Errors are
    // logged + dropped: the registry is non-load-bearing (prune
    // degrades gracefully without it) so a flaky write must never
    // block a successful install.
    if workspace_materialization::current().is_none()
        && let Err(e) =
            lpm_common::known_projects::register(&lpm_root.known_projects(), project_dir)
    {
        tracing::debug!("failed to register project in known-projects registry: {e}");
    }

    // Invariant: surface the direct-dep version map
    // for callers (`run_add_packages`, `run_install_filtered_add`) that
    // need to finalize a placeholder-staged manifest entry. The map
    // contains ONLY entries where `is_direct == true`, so transitive
    // collisions on the same name are impossible by construction.
    if let Some(out) = direct_versions_out {
        out.extend(collect_direct_versions(&packages));
        out.extend(workspace::declared_member_versions(
            &workspace_member_deps,
            &own_workspace_peers.declared,
        ));
    }

    if !workspace_resolution::active() {
        let _ = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            client.flush_pending_cache_writes(),
        )
        .await;
    }

    Ok(completion)
}

/// Keep one install report across the install pipeline and its root
/// lifecycle, and write the trust snapshots the install staged only once
/// both finish.
pub async fn with_deferred_report<F>(future: F) -> Result<(), LpmError>
where
    F: std::future::Future<Output = Result<InstallCompletion, LpmError>>,
{
    let capture = report_capture::new_capture();
    let completion =
        crate::trust_snapshot::scope_install(report_capture::scope(capture.clone(), future))
            .await?;
    if let Some(report) = report_capture::take(&capture) {
        report_capture::emit_install_json(&report);
    }
    completion.into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
}

fn is_unbounded_lowest_direct_range(spec: &str) -> bool {
    let trimmed = spec.trim();
    let range_text = match lpm_resolver::ranges::parse_npm_alias(trimmed) {
        Some(alias) => alias.range,
        None => trimmed.to_string(),
    };
    let range_trimmed = range_text.trim();
    if range_trimmed.is_empty() {
        return true;
    }
    if range_trimmed.starts_with("workspace:")
        || lpm_resolver::specifier::local_file_specifier_path(range_trimmed).is_some()
        || range_trimmed.starts_with("link:")
        || range_trimmed.starts_with("http://")
        || range_trimmed.starts_with("https://")
        || range_trimmed.starts_with("git+")
        || range_trimmed.starts_with("github:")
    {
        return false;
    }
    range_trimmed.split("||").any(|branch| {
        let branch = branch.trim();
        if branch.is_empty() {
            return true;
        }
        let all_wild = branch
            .split('.')
            .all(|part| part == "*" || part.eq_ignore_ascii_case("x"));
        if all_wild {
            return true;
        }
        // Under lowest-direct, a branch is lower-unbounded when it specifies
        // only an upper comparator (`<1.5.0`, `< 1.5.0`, `<=2.0.0`) with no lower bound.
        let has_upper = branch.contains('<');
        let mut prev_is_upper_op = false;
        let has_plain_version_bound = branch.split_whitespace().any(|token| {
            if token == "<" || token == "<=" {
                prev_is_upper_op = true;
                return false;
            }
            if prev_is_upper_op {
                prev_is_upper_op = false;
                return false;
            }
            let token = token.trim_start_matches('=');
            token.starts_with(|c: char| c.is_ascii_digit())
        });
        let has_lower = branch.contains('>')
            || branch.contains('^')
            || branch.contains('~')
            || branch.contains(" - ")
            || has_plain_version_bound;
        has_upper && !has_lower
    })
}

fn warn_lowest_direct_unbounded_ranges(
    direct_deps: &HashMap<String, String>,
    resolution_mode: lpm_resolver::ResolutionMode,
    json_output: bool,
) {
    if resolution_mode != lpm_resolver::ResolutionMode::LowestDirect || json_output {
        return;
    }
    let mut unbounded: Vec<(&str, &str)> = direct_deps
        .iter()
        .filter_map(|(name, spec)| {
            let trimmed = spec.trim();
            is_unbounded_lowest_direct_range(trimmed).then_some((name.as_str(), trimmed))
        })
        .collect();
    if unbounded.is_empty() {
        return;
    }
    unbounded.sort_unstable_by_key(|(name, _)| *name);
    let preview = unbounded
        .iter()
        .take(5)
        .map(|(name, spec)| format!("{name} ({spec})"))
        .collect::<Vec<_>>()
        .join(", ");
    let suffix = if unbounded.len() > 5 {
        format!(" and {} more", unbounded.len() - 5)
    } else {
        String::new()
    };
    output::warn(&format!(
        "resolution-mode=lowest-direct selects the lowest matching version for unbounded direct ranges: {preview}{suffix}"
    ));
}

fn collect_own_required_registry_peers(
    pkg: &lpm_workspace::PackageJson,
    deps: &HashMap<String, String>,
    own_workspace_peers: &workspace::OwnWorkspacePeers,
    workspace: Option<&lpm_workspace::Workspace>,
) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let self_name = pkg.name.as_deref();
    let catalogs = workspace.map_or(&pkg.catalogs, |ws| &ws.root_package.catalogs);
    for (peer_name, raw_spec) in &pkg.peer_dependencies {
        if self_name == Some(peer_name.as_str())
            || deps.contains_key(peer_name)
            || pkg.dependencies.contains_key(peer_name)
            || pkg.dev_dependencies.contains_key(peer_name)
            || pkg.optional_dependencies.contains_key(peer_name)
            || own_workspace_peers
                .links
                .iter()
                .any(|link| link.link_name == *peer_name)
            || pkg
                .peer_dependencies_meta
                .get(peer_name)
                .is_some_and(|meta| meta.optional)
        {
            continue;
        }
        let resolved_spec = if raw_spec.trim().starts_with("catalog:") {
            match lpm_workspace::resolve_catalog_reference(peer_name, raw_spec, catalogs) {
                Ok(Some(resolved)) => resolved.to_owned(),
                _ => continue,
            }
        } else {
            raw_spec.clone()
        };
        if matches!(
            lpm_resolver::Specifier::parse(&resolved_spec),
            Ok(lpm_resolver::Specifier::SemverRange(_) | lpm_resolver::Specifier::NpmAlias { .. })
        ) {
            out.insert(peer_name.clone(), resolved_spec);
        }
    }
    out
}

pub fn locked_version_map_from_lockfile(
    lockfile: &lpm_lockfile::Lockfile,
) -> std::collections::BTreeMap<String, std::collections::BTreeSet<String>> {
    let mut map: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        std::collections::BTreeMap::new();
    for pkg in lockfile
        .packages
        .iter()
        .chain(lockfile.workspace_packages.values())
    {
        map.entry(pkg.name.clone())
            .or_default()
            .insert(pkg.version.clone());
    }
    map
}

pub fn compute_locked_version_retention(
    pre: &std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    post: &std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
) -> (usize, usize, Vec<String>) {
    let mut kept = 0usize;
    let mut changed = 0usize;
    let mut changed_entries: Vec<String> = Vec::new();
    for (name, pre_versions) in pre {
        let post_versions = post.get(name);
        let mut removed: Vec<&str> = Vec::new();
        for version in pre_versions {
            if post_versions.is_some_and(|vs| vs.contains(version)) {
                kept += 1;
            } else {
                removed.push(version.as_str());
            }
        }
        if removed.is_empty() {
            continue;
        }
        changed += removed.len();
        let added: Vec<&str> = post_versions
            .map(|post_vs| {
                post_vs
                    .iter()
                    .filter(|v| !pre_versions.contains(*v))
                    .map(String::as_str)
                    .collect()
            })
            .unwrap_or_default();
        if added.is_empty() {
            changed_entries.push(format!("{name} {} (removed)", removed.join("/")));
        } else {
            changed_entries.push(format!(
                "{name} {} -> {}",
                removed.join("/"),
                added.join("/")
            ));
        }
    }
    (kept, changed, changed_entries)
}

pub fn format_changed_version_detail(changed_names: &[String]) -> String {
    if changed_names.is_empty() {
        return String::new();
    }
    const MAX_NAMED: usize = 8;
    let shown: Vec<&str> = changed_names
        .iter()
        .take(MAX_NAMED)
        .map(String::as_str)
        .collect();
    if changed_names.len() > MAX_NAMED {
        format!(
            " ({}, +{} more)",
            shown.join(", "),
            changed_names.len() - MAX_NAMED
        )
    } else {
        format!(" ({})", shown.join(", "))
    }
}

fn should_propagate_cross_arch_runtime_error(error: &LpmError) -> bool {
    matches!(
        error,
        LpmError::Lockfile(_) | LpmError::InstallPolicy(_) | LpmError::IntegrityMismatch { .. }
    ) || lpm_runtime::download::is_locked_checksum_or_sidecar_error(error)
}

fn filter_edge_pins_for_override_drift(
    edge_pins: Arc<lpm_resolver::EdgePinSet>,
    changed_override_set: Option<&validation::ChangedOverrides>,
    lockfile_is_migrated: bool,
    override_drift: &lockfile::OverrideDrift,
) -> Option<Arc<lpm_resolver::EdgePinSet>> {
    if !lockfile_is_migrated
        && matches!(
            override_drift,
            lockfile::OverrideDrift::LocalFingerprint { .. } | lockfile::OverrideDrift::Unrecorded
        )
    {
        return None;
    }
    match changed_override_set {
        Some(validation::ChangedOverrides::DropAll) => None,
        Some(validation::ChangedOverrides::Diff { locked, current }) => {
            Some(Arc::new(edge_pins.with_override_diff(locked, current)))
        }
        None => Some(edge_pins),
    }
}

#[cfg(test)]
mod lowest_direct_range_warning_tests {
    use super::is_unbounded_lowest_direct_range;

    #[test]
    fn flags_lower_unbounded_and_spaced_upper_ranges_while_skipping_bounded_specs() {
        for unbounded in [
            "*",
            "x",
            "X",
            "*.x",
            "",
            "<1.5.0",
            "< 1.5.0",
            "<=2",
            "<= 2.0.0",
            "^1.0.0 || <2.0.0",
            "^1.0.0 || < 2.0.0",
            "npm:pkg@< 2.0.0",
        ] {
            assert!(
                is_unbounded_lowest_direct_range(unbounded),
                "expected `{unbounded}` to be flagged as lower-unbounded"
            );
        }

        for bounded in [
            "^1.0.0",
            "~1.2.0",
            ">=1.0.0",
            ">=1.0.0 <2.0.0",
            ">= 1.0.0 < 2.0.0",
            "1.x",
            "1.0.0",
            "=1.0.0",
            "1.0.0 - 2.0.0",
            "latest",
            "next",
            "workspace:*",
            "file:./local",
        ] {
            assert!(
                !is_unbounded_lowest_direct_range(bounded),
                "expected `{bounded}` not to be flagged as lower-unbounded"
            );
        }
    }

    #[tokio::test]
    async fn maybe_scope_target_platform_overrides_enclosing_install_scope() {
        let outer = lpm_common::platform::TargetPlatform::new("darwin", "arm64", None);
        let refreshed = lpm_common::platform::TargetPlatform::new("darwin", "x64", None);

        lpm_common::platform::scope_target_platform(outer, async {
            assert_eq!(
                lpm_common::platform::current_scoped_target_platform(),
                Some(outer)
            );
            let kept = super::maybe_scope_target_platform(None, async {
                lpm_common::platform::current_scoped_target_platform()
            })
            .await;
            assert_eq!(kept, Some(outer));

            let overridden = super::maybe_scope_target_platform(Some(refreshed), async {
                lpm_common::platform::current_scoped_target_platform()
            })
            .await;
            assert_eq!(overridden, Some(refreshed));

            assert_eq!(
                lpm_common::platform::current_scoped_target_platform(),
                Some(outer)
            );
        })
        .await;
    }

    #[test]
    fn cross_arch_runtime_alignment_propagates_security_and_integrity_errors() {
        assert!(super::should_propagate_cross_arch_runtime_error(
            &lpm_common::LpmError::Runtime(
                ".nvmrc requires Node 22: failed to install Node.js 22.14.0: integrity mismatch: expected aaa, got bbb"
                    .to_string(),
            )
        ));
        assert!(super::should_propagate_cross_arch_runtime_error(
            &lpm_common::LpmError::Runtime(
                "lpm.lock pins node@22.14.0 with checksums, but checksum mismatch".to_string(),
            )
        ));
        assert!(super::should_propagate_cross_arch_runtime_error(
            &lpm_common::LpmError::IntegrityMismatch {
                subject: None,
                expected: "a".to_string(),
                actual: "b".to_string(),
            }
        ));
        assert!(super::should_propagate_cross_arch_runtime_error(
            &lpm_common::LpmError::Lockfile("corrupt lockfile".to_string())
        ));
        assert!(!super::should_propagate_cross_arch_runtime_error(
            &lpm_common::LpmError::Network("temporary offline failure".to_string())
        ));
    }

    #[test]
    fn filter_edge_pins_handles_drop_all_legacy_drift_and_migrated_unrecorded_lockfiles() {
        let parent = lpm_resolver::CanonicalKey::from_dep_name("parent");
        let parent_v = lpm_resolver::NpmVersion::parse("1.0.0").unwrap();
        let target = lpm_resolver::CanonicalKey::from_dep_name("bar");
        let v1 = lpm_resolver::NpmVersion::parse("1.0.0").unwrap();
        let mut map = lpm_resolver::EdgePinTargetedMap::default();
        map.insert((parent, parent_v, "foo".to_string(), target), vec![v1]);
        let pins = std::sync::Arc::new(lpm_resolver::EdgePinSet::from_targeted(map));

        assert!(
            super::filter_edge_pins_for_override_drift(
                std::sync::Arc::clone(&pins),
                Some(&super::validation::ChangedOverrides::DropAll),
                false,
                &super::lockfile::OverrideDrift::Lockfile,
            )
            .is_none(),
            "DropAll must fail closed and drop edge pins"
        );
        assert!(
            super::filter_edge_pins_for_override_drift(
                std::sync::Arc::clone(&pins),
                None,
                false,
                &super::lockfile::OverrideDrift::LocalFingerprint {
                    recorded: "old".to_string(),
                },
            )
            .is_none(),
            "non-migrated legacy lockfile with LocalFingerprint drift must drop edge pins"
        );
        assert!(
            super::filter_edge_pins_for_override_drift(
                std::sync::Arc::clone(&pins),
                None,
                false,
                &super::lockfile::OverrideDrift::Unrecorded,
            )
            .is_none(),
            "non-migrated legacy lockfile with Unrecorded drift must drop edge pins"
        );
        assert!(
            super::filter_edge_pins_for_override_drift(
                pins,
                None,
                true,
                &super::lockfile::OverrideDrift::Unrecorded,
            )
            .is_some(),
            "migrated lockfile with Unrecorded drift must preserve its migrated edge pins"
        );
    }
}
