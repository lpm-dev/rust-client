use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::StreamExt as _;
use lpm_common::{LpmError, PackageInstanceId, PackageName};
use lpm_lockfile::Lockfile;
use lpm_registry::{RegistryClient, RouteTable, UpstreamRoute};
use lpm_resolver::specifier::Specifier;
use lpm_resolver::{
    CanonicalKey, NpmRange, NpmVersion, PreferredVersionMap, PreferredVersionSet, ResolutionMode,
    override_selector_target_name,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::cli::args::{DedupeArgs, DedupeStrategyCli};
use crate::commands::config::GlobalConfig;
use crate::commands::install::{
    DedupeInstallOptions, FrozenLockfileMode, InstallCallerContext, InstallOmitPolicy,
    InstallOutputMode, RecursiveInstallOptions,
};
use crate::output;

#[derive(Debug, Clone, Serialize)]
struct CollapsedPackage {
    name: String,
    from_versions: Vec<String>,
    to_versions: Vec<String>,
}

struct DedupeSummary {
    success: bool,
    strategy: &'static str,
    mode: &'static str,
    changed: bool,
    already_deduplicated: bool,
    packages_before: usize,
    packages_after: usize,
    removed_instances: usize,
    duplicate_packages_before: usize,
    duplicate_packages_after: usize,
    collapsed: Vec<CollapsedPackage>,
    updated_lockfile: bool,
    linked_node_modules: bool,
    duration_ms: u64,
}

impl DedupeSummary {
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "success": self.success,
            "strategy": self.strategy,
            "mode": self.mode,
            "changed": self.changed,
            "already_deduplicated": self.already_deduplicated,
            "packages_before": self.packages_before,
            "packages_after": self.packages_after,
            "removed_instances": self.removed_instances,
            "duplicate_packages_before": self.duplicate_packages_before,
            "duplicate_packages_after": self.duplicate_packages_after,
            "collapsed_count": self.collapsed.len(),
            "collapsed": self.collapsed,
            "updated_lockfile": self.updated_lockfile,
            "linked_node_modules": self.linked_node_modules,
            "duration_ms": self.duration_ms,
        })
    }
}

fn strategy_str(strategy: DedupeStrategyCli) -> &'static str {
    match strategy {
        DedupeStrategyCli::Locked => "locked",
        DedupeStrategyCli::Highest => "highest",
    }
}

fn mode_str(args: &DedupeArgs) -> &'static str {
    if args.check {
        "check"
    } else if args.dry_run {
        "dry-run"
    } else if args.lockfile_only {
        "lockfile-only"
    } else {
        "apply"
    }
}

fn is_registry_locked_package(pkg: &lpm_lockfile::LockedPackage) -> bool {
    pkg.source
        .as_deref()
        .is_none_or(|raw| raw.starts_with("registry+"))
}

fn lockfile_package_iter(
    lockfile: &Lockfile,
) -> impl Iterator<Item = &lpm_lockfile::LockedPackage> {
    let use_workspace = !lockfile.workspace_packages.is_empty();
    lockfile
        .workspace_packages
        .values()
        .filter(move |_| use_workspace)
        .chain(lockfile.packages.iter().filter(move |_| !use_workspace))
}

fn distinct_package_version_count(lockfile: &Lockfile) -> usize {
    let mut seen: HashSet<(&str, &str, Option<&str>)> = HashSet::new();
    for pkg in lockfile_package_iter(lockfile) {
        seen.insert((
            pkg.name.as_str(),
            pkg.version.as_str(),
            pkg.source.as_deref(),
        ));
    }
    seen.len()
}

fn has_registry_duplicates(lockfile: &Lockfile) -> bool {
    let mut first_version_by_name: HashMap<&str, &str> = HashMap::new();
    for pkg in lockfile_package_iter(lockfile) {
        if !is_registry_locked_package(pkg) {
            continue;
        }
        if let Some(&prev) = first_version_by_name.get(pkg.name.as_str()) {
            if prev != pkg.version.as_str() {
                return true;
            }
        } else {
            first_version_by_name.insert(pkg.name.as_str(), pkg.version.as_str());
        }
    }
    false
}

fn registry_versions_by_name(lockfile: &Lockfile) -> BTreeMap<String, Vec<String>> {
    let mut by_name: BTreeMap<String, BTreeSet<NpmVersion>> = BTreeMap::new();
    let mut raw_fallback: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for pkg in lockfile_package_iter(lockfile) {
        if !is_registry_locked_package(pkg) {
            continue;
        }
        if let Ok(parsed) = NpmVersion::parse(&pkg.version) {
            by_name.entry(pkg.name.clone()).or_default().insert(parsed);
        } else {
            raw_fallback
                .entry(pkg.name.clone())
                .or_default()
                .insert(pkg.version.clone());
        }
    }
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, versions) in by_name {
        let sorted: Vec<String> = versions.into_iter().rev().map(|v| v.to_string()).collect();
        out.insert(name, sorted);
    }
    for (name, versions) in raw_fallback {
        out.entry(name).or_default().extend(versions);
    }
    out
}

fn build_preferred_versions(lockfile: &Lockfile) -> PreferredVersionSet {
    let mut preferred: PreferredVersionMap = PreferredVersionMap::default();
    for pkg in lockfile_package_iter(lockfile) {
        if !is_registry_locked_package(pkg) {
            continue;
        }
        if let Ok(parsed) = NpmVersion::parse(&pkg.version) {
            preferred
                .entry(CanonicalKey::from_dep_name(&pkg.name))
                .or_default()
                .push(parsed);
        }
    }
    for versions in preferred.values_mut() {
        versions.sort_unstable_by(|a, b| b.cmp(a));
        versions.dedup();
    }
    PreferredVersionSet::new(preferred)
}

fn package_has_patches_or_local_file_deps(pkg: &lpm_workspace::PackageJson) -> bool {
    if pkg
        .lpm
        .as_ref()
        .is_some_and(|lpm| !lpm.patched_dependencies.is_empty())
    {
        return true;
    }
    pkg.dependencies
        .values()
        .chain(pkg.dev_dependencies.values())
        .chain(pkg.optional_dependencies.values())
        .any(|spec| lpm_resolver::specifier::local_file_specifier_path(spec).is_some())
}

fn lockfile_matches_current_manifests(
    project_dir: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
    standalone_pkg: Option<&lpm_workspace::PackageJson>,
    lockfile: &Lockfile,
    global: &GlobalConfig,
) -> bool {
    if lockfile.metadata.lockfile_version != lpm_lockfile::LOCKFILE_VERSION {
        return false;
    }
    let global_auto_install_peers = global.get_bool("auto-install-peers");
    if let Some(ws) = workspace {
        if package_has_patches_or_local_file_deps(&ws.root_package) {
            return false;
        }
        let Ok(mode_base) = crate::resolution_mode_config::WorkspaceResolutionModeBase::load(
            &ws.root,
            Some(&ws.root_package),
            None,
            Some(global),
        ) else {
            return false;
        };
        let mut expected_importers = BTreeSet::new();
        expected_importers.insert(".".to_string());
        let Some(root_locked) = lockfile.importers.get(".") else {
            return false;
        };
        if !crate::commands::install::importer_matches_manifest_preflight(
            ".",
            &ws.root,
            &ws.root_package,
            &ws.root_package,
            Some(ws),
            root_locked,
            lockfile.metadata.scoped_peers || root_locked.scoped_peers,
            global_auto_install_peers,
            mode_base.root_resolution_mode(),
        ) {
            return false;
        }
        for member in &ws.members {
            if package_has_patches_or_local_file_deps(&member.package) {
                return false;
            }
            let importer = member
                .path
                .strip_prefix(&ws.root)
                .ok()
                .map(|rel| rel.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            if importer.is_empty() {
                return false;
            }
            let Some(locked) = lockfile.importers.get(&importer) else {
                return false;
            };
            let Ok(member_mode) = mode_base.resolve_for_member(&member.path, Some(&member.package))
            else {
                return false;
            };
            if !crate::commands::install::importer_matches_manifest_preflight(
                &importer,
                &member.path,
                &member.package,
                &ws.root_package,
                Some(ws),
                locked,
                lockfile.metadata.scoped_peers || locked.scoped_peers,
                global_auto_install_peers,
                member_mode,
            ) {
                return false;
            }
            expected_importers.insert(importer);
        }
        lockfile.importers.len() == expected_importers.len()
    } else {
        let Some(pkg) = standalone_pkg else {
            return false;
        };
        if package_has_patches_or_local_file_deps(pkg) {
            return false;
        }
        let Some(locked) = lockfile.importers.get(".") else {
            return false;
        };
        let Ok(resolution_mode) = crate::resolution_mode_config::resolve_resolution_mode(
            project_dir,
            Some(pkg),
            None,
            None,
            Some(global),
        ) else {
            return false;
        };
        lockfile.importers.len() == 1
            && crate::commands::install::importer_matches_manifest_preflight(
                ".",
                project_dir,
                pkg,
                pkg,
                None,
                locked,
                lockfile.metadata.scoped_peers || locked.scoped_peers,
                global_auto_install_peers,
                resolution_mode,
            )
    }
}

fn has_active_policy_requiring_full_check(
    project_dir: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
    standalone_pkg: Option<&lpm_workspace::PackageJson>,
    global: &GlobalConfig,
) -> bool {
    if std::env::var_os("LPM_BEFORE").is_some_and(|v| !v.is_empty()) {
        return true;
    }
    let check_release_age = |dir: &Path, pkg: Option<&lpm_workspace::PackageJson>| {
        let resolved = crate::release_age_config::ReleaseAgeResolver::resolve_config_with_context(
            global,
            pkg,
            dir,
            None,
            &[],
            true,
        );
        resolved.is_err() || resolved.is_ok_and(|cfg| cfg.minimum_release_age_secs > 0)
    };
    let check_strict_peers = |pkg: Option<&lpm_workspace::PackageJson>| {
        pkg.and_then(|p| p.lpm.as_ref())
            .and_then(|lpm| lpm.strict_peer_dependencies)
            .or_else(|| global.get_bool("strict-peer-dependencies"))
            .unwrap_or(false)
    };

    if let Some(ws) = workspace {
        if check_release_age(&ws.root, Some(&ws.root_package))
            || check_strict_peers(Some(&ws.root_package))
        {
            return true;
        }
        for member in &ws.members {
            if check_release_age(&member.path, Some(&member.package))
                || check_strict_peers(Some(&member.package))
            {
                return true;
            }
        }
    } else if check_release_age(project_dir, standalone_pkg) || check_strict_peers(standalone_pkg) {
        return true;
    }

    let policy_dir = workspace.map_or(project_dir, |ws| ws.root.as_path());
    let Ok(effective_posture) = crate::security_approval::load_effective_authorized_posture()
    else {
        return true;
    };
    let trust = crate::trust_policy_config::resolve_runtime_trust_policy_config_with_effective(
        &effective_posture,
        global,
        policy_dir,
        true,
    );
    if trust.is_err() || trust.is_ok_and(|cfg| cfg.mode.is_no_downgrade()) {
        return true;
    }
    let exotic = crate::exotic_subdeps_config::resolve_runtime_block_exotic_subdeps_with_effective(
        &effective_posture,
        global,
        policy_dir,
        true,
    );
    if exotic.is_err() {
        return true;
    }
    !matches!(
        crate::commands::install::policy_extensions::load_policy_extension_configs(global),
        Ok(configs) if configs.is_empty()
    )
}

#[allow(clippy::too_many_arguments)]
fn summarize_diff(
    old_lockfile: &Lockfile,
    new_lockfile: &Lockfile,
    strategy: DedupeStrategyCli,
    args: &DedupeArgs,
    updated_lockfile: bool,
    linked_node_modules: bool,
    duration_ms: u64,
) -> DedupeSummary {
    let packages_before = distinct_package_version_count(old_lockfile);
    let packages_after = distinct_package_version_count(new_lockfile);

    let old_versions = registry_versions_by_name(old_lockfile);
    let new_versions = registry_versions_by_name(new_lockfile);
    let duplicate_packages_before = old_versions.values().filter(|v| v.len() > 1).count();
    let duplicate_packages_after = new_versions.values().filter(|v| v.len() > 1).count();

    let mut collapsed = Vec::new();
    for (name, from_versions) in &old_versions {
        let to_slice = new_versions.get(name).map_or(&[][..], Vec::as_slice);
        if from_versions.as_slice() != to_slice {
            collapsed.push(CollapsedPackage {
                name: name.clone(),
                from_versions: from_versions.clone(),
                to_versions: to_slice.to_vec(),
            });
        }
    }
    for (name, to_versions) in &new_versions {
        if !old_versions.contains_key(name) {
            collapsed.push(CollapsedPackage {
                name: name.clone(),
                from_versions: Vec::new(),
                to_versions: to_versions.clone(),
            });
        }
    }
    collapsed.sort_by(|a, b| a.name.cmp(&b.name));

    let changed = old_lockfile != new_lockfile;
    let removed_instances = packages_before.saturating_sub(packages_after);
    let check_failed = args.check && changed;

    DedupeSummary {
        success: !check_failed,
        strategy: strategy_str(strategy),
        mode: mode_str(args),
        changed,
        already_deduplicated: !changed,
        packages_before,
        packages_after,
        removed_instances,
        duplicate_packages_before,
        duplicate_packages_after,
        collapsed,
        updated_lockfile,
        linked_node_modules,
        duration_ms,
    }
}

fn print_human_summary(summary: &DedupeSummary) {
    if !summary.changed {
        output::success(&format!(
            "Already deduplicated ({} packages, {} duplicates, {}ms)",
            summary.packages_after, summary.duplicate_packages_after, summary.duration_ms
        ));
        return;
    }

    let action = match summary.mode {
        "check" => "Deduplication needed",
        "dry-run" => "Would deduplicate",
        "lockfile-only" => "Deduplicated lockfile",
        _ => "Deduplicated",
    };
    output::info(&format!(
        "{action} ({} -> {} packages, {} removed, strategy: {})",
        summary.packages_before,
        summary.packages_after,
        summary.removed_instances,
        summary.strategy
    ));
    for item in &summary.collapsed {
        let from = if item.from_versions.is_empty() {
            "(none)".to_string()
        } else {
            item.from_versions.join(", ")
        };
        let to = if item.to_versions.is_empty() {
            "(removed)".to_string()
        } else {
            item.to_versions.join(", ")
        };
        eprintln!(
            "  {} : {} -> {}",
            lpm_common::sanitize_for_terminal(&item.name),
            lpm_common::sanitize_for_terminal(&from),
            lpm_common::sanitize_for_terminal(&to),
        );
    }
    if summary.mode == "check" {
        output::warn("Run `lpm dedupe` to update lpm.lock.");
    }
}

const DEDUPE_RANGE_FETCH_CONCURRENCY: usize = 32;
const DEDUPE_CACHE_STALENESS: Duration = Duration::from_secs(365 * 24 * 60 * 60);
const DEDUPE_RANGE_CACHE_TTL_SECS: u64 = 5 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DedupeFastClassification {
    Unchanged,
    Collapsible,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ConsumerKey {
    name: String,
    version: String,
    source: Option<String>,
    integrity: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ConsumerDepRanges {
    #[serde(default)]
    dependencies: BTreeMap<String, String>,
    #[serde(default)]
    optional_dependencies: BTreeMap<String, String>,
    #[serde(default)]
    peer_dependencies: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedConsumerDepRanges {
    expires_at_unix_secs: u64,
    ranges: ConsumerDepRanges,
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn dedupe_range_cache_dir() -> Option<PathBuf> {
    #[cfg(test)]
    std::env::var_os("LPM_HOME")?;
    let root = lpm_common::LpmRoot::from_env().ok()?;
    Some(root.cache_metadata().join("dedupe-ranges").join("v2"))
}

fn dedupe_range_cache_path(
    cache_dir: &Path,
    route_identity: &str,
    consumer: &ConsumerKey,
) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(route_identity.as_bytes());
    hasher.update(b"\0");
    hasher.update(consumer.name.as_bytes());
    hasher.update(b"\0");
    hasher.update(consumer.version.as_bytes());
    hasher.update(b"\0");
    hasher.update(consumer.source.as_deref().unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(consumer.integrity.as_deref().unwrap_or("").as_bytes());
    let digest = hex::encode(hasher.finalize());
    cache_dir.join(format!("{digest}.json"))
}

fn read_dedupe_range_cache(path: &Path) -> Option<ConsumerDepRanges> {
    let bytes =
        lpm_common::read_file_capped_nofollow(path, lpm_common::STATE_FILE_SIZE_CAP_BYTES).ok()?;
    let cached: CachedConsumerDepRanges = serde_json::from_slice(&bytes).ok()?;
    let now = unix_now_secs();
    if cached.expires_at_unix_secs <= now
        || cached.expires_at_unix_secs > now.saturating_add(DEDUPE_RANGE_CACHE_TTL_SECS)
    {
        return None;
    }
    Some(cached.ranges)
}

fn write_dedupe_range_cache(path: &Path, ranges: &ConsumerDepRanges) {
    let entry = CachedConsumerDepRanges {
        expires_at_unix_secs: unix_now_secs().saturating_add(DEDUPE_RANGE_CACHE_TTL_SECS),
        ranges: ranges.clone(),
    };
    let Ok(bytes) = serde_json::to_vec(&entry) else {
        return;
    };
    if let Some(parent) = path.parent()
        && std::fs::create_dir_all(parent).is_err()
    {
        return;
    }
    let _ = lpm_common::write_file_atomic(path, &bytes);
}

fn consumer_key_for_locked(pkg: &lpm_lockfile::LockedPackage) -> ConsumerKey {
    ConsumerKey {
        name: pkg.name.clone(),
        version: pkg.version.clone(),
        source: pkg.source.clone(),
        integrity: pkg.integrity.clone(),
    }
}

fn override_map_may_target_duplicated(
    map: &BTreeMap<String, String>,
    duplicated: &HashSet<&str>,
) -> bool {
    for key in map.keys() {
        let trimmed = key.trim();
        if trimmed.is_empty() || trimmed.contains('*') || trimmed.contains('$') {
            return true;
        }
        match override_selector_target_name(trimmed) {
            Ok(target) => {
                if duplicated.contains(target.as_str()) {
                    return true;
                }
            }
            Err(_) => return true,
        }
    }
    false
}

fn ambient_peer_entry_package_name(entry: &str) -> &str {
    if let Some(after_at) = entry.strip_prefix('@') {
        match after_at.find('@') {
            Some(idx) => &entry[..idx + 1],
            None => entry,
        }
    } else {
        entry.split_once('@').map_or(entry, |(name, _)| name)
    }
}

fn collect_importer_reachable_ids(
    importer: &lpm_lockfile::ImporterSnapshot,
    by_id: &HashMap<PackageInstanceId, &lpm_lockfile::LockedPackage>,
) -> Option<Vec<PackageInstanceId>> {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    let mut order = Vec::new();
    for root in importer.root_resolutions.values() {
        let id = root.instance_id?;
        if !by_id.contains_key(&id) {
            return None;
        }
        if visited.insert(id) {
            queue.push_back(id);
        }
    }
    while let Some(id) = queue.pop_front() {
        order.push(id);
        let pkg = by_id.get(&id)?;
        for target_id in pkg
            .dependency_targets
            .values()
            .chain(pkg.peer_targets.values())
        {
            if !by_id.contains_key(target_id) {
                return None;
            }
            if visited.insert(*target_id) {
                queue.push_back(*target_id);
            }
        }
    }
    Some(order)
}

struct PreparedDedupeGraph<'a> {
    by_id: HashMap<PackageInstanceId, &'a lpm_lockfile::LockedPackage>,
    duplicated_names: HashSet<&'a str>,
    locked_versions: HashMap<&'a str, Vec<NpmVersion>>,
    importer_reachable: Vec<(
        &'a str,
        &'a lpm_lockfile::ImporterSnapshot,
        Vec<PackageInstanceId>,
    )>,
    needed_consumers: Vec<ConsumerKey>,
}

/// Validate structural/policy safety preconditions and discover the minimal set
/// of consumer rows whose dependency ranges target a duplicated package name.
/// Returns `Ok(None)` when there are no duplicates (`Unchanged`), `Err(())`
/// when any bailout condition requires falling back to full dedupe (`Unknown`).
fn prepare_dedupe_fast_graph(lockfile: &Lockfile) -> Result<Option<PreparedDedupeGraph<'_>>, ()> {
    // Multi-importer workspaces share cross-importer root nodes and member
    // pinning rules in the full resolver, so only classify single-importer
    // lockfiles on the fast path.
    if lockfile.metadata.lockfile_version < lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES
        || lockfile.importers.len() != 1
    {
        return Err(());
    }

    let mut by_id: HashMap<PackageInstanceId, &lpm_lockfile::LockedPackage> = HashMap::new();
    let mut seen_name_version: HashSet<(&str, &str)> = HashSet::new();
    let mut versions_by_name: HashMap<&str, HashSet<&str>> = HashMap::new();
    for pkg in lockfile_package_iter(lockfile) {
        let Some(id) = pkg.instance_id else {
            return Err(());
        };
        if by_id.insert(id, pkg).is_some() {
            return Err(());
        }
        // Multiple PackageInstanceIds for the same (name, version) indicate
        // peer-split or source-split instances that full dedupe must evaluate.
        if !seen_name_version.insert((pkg.name.as_str(), pkg.version.as_str())) {
            return Err(());
        }
        versions_by_name
            .entry(pkg.name.as_str())
            .or_default()
            .insert(pkg.version.as_str());
    }

    let duplicated_names: HashSet<&str> = versions_by_name
        .iter()
        .filter(|(_, versions)| versions.len() > 1)
        .map(|(&name, _)| name)
        .collect();
    if duplicated_names.is_empty() {
        return Ok(None);
    }

    let mut locked_versions_sets: HashMap<&str, BTreeSet<NpmVersion>> = HashMap::new();
    let mut source_by_dup_name: HashMap<&str, Option<&str>> = HashMap::new();
    for pkg in lockfile_package_iter(lockfile) {
        if !duplicated_names.contains(pkg.name.as_str()) {
            continue;
        }
        if !is_registry_locked_package(pkg) {
            return Err(());
        }
        if let Some(&prev_source) = source_by_dup_name.get(pkg.name.as_str()) {
            if prev_source != pkg.source.as_deref() {
                return Err(());
            }
        } else {
            source_by_dup_name.insert(pkg.name.as_str(), pkg.source.as_deref());
        }
        let parsed = NpmVersion::parse(&pkg.version).map_err(|_| ())?;
        if parsed.is_prerelease() {
            return Err(());
        }
        locked_versions_sets
            .entry(pkg.name.as_str())
            .or_default()
            .insert(parsed);
    }

    let locked_versions: HashMap<&str, Vec<NpmVersion>> = locked_versions_sets
        .into_iter()
        .map(|(name, set)| (name, set.into_iter().collect()))
        .collect();

    if lockfile
        .ambient_peer_installs
        .iter()
        .any(|entry| duplicated_names.contains(ambient_peer_entry_package_name(entry)))
    {
        return Err(());
    }

    let mut importer_reachable = Vec::with_capacity(lockfile.importers.len());
    let mut all_reachable: HashSet<PackageInstanceId> = HashSet::with_capacity(by_id.len());
    let mut needed_consumer_set: HashSet<ConsumerKey> = HashSet::new();
    let mut needed_consumers: Vec<ConsumerKey> = Vec::new();

    for (importer_key, importer) in &lockfile.importers {
        if importer.package_extensions_fingerprint.is_some() {
            return Err(());
        }
        if importer
            .ambient_peer_installs
            .iter()
            .any(|entry| duplicated_names.contains(ambient_peer_entry_package_name(entry)))
        {
            return Err(());
        }
        if override_map_may_target_duplicated(&importer.lpm_overrides, &duplicated_names)
            || override_map_may_target_duplicated(&importer.overrides, &duplicated_names)
            || override_map_may_target_duplicated(&importer.resolutions, &duplicated_names)
            || override_map_may_target_duplicated(&importer.pnpm_overrides, &duplicated_names)
        {
            return Err(());
        }

        let reachable = collect_importer_reachable_ids(importer, &by_id).ok_or(())?;
        all_reachable.extend(reachable.iter().copied());
        for &parent_id in &reachable {
            let parent = by_id[&parent_id];
            let touches_duplicate = parent
                .dependency_targets
                .values()
                .chain(parent.peer_targets.values())
                .any(|target_id| {
                    by_id
                        .get(target_id)
                        .is_some_and(|child| duplicated_names.contains(child.name.as_str()))
                });
            if !touches_duplicate {
                continue;
            }
            if !is_registry_locked_package(parent) {
                return Err(());
            }
            let key = consumer_key_for_locked(parent);
            if needed_consumer_set.insert(key.clone()) {
                needed_consumers.push(key);
            }
        }
        importer_reachable.push((importer_key.as_str(), importer, reachable));
    }

    // Any orphaned locked row (even for a non-duplicated package) means a full
    // re-resolve could drop that row, so bail out to full dedupe.
    if all_reachable.len() < by_id.len() {
        return Err(());
    }

    Ok(Some(PreparedDedupeGraph {
        by_id,
        duplicated_names,
        locked_versions,
        importer_reachable,
        needed_consumers,
    }))
}

fn collect_importer_direct_specs(
    importer: &lpm_lockfile::ImporterSnapshot,
    duplicated_names: &HashSet<&str>,
) -> Result<(BTreeMap<String, String>, HashSet<String>), ()> {
    let mut specs: BTreeMap<String, String> = BTreeMap::new();
    for map in [
        &importer.dependencies,
        &importer.dev_dependencies,
        &importer.optional_dependencies,
    ] {
        for (name, raw_spec) in map {
            if let Some(prev) = specs.get(name) {
                if prev != raw_spec {
                    let prev_touches = spec_may_target_duplicated(name, prev, duplicated_names);
                    let next_touches = spec_may_target_duplicated(name, raw_spec, duplicated_names);
                    if prev_touches || next_touches {
                        return Err(());
                    }
                }
            } else {
                specs.insert(name.clone(), raw_spec.clone());
            }
        }
    }
    let catalog_keys: HashSet<String> = specs
        .iter()
        .filter(|(_, spec)| spec.starts_with("catalog:"))
        .map(|(name, _)| name.clone())
        .collect();
    if !catalog_keys.is_empty() {
        let mut resolved: HashMap<String, String> =
            specs.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        let catalogs: HashMap<String, HashMap<String, String>> = importer
            .catalogs
            .iter()
            .map(|(catalog_name, entries)| {
                (
                    catalog_name.clone(),
                    entries
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                )
            })
            .collect();
        lpm_workspace::resolve_catalog_protocol(&mut resolved, &catalogs).map_err(|_| ())?;
        specs = resolved.into_iter().collect();
    }
    Ok((specs, catalog_keys))
}

fn spec_may_target_duplicated(
    local_name: &str,
    raw_spec: &str,
    duplicated_names: &HashSet<&str>,
) -> bool {
    if duplicated_names.contains(local_name) {
        return true;
    }
    if let Ok(Specifier::NpmAlias { target, .. }) = Specifier::parse(raw_spec) {
        return duplicated_names.contains(target.as_str());
    }
    false
}

fn parse_registry_dep_target(local_name: &str, raw_spec: &str) -> Result<(String, NpmRange), ()> {
    let trimmed = raw_spec.trim();
    let parsed = Specifier::parse(trimmed).map_err(|_| ())?;
    let (target_name, range_str) = match parsed {
        Specifier::SemverRange(range) => {
            let preserved = if trimmed == "latest" {
                "latest".to_string()
            } else {
                range
            };
            (local_name.to_string(), preserved)
        }
        Specifier::NpmAlias { target, range } => {
            let preserved = if trimmed.ends_with("@latest") {
                "latest".to_string()
            } else {
                range
            };
            (target, preserved)
        }
        Specifier::Workspace(_)
        | Specifier::Tarball { .. }
        | Specifier::File { .. }
        | Specifier::Link { .. }
        | Specifier::Git { .. } => return Err(()),
    };
    let range = NpmRange::parse_registry_spec(&range_str).map_err(|_| ())?;
    if range.is_fallback() {
        return Err(());
    }
    Ok((target_name, range))
}

fn classify_prepared_graph(
    prepared: &PreparedDedupeGraph<'_>,
    consumer_ranges: &HashMap<ConsumerKey, ConsumerDepRanges>,
) -> DedupeFastClassification {
    let mut reached_normal_dup_versions: HashSet<(&str, NpmVersion)> = HashSet::new();

    for &(_, importer, ref reachable) in &prepared.importer_reachable {
        let mode = match importer.resolution_mode.as_deref() {
            None | Some("highest") => ResolutionMode::Highest,
            Some("lowest-direct") => ResolutionMode::LowestDirect,
            Some(_) => return DedupeFastClassification::Unknown,
        };

        let Ok((direct_specs, catalog_keys)) =
            collect_importer_direct_specs(importer, &prepared.duplicated_names)
        else {
            return DedupeFastClassification::Unknown;
        };

        // 1. Evaluate direct root edges and record declared root versions per
        //    canonical package name (for transitive root preference) and per
        //    local manifest dependency name (for peer binding checks).
        let mut declared_root_versions_by_canonical: HashMap<&str, Vec<NpmVersion>> =
            HashMap::new();
        let mut declared_root_versions_by_local_name: HashMap<&str, Vec<(&str, NpmVersion)>> =
            HashMap::new();
        for (local_name, raw_spec) in &direct_specs {
            // Any catalog-derived dist-tag root bypasses the fast path so
            // catalog tag pinning stays governed by the full resolver.
            if catalog_keys.contains(local_name) {
                match parse_registry_dep_target(local_name, raw_spec) {
                    Ok((_, range))
                        if range.is_latest_tag()
                            || range.dist_tag().is_some()
                            || range.is_dist_tag_union_with_semver() =>
                    {
                        return DedupeFastClassification::Unknown;
                    }
                    Err(()) => return DedupeFastClassification::Unknown,
                    Ok(_) => {}
                }
            }
            let Some(root_res) = importer.root_resolutions.get(local_name) else {
                if spec_may_target_duplicated(local_name, raw_spec, &prepared.duplicated_names) {
                    return DedupeFastClassification::Unknown;
                }
                continue;
            };
            let Some(root_id) = root_res.instance_id else {
                return DedupeFastClassification::Unknown;
            };
            let Some(pkg) = prepared.by_id.get(&root_id) else {
                return DedupeFastClassification::Unknown;
            };
            let local_matches_duplicated = prepared.duplicated_names.contains(local_name.as_str());
            if !prepared.duplicated_names.contains(pkg.name.as_str()) {
                if local_matches_duplicated {
                    let Ok(locked_v) = NpmVersion::parse(&pkg.version) else {
                        return DedupeFastClassification::Unknown;
                    };
                    declared_root_versions_by_local_name
                        .entry(local_name.as_str())
                        .or_default()
                        .push((pkg.name.as_str(), locked_v));
                }
                continue;
            }
            let Ok((target_name, range)) = parse_registry_dep_target(local_name, raw_spec) else {
                return DedupeFastClassification::Unknown;
            };
            if target_name != pkg.name {
                return DedupeFastClassification::Unknown;
            }
            let Ok(locked_v) = NpmVersion::parse(&pkg.version) else {
                return DedupeFastClassification::Unknown;
            };
            let Some(candidates) = prepared.locked_versions.get(pkg.name.as_str()) else {
                return DedupeFastClassification::Unknown;
            };

            if range.is_latest_tag()
                || range.dist_tag().is_some()
                || range.is_dist_tag_union_with_semver()
            {
                // `dedupe --strategy locked` pins unchanged dist-tag roots to
                // their currently locked version.
                if range.is_dist_tag_union_with_semver() {
                    return DedupeFastClassification::Unknown;
                }
            } else {
                if !range.satisfies(&locked_v) {
                    return DedupeFastClassification::Unknown;
                }
                let predicted = match mode {
                    ResolutionMode::LowestDirect => candidates.iter().find(|v| range.satisfies(v)),
                    ResolutionMode::Highest => candidates.iter().rev().find(|v| range.satisfies(v)),
                };
                let Some(predicted) = predicted else {
                    return DedupeFastClassification::Unknown;
                };
                if predicted != &locked_v {
                    return DedupeFastClassification::Collapsible;
                }
            }

            declared_root_versions_by_canonical
                .entry(pkg.name.as_str())
                .or_default()
                .push(locked_v.clone());
            declared_root_versions_by_local_name
                .entry(local_name.as_str())
                .or_default()
                .push((pkg.name.as_str(), locked_v.clone()));
            reached_normal_dup_versions.insert((pkg.name.as_str(), locked_v));
        }

        // 2. Evaluate every transitive edge targeting a duplicated name using
        //    the resolver's exact root-preference rule (`newest_satisfying_root_node`):
        //    prefer the newest satisfying version declared at root, otherwise
        //    the highest satisfying locked version.
        for &parent_id in reachable {
            let parent = prepared.by_id[&parent_id];
            let mut parent_ranges: Option<&ConsumerDepRanges> = None;
            for (local_dep, target_id) in &parent.dependency_targets {
                let Some(child) = prepared.by_id.get(target_id) else {
                    return DedupeFastClassification::Unknown;
                };
                if !prepared.duplicated_names.contains(child.name.as_str()) {
                    continue;
                }
                let ranges = match parent_ranges {
                    Some(r) => r,
                    None => {
                        let key = consumer_key_for_locked(parent);
                        let Some(r) = consumer_ranges.get(&key) else {
                            return DedupeFastClassification::Unknown;
                        };
                        parent_ranges = Some(r);
                        r
                    }
                };
                let dep_spec = ranges.dependencies.get(local_dep);
                let opt_spec = ranges.optional_dependencies.get(local_dep);
                let raw_spec = match (dep_spec, opt_spec) {
                    (Some(a), Some(b)) if a != b => return DedupeFastClassification::Unknown,
                    (Some(a), _) => a,
                    (None, Some(b)) => b,
                    (None, None) => return DedupeFastClassification::Unknown,
                };
                let Ok((target_name, range)) = parse_registry_dep_target(local_dep, raw_spec)
                else {
                    return DedupeFastClassification::Unknown;
                };
                if target_name != child.name {
                    return DedupeFastClassification::Unknown;
                }
                if range.is_latest_tag()
                    || range.dist_tag().is_some()
                    || range.is_dist_tag_union_with_semver()
                {
                    return DedupeFastClassification::Unknown;
                }
                let Ok(child_locked_v) = NpmVersion::parse(&child.version) else {
                    return DedupeFastClassification::Unknown;
                };
                if !range.satisfies(&child_locked_v) {
                    return DedupeFastClassification::Unknown;
                }

                let root_pick = declared_root_versions_by_canonical
                    .get(child.name.as_str())
                    .and_then(|roots| roots.iter().filter(|rv| range.satisfies(rv)).max());
                let predicted = if let Some(rv) = root_pick {
                    rv
                } else {
                    let Some(candidates) = prepared.locked_versions.get(child.name.as_str()) else {
                        return DedupeFastClassification::Unknown;
                    };
                    let Some(best) = candidates.iter().rev().find(|v| range.satisfies(v)) else {
                        return DedupeFastClassification::Unknown;
                    };
                    best
                };

                if predicted != &child_locked_v {
                    return DedupeFastClassification::Collapsible;
                }
                reached_normal_dup_versions.insert((child.name.as_str(), child_locked_v));
            }
        }

        // 2b. Verify every `peer_targets` edge targeting a duplicated package is
        //     provably unchanged: either the bound version is the sole locked
        //     candidate satisfying the peer range, or it is the unique root
        //     resolution and no ancestor of `parent` overrides that package with
        //     a different version.
        let mut reverse_normal_parents: Option<HashMap<PackageInstanceId, Vec<PackageInstanceId>>> =
            None;
        for &parent_id in reachable {
            let parent = prepared.by_id[&parent_id];
            let mut parent_ranges: Option<&ConsumerDepRanges> = None;
            for (peer_name, target_id) in &parent.peer_targets {
                let Some(child) = prepared.by_id.get(target_id) else {
                    return DedupeFastClassification::Unknown;
                };
                if !prepared.duplicated_names.contains(child.name.as_str()) {
                    continue;
                }
                let ranges = match parent_ranges {
                    Some(r) => r,
                    None => {
                        let key = consumer_key_for_locked(parent);
                        let Some(r) = consumer_ranges.get(&key) else {
                            return DedupeFastClassification::Unknown;
                        };
                        parent_ranges = Some(r);
                        r
                    }
                };
                let Some(raw_spec) = ranges.peer_dependencies.get(peer_name) else {
                    return DedupeFastClassification::Unknown;
                };
                let Ok((target_name, range)) = parse_registry_dep_target(peer_name, raw_spec)
                else {
                    return DedupeFastClassification::Unknown;
                };
                if target_name != child.name
                    || range.is_latest_tag()
                    || range.dist_tag().is_some()
                    || range.is_dist_tag_union_with_semver()
                {
                    return DedupeFastClassification::Unknown;
                }
                let Ok(child_locked_v) = NpmVersion::parse(&child.version) else {
                    return DedupeFastClassification::Unknown;
                };
                if !range.satisfies(&child_locked_v) {
                    return DedupeFastClassification::Unknown;
                }
                let Some(candidates) = prepared.locked_versions.get(child.name.as_str()) else {
                    return DedupeFastClassification::Unknown;
                };
                let satisfying_count = candidates.iter().filter(|v| range.satisfies(v)).count();
                if satisfying_count == 1 {
                    continue;
                }

                // Multiple locked versions satisfy this peer range; only prove
                // unchanged when the root uniquely provides `child_locked_v`
                // under `peer_name` (never an aliased root dependency) and no
                // normal ancestor of `parent` supplies a different version.
                let Some(roots) = declared_root_versions_by_local_name.get(peer_name.as_str())
                else {
                    return DedupeFastClassification::Unknown;
                };
                if roots.is_empty()
                    || roots.iter().any(|(root_canonical, rv)| {
                        *root_canonical != child.name || rv != &child_locked_v
                    })
                {
                    return DedupeFastClassification::Unknown;
                }
                let parents_map = reverse_normal_parents.get_or_insert_with(|| {
                    let mut map: HashMap<PackageInstanceId, Vec<PackageInstanceId>> =
                        HashMap::with_capacity(reachable.len());
                    for &node_id in reachable {
                        let node = prepared.by_id[&node_id];
                        for &dep_target in node.dependency_targets.values() {
                            map.entry(dep_target).or_default().push(node_id);
                        }
                    }
                    map
                });
                let mut seen_ancestors = HashSet::new();
                let mut stack = Vec::new();
                if let Some(direct_parents) = parents_map.get(&parent_id) {
                    stack.extend(direct_parents.iter().copied());
                }
                while let Some(anc_id) = stack.pop() {
                    if !seen_ancestors.insert(anc_id) {
                        continue;
                    }
                    let anc = prepared.by_id[&anc_id];
                    let conflicts = anc.dependency_targets.iter().any(|(dep_local, dep_id)| {
                        *dep_id != *target_id
                            && (dep_local == peer_name
                                || prepared
                                    .by_id
                                    .get(dep_id)
                                    .is_some_and(|dep_pkg| dep_pkg.name == child.name))
                    });
                    if conflicts {
                        return DedupeFastClassification::Unknown;
                    }
                    if let Some(grandparents) = parents_map.get(&anc_id) {
                        stack.extend(grandparents.iter().copied());
                    }
                }
            }
        }
    }

    // 3. Reject peer-only (or otherwise unreachable-by-normal-edges) duplicated
    //    versions so peer-only graph rearrangements stay on the full resolver.
    for (&name, versions) in &prepared.locked_versions {
        for v in versions {
            if !reached_normal_dup_versions.contains(&(name, v.clone())) {
                return DedupeFastClassification::Unknown;
            }
        }
    }

    DedupeFastClassification::Unchanged
}

#[cfg(test)]
fn classify_lockfile_graph_with_ranges(
    lockfile: &Lockfile,
    consumer_ranges: &HashMap<ConsumerKey, ConsumerDepRanges>,
) -> DedupeFastClassification {
    match prepare_dedupe_fast_graph(lockfile) {
        Ok(None) => DedupeFastClassification::Unchanged,
        Ok(Some(prepared)) => classify_prepared_graph(&prepared, consumer_ranges),
        Err(()) => DedupeFastClassification::Unknown,
    }
}

/// Normalize a registry base URL to `<scheme>://<host>[:<port>][<path>]`
/// (with trailing slashes stripped and default ports elided) so two distinct
/// path-prefixed registries on the same host (e.g. `/npm/team-a` vs `/npm/team-b`)
/// never collide.
fn normalized_registry_base_url(url: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(url.trim()).ok()?;
    let origin = parsed.origin();
    if !origin.is_tuple()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    let path = parsed.path().trim_end_matches('/');
    if path.is_empty() {
        Some(origin.ascii_serialization())
    } else {
        Some(format!("{}{path}", origin.ascii_serialization()))
    }
}

fn route_for_consumer(
    consumer: &ConsumerKey,
    route_table: &RouteTable,
    client: &RegistryClient,
) -> Option<UpstreamRoute> {
    let client_base = normalized_registry_base_url(client.base_url())?;
    let candidate = if consumer.name.starts_with("@lpm.dev/") {
        UpstreamRoute::LpmWorker
    } else if let Some(source) = consumer.source.as_deref()
        && let Some(registry_url) = source.strip_prefix("registry+")
        && normalized_registry_base_url(registry_url).as_deref() == Some(client_base.as_str())
    {
        UpstreamRoute::LpmWorker
    } else {
        route_table.route_for_package(&consumer.name)
    };

    // Compare the locked consumer's complete normalized registry base URL
    // (scheme + host + port + path) against the active route's base URL so a
    // package locked to another registry or another path-prefixed repo on the
    // same host never leaks to the wrong endpoint.
    if let Some(source) = consumer.source.as_deref() {
        let locked_url = source.strip_prefix("registry+")?;
        let locked_base = normalized_registry_base_url(locked_url)?;
        let expected_base = match &candidate {
            UpstreamRoute::LpmWorker => {
                if consumer.name.starts_with("@lpm.dev/") {
                    client_base
                } else {
                    // Proxy-routed npm packages may record either the logical
                    // npm source URL (`registry_source_url_for`) or the active
                    // LPM worker base URL.
                    let npm_base = normalized_registry_base_url(client.npm_registry_url())?;
                    if locked_base != client_base && locked_base != npm_base {
                        return None;
                    }
                    locked_base.clone()
                }
            }
            UpstreamRoute::NpmDirect => normalized_registry_base_url(client.npm_registry_url())?,
            UpstreamRoute::Custom { target, .. } => normalized_registry_base_url(&target.base_url)?,
        };
        if locked_base != expected_base {
            return None;
        }
    }

    Some(candidate)
}

async fn fetch_single_consumer_ranges(
    client: &RegistryClient,
    consumer: &ConsumerKey,
    route: UpstreamRoute,
) -> Option<(ConsumerDepRanges, bool)> {
    let (version_meta, cacheable) = if consumer.name.starts_with("@lpm.dev/") {
        let pkg_name = PackageName::parse(&consumer.name).ok()?;
        let meta = client.get_package_metadata(&pkg_name).await.ok()?;
        // Do not flush or re-decode full packuments to guess cacheability here;
        // `lpm-registry` persists cacheable responses for Tier 2 and skips
        // `no-store` responses automatically.
        (meta.versions.get(&consumer.version)?.clone(), false)
    } else {
        match route {
            UpstreamRoute::LpmWorker => {
                let meta = client
                    .get_npm_package_metadata_proxy_only(&consumer.name)
                    .await
                    .ok()?;
                (meta.versions.get(&consumer.version)?.clone(), false)
            }
            UpstreamRoute::NpmDirect => {
                let timed = client
                    .get_npm_version_metadata_direct_with_timings(&consumer.name, &consumer.version)
                    .await
                    .ok()?;
                // Only persist to `dedupe-ranges` when `lpm-registry` confirmed
                // cacheability by serving from its exact-version disk cache
                // (`Cache-Control: no-store` is never cached and always reports
                // `cache_hit = false`).
                let cacheable = timed.timings.cache_hit;
                (
                    timed.metadata.versions.get(&consumer.version)?.clone(),
                    cacheable,
                )
            }
            UpstreamRoute::Custom { .. } => {
                let meta = match client
                    .get_npm_version_metadata_routed(
                        &consumer.name,
                        &consumer.version,
                        route.clone(),
                    )
                    .await
                {
                    Ok(meta) => meta,
                    Err(_) => client
                        .get_npm_metadata_routed(&consumer.name, route)
                        .await
                        .ok()?,
                };
                // Never guess custom-registry exact-version cacheability from a
                // separate package-listing packument probe.
                (meta.versions.get(&consumer.version)?.clone(), false)
            }
        }
    };

    Some((
        ConsumerDepRanges {
            dependencies: version_meta.dependencies.into_iter().collect(),
            optional_dependencies: version_meta.optional_dependencies.into_iter().collect(),
            peer_dependencies: version_meta.peer_dependencies.into_iter().collect(),
        },
        cacheable,
    ))
}

async fn fetch_consumer_ranges(
    client: &RegistryClient,
    project_dir: &Path,
    consumers: &[ConsumerKey],
    bypass_range_cache: bool,
) -> Option<HashMap<ConsumerKey, ConsumerDepRanges>> {
    let route_table = RouteTable::from_env_and_filesystem(project_dir).ok()?;
    let client = client
        .clone_with_config()
        .with_npmrc_config(route_table.npmrc_config());
    let client = &client;
    let cache_dir = dedupe_range_cache_dir();

    // Validate all locked consumer base URLs against resolved routes BEFORE
    // issuing any cache or network lookups.
    let mut routed_consumers: Vec<(ConsumerKey, UpstreamRoute, Option<PathBuf>)> =
        Vec::with_capacity(consumers.len());
    for consumer in consumers {
        let route = route_for_consumer(consumer, &route_table, client)?;
        let route_id = client
            .routed_cache_identity_async(&consumer.name, &route)
            .await;
        let range_cache_path = cache_dir
            .as_deref()
            .zip(route_id.as_deref())
            .map(|(dir, id)| dedupe_range_cache_path(dir, id, consumer));
        routed_consumers.push((consumer.clone(), route, range_cache_path));
    }

    let mut resolved: HashMap<ConsumerKey, ConsumerDepRanges> =
        HashMap::with_capacity(routed_consumers.len());
    let mut missing: Vec<(ConsumerKey, UpstreamRoute, Option<PathBuf>)> = Vec::new();

    if bypass_range_cache {
        missing = routed_consumers;
    } else {
        let cache_client = client
            .clone_with_config()
            .without_metadata_memory_cache()
            .with_prefer_offline_max_staleness(Some(DEDUPE_CACHE_STALENESS));
        let cache_client_ref = &cache_client;

        // Run Tier 1 (lightweight range cache offloaded to blocking pool) and
        // Tier 2 (already-cached packument) lookups concurrently across consumers.
        let local_lookups: Vec<(
            ConsumerKey,
            UpstreamRoute,
            Option<PathBuf>,
            Option<ConsumerDepRanges>,
        )> = futures::stream::iter(routed_consumers.into_iter().map(
            |(consumer, route, range_cache_path)| async move {
                // Tier 1: lightweight dedupe range cache on disk.
                if let Some(path) = range_cache_path.clone()
                    && let Ok(Some(cached)) =
                        tokio::task::spawn_blocking(move || read_dedupe_range_cache(&path)).await
                {
                    return (consumer, route, range_cache_path, Some(cached));
                }

                // Tier 2: already-cached packument on disk (zero network).
                if let Some(meta) = cache_client_ref
                    .cached_package_metadata(&consumer.name, &route)
                    .await
                    && let Some(vmeta) = meta.versions.get(&consumer.version)
                {
                    let ranges = ConsumerDepRanges {
                        dependencies: vmeta.dependencies.clone().into_iter().collect(),
                        optional_dependencies: vmeta
                            .optional_dependencies
                            .clone()
                            .into_iter()
                            .collect(),
                        peer_dependencies: vmeta.peer_dependencies.clone().into_iter().collect(),
                    };
                    if let Some(path) = range_cache_path.clone() {
                        let ranges_to_write = ranges.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            write_dedupe_range_cache(&path, &ranges_to_write);
                        })
                        .await;
                    }
                    return (consumer, route, range_cache_path, Some(ranges));
                }

                (consumer, route, range_cache_path, None)
            },
        ))
        .buffer_unordered(DEDUPE_RANGE_FETCH_CONCURRENCY)
        .collect()
        .await;

        for (consumer, route, path, cached) in local_lookups {
            if let Some(ranges) = cached {
                resolved.insert(consumer, ranges);
            } else {
                missing.push((consumer, route, path));
            }
        }
    }

    if !missing.is_empty() {
        let fetch_client = client.clone_with_config().without_metadata_memory_cache();
        let fetch_client_ref = &fetch_client;
        let cache_dir_ref = cache_dir.as_deref();
        type FetchedConsumerRanges = (
            ConsumerKey,
            Option<PathBuf>,
            Option<(ConsumerDepRanges, bool)>,
        );
        // Tier 3: fetch exact-version manifests only for consumers missing from local caches.
        // Recompute the cache path AFTER the fetch so fallback-authenticated private
        // packages are never written under the anonymous principal namespace.
        let fetched: Vec<FetchedConsumerRanges> = futures::stream::iter(missing.into_iter().map(
            |(consumer, route, _initial_path)| async move {
                let ranges =
                    fetch_single_consumer_ranges(fetch_client_ref, &consumer, route.clone()).await;
                let post_fetch_path = if ranges.as_ref().is_some_and(|(_, cacheable)| *cacheable) {
                    let route_id = fetch_client_ref
                        .routed_cache_identity_async(&consumer.name, &route)
                        .await;
                    cache_dir_ref
                        .zip(route_id.as_deref())
                        .map(|(dir, id)| dedupe_range_cache_path(dir, id, &consumer))
                } else {
                    None
                };
                (consumer, post_fetch_path, ranges)
            },
        ))
        .buffer_unordered(DEDUPE_RANGE_FETCH_CONCURRENCY)
        .collect()
        .await;

        for (consumer, path, ranges) in fetched {
            let (ranges, cacheable) = ranges?;
            if cacheable && let Some(path) = path {
                let ranges_to_write = ranges.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    write_dedupe_range_cache(&path, &ranges_to_write);
                })
                .await;
            }
            resolved.insert(consumer, ranges);
        }
    }

    Some(resolved)
}

async fn classify_lockfile_dedupe_fast(
    client: &RegistryClient,
    project_dir: &Path,
    lockfile: &Lockfile,
    bypass_range_cache: bool,
) -> DedupeFastClassification {
    let prepared = match prepare_dedupe_fast_graph(lockfile) {
        Ok(None) => return DedupeFastClassification::Unchanged,
        Ok(Some(prepared)) => prepared,
        Err(()) => return DedupeFastClassification::Unknown,
    };

    let consumer_ranges = if prepared.needed_consumers.is_empty() {
        HashMap::new()
    } else {
        let Some(ranges) = fetch_consumer_ranges(
            client,
            project_dir,
            &prepared.needed_consumers,
            bypass_range_cache,
        )
        .await
        else {
            return DedupeFastClassification::Unknown;
        };
        ranges
    };

    classify_prepared_graph(&prepared, &consumer_ranges)
}

pub(crate) struct SyncDedupePreflight {
    project_dir: PathBuf,
    started: Instant,
    workspace: Option<Arc<lpm_workspace::Workspace>>,
    old_lockfile: Arc<Lockfile>,
    standalone_pkg: Option<lpm_workspace::PackageJson>,
    global: GlobalConfig,
    fast_check_exhausted: bool,
}

pub(crate) enum SyncDedupeCheckOutcome {
    Completed,
    Fallback(Option<Box<SyncDedupePreflight>>),
}

/// Synchronous local fast path for `lpm dedupe --check` and `lpm dedupe --dry-run`
/// (`--strategy locked`). Resolves from local `dedupe-ranges` and `MP8` metadata
/// projections without initializing Tokio or `RegistryClient`; returns
/// [`SyncDedupeCheckOutcome::Fallback`] with already-loaded preflight state so
/// async execution avoids re-reading `lpm.lock` or re-running an exhausted local
/// fast check.
pub(crate) fn try_run_check_sync(
    project_dir: &Path,
    args: &DedupeArgs,
    json_output: bool,
) -> Result<SyncDedupeCheckOutcome, LpmError> {
    if args.strategy != DedupeStrategyCli::Locked || !(args.check || args.dry_run) {
        return Ok(SyncDedupeCheckOutcome::Fallback(None));
    }
    let started = Instant::now();
    crate::workspace_focus::check_project_dir_within_focus(project_dir)?;
    let _eff_prefer_offline = crate::prefer_offline_config::resolve_prefer_offline(
        project_dir,
        args.prefer_offline,
        args.no_prefer_offline,
        false,
        None,
    )?;

    let workspace = lpm_workspace::discover_workspace(project_dir)
        .map_err(|error| LpmError::Workspace(format!("workspace discovery failed: {error}")))?
        .map(Arc::new);
    let target_root = workspace
        .as_ref()
        .map_or_else(|| project_dir.to_path_buf(), |ws| ws.root.clone());

    let lockfile_path = target_root.join(lpm_lockfile::LOCKFILE_NAME);
    if !lockfile_path.is_file() {
        return Err(LpmError::Lockfile(format!(
            "no {} found in {}; run `lpm install` first",
            lpm_lockfile::LOCKFILE_NAME,
            target_root.display()
        )));
    }
    let old_lockfile = Lockfile::read_shared(&lockfile_path).map_err(|error| {
        LpmError::Lockfile(format!(
            "failed to read {}: {error}",
            lockfile_path.display()
        ))
    })?;

    let global = GlobalConfig::load();
    let standalone_pkg = if workspace.is_none() {
        lpm_workspace::read_package_json(&target_root.join("package.json")).ok()
    } else {
        None
    };

    if has_active_policy_requiring_full_check(
        &target_root,
        workspace.as_deref(),
        standalone_pkg.as_ref(),
        &global,
    ) || !lockfile_matches_current_manifests(
        &target_root,
        workspace.as_deref(),
        standalone_pkg.as_ref(),
        &old_lockfile,
        &global,
    ) {
        return Ok(SyncDedupeCheckOutcome::Fallback(Some(Box::new(
            SyncDedupePreflight {
                project_dir: project_dir.to_path_buf(),
                started,
                workspace,
                old_lockfile,
                standalone_pkg,
                global,
                fast_check_exhausted: true,
            },
        ))));
    }

    let mut fast_check_exhausted = false;
    let dup_count = if !has_registry_duplicates(&old_lockfile) {
        Some(0usize)
    } else {
        match prepare_dedupe_fast_graph(&old_lockfile) {
            Ok(None) => Some(0usize),
            Err(()) => {
                fast_check_exhausted = true;
                None
            }
            Ok(Some(prepared)) => {
                if args.no_prefer_offline {
                    None
                } else if let Some(ranges) =
                    resolve_consumer_ranges_sync(&target_root, &prepared.needed_consumers)
                {
                    if classify_prepared_graph(&prepared, &ranges)
                        == DedupeFastClassification::Unchanged
                    {
                        Some(
                            registry_versions_by_name(&old_lockfile)
                                .values()
                                .filter(|v| v.len() > 1)
                                .count(),
                        )
                    } else {
                        fast_check_exhausted = true;
                        None
                    }
                } else {
                    None
                }
            }
        }
    };

    let Some(dup_count) = dup_count else {
        return Ok(SyncDedupeCheckOutcome::Fallback(Some(Box::new(
            SyncDedupePreflight {
                project_dir: project_dir.to_path_buf(),
                started,
                workspace,
                old_lockfile,
                standalone_pkg,
                global,
                fast_check_exhausted,
            },
        ))));
    };

    let count = distinct_package_version_count(&old_lockfile);
    let summary = DedupeSummary {
        success: true,
        strategy: strategy_str(args.strategy),
        mode: mode_str(args),
        changed: false,
        already_deduplicated: true,
        packages_before: count,
        packages_after: count,
        removed_instances: 0,
        duplicate_packages_before: dup_count,
        duplicate_packages_after: dup_count,
        collapsed: Vec::new(),
        updated_lockfile: false,
        linked_node_modules: false,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    };
    if json_output {
        println!("{}", serde_json::to_string_pretty(&summary.to_json())?);
    } else {
        print_human_summary(&summary);
    }
    Ok(SyncDedupeCheckOutcome::Completed)
}

fn resolve_consumer_ranges_sync(
    project_dir: &Path,
    consumers: &[ConsumerKey],
) -> Option<HashMap<ConsumerKey, ConsumerDepRanges>> {
    if consumers.is_empty() {
        return Some(HashMap::new());
    }
    #[cfg(debug_assertions)]
    if std::env::var_os("LPM_INTERNAL_TEST_NPM_REGISTRY_URL").is_some_and(|v| !v.is_empty()) {
        return None;
    }
    if std::env::var_os("LPM_TLS_CERT").is_some() {
        return None;
    }

    const PUBLIC_NPM_URL: &str = "https://registry.npmjs.org";
    let route_table = RouteTable::from_env_and_filesystem(project_dir).ok()?;
    let lpm_root = lpm_common::LpmRoot::from_env().ok()?;
    let metadata_cache_dir = lpm_root.cache_metadata();
    let range_cache_dir = dedupe_range_cache_dir();
    let expected_npm_base = normalized_registry_base_url(PUBLIC_NPM_URL)?;

    let mut resolved = HashMap::with_capacity(consumers.len());
    let mut private_scopes_dir_checked: Option<bool> = None;
    let mut checked_scopes: std::collections::HashSet<String> = std::collections::HashSet::new();
    for consumer in consumers {
        if consumer.name.starts_with("@lpm.dev/") {
            return None;
        }
        if let Some((scope, _)) = consumer
            .name
            .starts_with('@')
            .then(|| consumer.name.split_once('/'))
            .flatten()
        {
            let dir_exists = *private_scopes_dir_checked
                .get_or_insert_with(|| metadata_cache_dir.join("npm-private-scopes").is_dir());
            if dir_exists {
                let scope_lower = scope.to_ascii_lowercase();
                if checked_scopes.insert(scope_lower.clone())
                    && lpm_registry::RegistryClient::has_persisted_private_npm_scope_marker_in_cache_dir(
                        &metadata_cache_dir,
                        &scope_lower,
                    )
                {
                    return None;
                }
            }
        }
        if !matches!(
            route_table.route_for_package(&consumer.name),
            UpstreamRoute::NpmDirect
        ) {
            return None;
        }
        if let Some(source) = consumer.source.as_deref() {
            let locked_url = source.strip_prefix("registry+")?;
            if normalized_registry_base_url(locked_url)? != expected_npm_base {
                return None;
            }
        }
        let route_id = format!(
            "npm-direct:{}:{PUBLIC_NPM_URL}:anon:{}",
            PUBLIC_NPM_URL.len(),
            consumer.name
        );
        let range_cache_path = range_cache_dir
            .as_deref()
            .map(|dir| dedupe_range_cache_path(dir, &route_id, consumer));

        if let Some(path) = range_cache_path.as_deref()
            && let Some(cached) = read_dedupe_range_cache(path)
        {
            resolved.insert(consumer.clone(), cached);
            continue;
        }

        if let Some((dependencies, optional_dependencies, peer_dependencies)) =
            crate::commands::outdated::read_mp8_consumer_dep_ranges(
                &metadata_cache_dir,
                PUBLIC_NPM_URL,
                &consumer.name,
                &consumer.version,
                Some(DEDUPE_CACHE_STALENESS),
            )
        {
            let ranges = ConsumerDepRanges {
                dependencies,
                optional_dependencies,
                peer_dependencies,
            };
            if let Some(path) = range_cache_path.as_deref() {
                write_dedupe_range_cache(path, &ranges);
            }
            resolved.insert(consumer.clone(), ranges);
            continue;
        }

        return None;
    }

    Some(resolved)
}

pub(crate) async fn run_with_preflight(
    client: &RegistryClient,
    project_dir: &Path,
    args: DedupeArgs,
    json_output: bool,
    preflight: Option<Box<SyncDedupePreflight>>,
) -> Result<(), LpmError> {
    let preflight = preflight.filter(|state| state.project_dir == project_dir);
    let (started, workspace, preloaded_state) = match preflight {
        Some(state) => {
            let SyncDedupePreflight {
                started,
                workspace,
                old_lockfile,
                standalone_pkg,
                global,
                fast_check_exhausted,
                ..
            } = *state;
            (
                started,
                workspace,
                Some((old_lockfile, standalone_pkg, global, fast_check_exhausted)),
            )
        }
        None => {
            let started = Instant::now();
            let workspace = lpm_workspace::discover_workspace(project_dir)
                .map_err(|error| {
                    LpmError::Workspace(format!("workspace discovery failed: {error}"))
                })?
                .map(Arc::new);
            (started, workspace, None)
        }
    };
    let target_root = workspace
        .as_ref()
        .map_or_else(|| project_dir.to_path_buf(), |ws| ws.root.clone());
    let output_mode = if args.check || args.dry_run {
        InstallOutputMode::CaptureOnly
    } else if args.lockfile_only {
        InstallOutputMode::LockfileOnly
    } else {
        InstallOutputMode::Full
    };

    let execute = async {
        let lockfile_path = target_root.join(lpm_lockfile::LOCKFILE_NAME);
        let (
            old_lockfile,
            standalone_pkg,
            global,
            fast_check_exhausted,
            preflight_manifest_checked,
        ) = match preloaded_state {
            Some((old_lockfile, standalone_pkg, global, fast_check_exhausted)) => (
                old_lockfile,
                standalone_pkg,
                global,
                fast_check_exhausted,
                true,
            ),
            None => {
                if !lockfile_path.is_file() {
                    return Err(LpmError::Lockfile(format!(
                        "no {} found in {}; run `lpm install` first",
                        lpm_lockfile::LOCKFILE_NAME,
                        target_root.display()
                    )));
                }
                let old_lockfile = Lockfile::read_shared(&lockfile_path).map_err(|error| {
                    LpmError::Lockfile(format!(
                        "failed to read {}: {error}",
                        lockfile_path.display()
                    ))
                })?;

                let global = GlobalConfig::load();
                let standalone_pkg = if workspace.is_none() {
                    lpm_workspace::read_package_json(&target_root.join("package.json")).ok()
                } else {
                    None
                };
                (old_lockfile, standalone_pkg, global, false, false)
            }
        };

        if !fast_check_exhausted
            && args.strategy == DedupeStrategyCli::Locked
            && (preflight_manifest_checked
                || (!has_active_policy_requiring_full_check(
                    &target_root,
                    workspace.as_deref(),
                    standalone_pkg.as_ref(),
                    &global,
                ) && lockfile_matches_current_manifests(
                    &target_root,
                    workspace.as_deref(),
                    standalone_pkg.as_ref(),
                    &old_lockfile,
                    &global,
                )))
        {
            let fast_unchanged_duplicates = if !has_registry_duplicates(&old_lockfile) {
                Some(0usize)
            } else if output_mode == InstallOutputMode::CaptureOnly
                && classify_lockfile_dedupe_fast(
                    client,
                    &target_root,
                    &old_lockfile,
                    args.no_prefer_offline,
                )
                .await
                    == DedupeFastClassification::Unchanged
            {
                Some(
                    registry_versions_by_name(&old_lockfile)
                        .values()
                        .filter(|v| v.len() > 1)
                        .count(),
                )
            } else {
                None
            };

            if let Some(dup_count) = fast_unchanged_duplicates {
                let count = distinct_package_version_count(&old_lockfile);
                let summary = DedupeSummary {
                    success: true,
                    strategy: strategy_str(args.strategy),
                    mode: mode_str(&args),
                    changed: false,
                    already_deduplicated: true,
                    packages_before: count,
                    packages_after: count,
                    removed_instances: 0,
                    duplicate_packages_before: dup_count,
                    duplicate_packages_after: dup_count,
                    collapsed: Vec::new(),
                    updated_lockfile: false,
                    linked_node_modules: false,
                    duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                };
                if json_output {
                    println!("{}", serde_json::to_string_pretty(&summary.to_json())?);
                } else {
                    print_human_summary(&summary);
                }
                return Ok(());
            }
        }

        let preferred_versions = match args.strategy {
            DedupeStrategyCli::Locked => {
                let set = build_preferred_versions(&old_lockfile);
                (!set.is_empty()).then(|| Arc::new(set))
            }
            DedupeStrategyCli::Highest => None,
        };

        let captured_slot = Arc::new(Mutex::new(None));
        let updated_lockfile_flag = Arc::new(AtomicBool::new(false));
        let linked_node_modules_flag = Arc::new(AtomicBool::new(false));
        let dedupe_options = DedupeInstallOptions {
            bypass_lockfile_reuse: true,
            reuse_fresh_lockfile: false,
            pin_unchanged_locked_roots: args.strategy == DedupeStrategyCli::Locked,
            is_update: false,
            preferred_versions,
            output_mode,
            captured_lockfile: Some(Arc::clone(&captured_slot)),
            updated_lockfile: Arc::clone(&updated_lockfile_flag),
            linked_node_modules: Arc::clone(&linked_node_modules_flag),
        };

        let lpm_skills_preference = crate::lpm_skills_config::LpmSkillsPreference::Disabled;
        let no_security_summary = true;
        let auto_build =
            output_mode == InstallOutputMode::Full && global.get_bool("autoBuild").unwrap_or(false);

        let run_result = if let Some(ws) = workspace.as_ref() {
            let options = RecursiveInstallOptions {
                json_output: true,
                emit_summary: false,
                offline: false,
                frozen_lockfile: FrozenLockfileMode::Never,
                force: false,
                allow_new: false,
                strict_integrity: false,
                no_engine_strict: false,
                strict_peer_dependencies_override: None,
                linker_override: None,
                lpm_skills_preference,
                no_security_summary,
                auto_build,
                script_policy_override: None,
                advisor_override: None,
                min_release_age_override: None,
                min_release_age_exclude: Vec::new(),
                resolution_mode_override: None,
                drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy::EnforceAll,
                verify_policy: crate::provenance_fetch::resolve_verify_policy_no_cli(),
                omit_policy: InstallOmitPolicy::default(),
                strict_sandbox: false,
                no_sandbox: false,
                verbose: false,
                audit_after_install: false,
                timing: false,
                workspace_concurrency: None,
                firewall_bypass_report: None,
                skip_root_lifecycle: output_mode != InstallOutputMode::Full,
                dedupe_options: Some(dedupe_options),
                before_cutoff_nanos: None,
                respect_focus: output_mode == InstallOutputMode::Full,
                suppress_phantom_warning: false,
            };
            crate::workspace_discovery_cache::scope_discovery(
                &ws.root,
                Some(Arc::clone(ws)),
                crate::commands::install::run_recursive_workspace_install(
                    client,
                    &ws.root,
                    &[],
                    &[],
                    &[],
                    &[],
                    false,
                    options,
                ),
            )
            .await
            .and_then(|completion| {
                completion.into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
            })
        } else {
            let lpm_root = lpm_common::LpmRoot::from_env()?;
            if output_mode == InstallOutputMode::Full {
                crate::commands::root_lifecycle::RootProjectLifecycle::load(&target_root)?
                    .run_before_install(&target_root, json_output)?;
            }
            let install_outcome = crate::commands::install::run_with_options_with_lpm_root(
                client,
                &target_root,
                true,
                false,
                FrozenLockfileMode::Never,
                false,
                false,
                false,
                false,
                None,
                None,
                lpm_skills_preference,
                no_security_summary,
                auto_build,
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                crate::provenance_fetch::DriftIgnorePolicy::EnforceAll,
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
                Some(InstallCallerContext::for_dedupe(dedupe_options)),
                lpm_root,
            )
            .await
            .and_then(|completion| {
                completion.into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
            });
            install_outcome?;
            if output_mode == InstallOutputMode::Full {
                crate::commands::root_lifecycle::RootProjectLifecycle::load(&target_root)?
                    .run_after_successful_install(&target_root, json_output)?;
            }
            Ok(())
        };
        run_result?;

        let captured = captured_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let new_lockfile = match captured {
            Some(lockfile) => lockfile,
            None if output_mode == InstallOutputMode::CaptureOnly => {
                return Err(LpmError::Internal(
                    "dedupe capture mode completed without producing a lockfile snapshot"
                        .to_string(),
                ));
            }
            None => Lockfile::read_shared(&lockfile_path).map_err(|error| {
                LpmError::Lockfile(format!(
                    "failed to read updated {}: {error}",
                    lockfile_path.display()
                ))
            })?,
        };

        let summary = summarize_diff(
            &old_lockfile,
            &new_lockfile,
            args.strategy,
            &args,
            updated_lockfile_flag.load(Ordering::Relaxed),
            linked_node_modules_flag.load(Ordering::Relaxed),
            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        );
        if json_output {
            println!("{}", serde_json::to_string_pretty(&summary.to_json())?);
        } else {
            print_human_summary(&summary);
        }
        if !summary.success {
            return Err(LpmError::ExitCode(1));
        }
        Ok(())
    };

    if output_mode == InstallOutputMode::CaptureOnly {
        crate::commands::install::workspace_lockfile::with_read_only_project_scope(
            &target_root,
            execute,
        )
        .await
    } else {
        crate::commands::install::workspace_lockfile::with_project_install_lock(
            &target_root,
            execute,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_lockfile::{ImporterSnapshot, LockedPackage, LockedRootResolution};

    fn test_instance_id(id: u64) -> PackageInstanceId {
        PackageInstanceId::derive("test", "0.0.0", "registry", &format!("id-{id}"))
    }

    fn make_pkg(
        id: u64,
        name: &str,
        version: &str,
        source: Option<&str>,
        dep_targets: &[(&str, u64)],
    ) -> LockedPackage {
        let mut dependency_targets = BTreeMap::new();
        for &(dep, target_id) in dep_targets {
            dependency_targets.insert(dep.to_string(), test_instance_id(target_id));
        }
        LockedPackage {
            instance_id: Some(test_instance_id(id)),
            name: name.to_string(),
            version: version.to_string(),
            source: source.map(str::to_string),
            dependency_targets,
            ..Default::default()
        }
    }

    fn make_root_res(pkg: &str, version: &str, id: u64) -> LockedRootResolution {
        LockedRootResolution {
            package: pkg.to_string(),
            version: version.to_string(),
            instance_id: Some(test_instance_id(id)),
            source: None,
        }
    }

    fn base_lockfile(packages: Vec<LockedPackage>, importer: ImporterSnapshot) -> Lockfile {
        let mut lock = Lockfile::new();
        lock.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        lock.packages = packages;
        lock.importers.insert(".".to_string(), importer);
        lock
    }

    #[test]
    fn disjoint_transitive_ranges_classify_as_unchanged() {
        let packages = vec![
            make_pkg(
                1,
                "consumer-a",
                "1.0.0",
                Some("registry+https://registry.npmjs.org"),
                &[("shared", 3)],
            ),
            make_pkg(
                2,
                "consumer-b",
                "1.0.0",
                Some("registry+https://registry.npmjs.org"),
                &[("shared", 4)],
            ),
            make_pkg(
                3,
                "shared",
                "1.0.0",
                Some("registry+https://registry.npmjs.org"),
                &[],
            ),
            make_pkg(
                4,
                "shared",
                "2.0.0",
                Some("registry+https://registry.npmjs.org"),
                &[],
            ),
        ];
        let mut imp = ImporterSnapshot::default();
        imp.dependencies
            .insert("consumer-a".into(), "^1.0.0".into());
        imp.dependencies
            .insert("consumer-b".into(), "^1.0.0".into());
        imp.root_resolutions
            .insert("consumer-a".into(), make_root_res("consumer-a", "1.0.0", 1));
        imp.root_resolutions
            .insert("consumer-b".into(), make_root_res("consumer-b", "1.0.0", 2));
        let lock = base_lockfile(packages, imp);

        let mut ranges = HashMap::new();
        ranges.insert(
            consumer_key_for_locked(&lock.packages[0]),
            ConsumerDepRanges {
                dependencies: BTreeMap::from([("shared".into(), "^1.0.0".into())]),
                ..Default::default()
            },
        );
        ranges.insert(
            consumer_key_for_locked(&lock.packages[1]),
            ConsumerDepRanges {
                dependencies: BTreeMap::from([("shared".into(), "^2.0.0".into())]),
                ..Default::default()
            },
        );

        assert_eq!(
            classify_lockfile_graph_with_ranges(&lock, &ranges),
            DedupeFastClassification::Unchanged
        );
    }

    #[test]
    fn overlapping_transitive_ranges_classify_as_collapsible() {
        let packages = vec![
            make_pkg(
                1,
                "consumer-a",
                "1.0.0",
                Some("registry+https://registry.npmjs.org"),
                &[("shared", 3)],
            ),
            make_pkg(
                2,
                "consumer-b",
                "1.0.0",
                Some("registry+https://registry.npmjs.org"),
                &[("shared", 4)],
            ),
            make_pkg(
                3,
                "shared",
                "1.0.0",
                Some("registry+https://registry.npmjs.org"),
                &[],
            ),
            make_pkg(
                4,
                "shared",
                "1.2.0",
                Some("registry+https://registry.npmjs.org"),
                &[],
            ),
        ];
        let mut imp = ImporterSnapshot::default();
        imp.dependencies
            .insert("consumer-a".into(), "^1.0.0".into());
        imp.dependencies
            .insert("consumer-b".into(), "^1.0.0".into());
        imp.root_resolutions
            .insert("consumer-a".into(), make_root_res("consumer-a", "1.0.0", 1));
        imp.root_resolutions
            .insert("consumer-b".into(), make_root_res("consumer-b", "1.0.0", 2));
        let lock = base_lockfile(packages, imp);

        let mut ranges = HashMap::new();
        ranges.insert(
            consumer_key_for_locked(&lock.packages[0]),
            ConsumerDepRanges {
                dependencies: BTreeMap::from([("shared".into(), "^1.0.0".into())]),
                ..Default::default()
            },
        );
        ranges.insert(
            consumer_key_for_locked(&lock.packages[1]),
            ConsumerDepRanges {
                dependencies: BTreeMap::from([("shared".into(), "^1.2.0".into())]),
                ..Default::default()
            },
        );

        assert_eq!(
            classify_lockfile_graph_with_ranges(&lock, &ranges),
            DedupeFastClassification::Collapsible
        );
    }

    #[test]
    fn root_preference_keeps_transitive_edge_on_satisfying_declared_root() {
        // Root pins `shared` at `1.0.0` (via `=1.0.0`); `consumer-a` wants `^1.0.0`
        // (satisfied by root `1.0.0`), while `consumer-b` wants `^1.2.0` (locked at `1.2.0`).
        // The resolver prefers the declared root `1.0.0` for `consumer-a` rather than
        // collapsing to `1.2.0`, so this graph is Unchanged!
        let packages = vec![
            make_pkg(
                1,
                "consumer-a",
                "1.0.0",
                Some("registry+https://registry.npmjs.org"),
                &[("shared", 3)],
            ),
            make_pkg(
                2,
                "consumer-b",
                "1.0.0",
                Some("registry+https://registry.npmjs.org"),
                &[("shared", 4)],
            ),
            make_pkg(
                3,
                "shared",
                "1.0.0",
                Some("registry+https://registry.npmjs.org"),
                &[],
            ),
            make_pkg(
                4,
                "shared",
                "1.2.0",
                Some("registry+https://registry.npmjs.org"),
                &[],
            ),
        ];
        let mut imp = ImporterSnapshot::default();
        imp.dependencies.insert("shared".into(), "1.0.0".into());
        imp.dependencies
            .insert("consumer-a".into(), "^1.0.0".into());
        imp.dependencies
            .insert("consumer-b".into(), "^1.0.0".into());
        imp.root_resolutions
            .insert("shared".into(), make_root_res("shared", "1.0.0", 3));
        imp.root_resolutions
            .insert("consumer-a".into(), make_root_res("consumer-a", "1.0.0", 1));
        imp.root_resolutions
            .insert("consumer-b".into(), make_root_res("consumer-b", "1.0.0", 2));
        let lock = base_lockfile(packages, imp);

        let mut ranges = HashMap::new();
        ranges.insert(
            consumer_key_for_locked(&lock.packages[0]),
            ConsumerDepRanges {
                dependencies: BTreeMap::from([("shared".into(), "^1.0.0".into())]),
                ..Default::default()
            },
        );
        ranges.insert(
            consumer_key_for_locked(&lock.packages[1]),
            ConsumerDepRanges {
                dependencies: BTreeMap::from([("shared".into(), "^1.2.0".into())]),
                ..Default::default()
            },
        );

        assert_eq!(
            classify_lockfile_graph_with_ranges(&lock, &ranges),
            DedupeFastClassification::Unchanged
        );
    }

    #[test]
    fn bailout_conditions_always_classify_as_unknown() {
        let base_packages = || {
            vec![
                make_pkg(
                    1,
                    "consumer-a",
                    "1.0.0",
                    Some("registry+https://registry.npmjs.org"),
                    &[("shared", 3)],
                ),
                make_pkg(
                    2,
                    "consumer-b",
                    "1.0.0",
                    Some("registry+https://registry.npmjs.org"),
                    &[("shared", 4)],
                ),
                make_pkg(
                    3,
                    "shared",
                    "1.0.0",
                    Some("registry+https://registry.npmjs.org"),
                    &[],
                ),
                make_pkg(
                    4,
                    "shared",
                    "2.0.0",
                    Some("registry+https://registry.npmjs.org"),
                    &[],
                ),
            ]
        };
        let base_imp = || {
            let mut imp = ImporterSnapshot::default();
            imp.dependencies
                .insert("consumer-a".into(), "^1.0.0".into());
            imp.dependencies
                .insert("consumer-b".into(), "^1.0.0".into());
            imp.root_resolutions
                .insert("consumer-a".into(), make_root_res("consumer-a", "1.0.0", 1));
            imp.root_resolutions
                .insert("consumer-b".into(), make_root_res("consumer-b", "1.0.0", 2));
            imp
        };

        // 1. Missing consumer range -> Unknown.
        let lock = base_lockfile(base_packages(), base_imp());
        assert_eq!(
            classify_lockfile_graph_with_ranges(&lock, &HashMap::new()),
            DedupeFastClassification::Unknown
        );

        // 2. Transitive dist-tag -> Unknown.
        let mut dist_tag_ranges = HashMap::new();
        dist_tag_ranges.insert(
            consumer_key_for_locked(&lock.packages[0]),
            ConsumerDepRanges {
                dependencies: BTreeMap::from([("shared".into(), "latest".into())]),
                ..Default::default()
            },
        );
        dist_tag_ranges.insert(
            consumer_key_for_locked(&lock.packages[1]),
            ConsumerDepRanges {
                dependencies: BTreeMap::from([("shared".into(), "^2.0.0".into())]),
                ..Default::default()
            },
        );
        assert_eq!(
            classify_lockfile_graph_with_ranges(&lock, &dist_tag_ranges),
            DedupeFastClassification::Unknown
        );

        // 3. Override targeting duplicated name -> Unknown.
        let mut imp_override = base_imp();
        imp_override
            .overrides
            .insert("consumer-a>shared".into(), "1.0.0".into());
        let lock_override = base_lockfile(base_packages(), imp_override);
        assert_eq!(
            classify_lockfile_graph_with_ranges(&lock_override, &HashMap::new()),
            DedupeFastClassification::Unknown
        );

        // 4. packageExtensions -> Unknown.
        let mut imp_ext = base_imp();
        imp_ext.package_extensions_fingerprint = Some("sha256-ext".into());
        let lock_ext = base_lockfile(base_packages(), imp_ext);
        assert_eq!(
            classify_lockfile_graph_with_ranges(&lock_ext, &HashMap::new()),
            DedupeFastClassification::Unknown
        );

        // 5. Git consumer -> Unknown.
        let mut git_pkgs = base_packages();
        git_pkgs[0].source = Some("git+https://github.com/example/a.git#deadbeef".into());
        let lock_git = base_lockfile(git_pkgs, base_imp());
        assert_eq!(
            classify_lockfile_graph_with_ranges(&lock_git, &HashMap::new()),
            DedupeFastClassification::Unknown
        );

        // 6. Ambient peer with duplicated name -> Unknown.
        let mut imp_ambient = base_imp();
        imp_ambient
            .ambient_peer_installs
            .push("shared@1.0.0".into());
        let lock_ambient = base_lockfile(base_packages(), imp_ambient);
        assert_eq!(
            classify_lockfile_graph_with_ranges(&lock_ambient, &HashMap::new()),
            DedupeFastClassification::Unknown
        );

        // 7. Prerelease candidate -> Unknown.
        let mut pre_pkgs = base_packages();
        pre_pkgs[3].version = "2.0.0-alpha.1".into();
        let lock_pre = base_lockfile(pre_pkgs, base_imp());
        assert_eq!(
            classify_lockfile_graph_with_ranges(&lock_pre, &HashMap::new()),
            DedupeFastClassification::Unknown
        );

        // 8. Peer-only duplicated version -> Unknown.
        let mut peer_pkgs = vec![
            make_pkg(
                1,
                "consumer-a",
                "1.0.0",
                Some("registry+https://registry.npmjs.org"),
                &[("shared", 3)],
            ),
            make_pkg(
                3,
                "shared",
                "1.0.0",
                Some("registry+https://registry.npmjs.org"),
                &[],
            ),
            make_pkg(
                4,
                "shared",
                "2.0.0",
                Some("registry+https://registry.npmjs.org"),
                &[],
            ),
        ];
        peer_pkgs[0]
            .peer_targets
            .insert("shared".into(), test_instance_id(4));
        let mut imp_peer = ImporterSnapshot::default();
        imp_peer
            .dependencies
            .insert("consumer-a".into(), "^1.0.0".into());
        imp_peer
            .root_resolutions
            .insert("consumer-a".into(), make_root_res("consumer-a", "1.0.0", 1));
        let lock_peer = base_lockfile(peer_pkgs, imp_peer);
        let mut peer_ranges = HashMap::new();
        peer_ranges.insert(
            consumer_key_for_locked(&lock_peer.packages[0]),
            ConsumerDepRanges {
                dependencies: BTreeMap::from([("shared".into(), "^1.0.0".into())]),
                ..Default::default()
            },
        );
        assert_eq!(
            classify_lockfile_graph_with_ranges(&lock_peer, &peer_ranges),
            DedupeFastClassification::Unknown
        );
    }

    #[tokio::test]
    async fn differential_classifier_unchanged_never_disagrees_with_full_resolver() {
        use axum::{Json, Router, extract::Path as AxumPath, routing::get};

        // Deterministically generate up to 48 single-importer graphs with two
        // locked `shared` versions, varying direct roots, root-preference
        // shadowing, overlapping vs disjoint transitive ranges, and modes.
        struct Rng(u64);
        impl Rng {
            fn next_usize(&mut self, bound: usize) -> usize {
                self.0 = self
                    .0
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                ((self.0 >> 33) as usize) % bound
            }
        }

        let shared_versions = ["1.0.0", "1.1.0", "1.2.0", "2.0.0", "2.1.0"];
        let range_choices = [
            "1.0.0",
            "1.1.0",
            "1.2.0",
            "2.0.0",
            "2.1.0",
            "^1.0.0",
            "^1.1.0",
            "^1.2.0",
            "^2.0.0",
            "^2.1.0",
            ">=1.0.0 <2.0.0",
            ">=1.0.0",
        ];

        let mut rng = Rng(0x5eed_cafe_1234_5678);
        let mut unchanged_cases = 0usize;
        let mut collapsible_cases = 0usize;

        for case_idx in 0..48 {
            // Pick 2 distinct locked versions of `shared`.
            let v1 = shared_versions[rng.next_usize(3)];
            let v2 = shared_versions[1 + rng.next_usize(4)];
            if v1 == v2 {
                continue;
            }
            let (low_v, high_v) = if NpmVersion::parse(v1).unwrap() < NpmVersion::parse(v2).unwrap()
            {
                (v1, v2)
            } else {
                (v2, v1)
            };

            let pick_range_for = |target: &str, rng: &mut Rng| -> &'static str {
                let target_v = NpmVersion::parse(target).unwrap();
                let valid: Vec<&'static str> = range_choices
                    .iter()
                    .copied()
                    .filter(|r| NpmRange::parse(r).unwrap().satisfies(&target_v))
                    .collect();
                valid[rng.next_usize(valid.len())]
            };

            let range_a = pick_range_for(low_v, &mut rng);
            let range_b = pick_range_for(high_v, &mut rng);
            let include_root_shared = rng.next_usize(3) == 0;
            let root_shared_v = if rng.next_usize(2) == 0 {
                low_v
            } else {
                high_v
            };
            let root_shared_range = pick_range_for(root_shared_v, &mut rng);
            let mode = if rng.next_usize(4) == 0 {
                ResolutionMode::LowestDirect
            } else {
                ResolutionMode::Highest
            };

            // Build synthetic registry packuments for this case.
            let packuments: Arc<HashMap<String, serde_json::Value>> = Arc::new(HashMap::from([
                (
                    "consumer-a".to_string(),
                    serde_json::json!({
                        "name": "consumer-a",
                        "dist-tags": { "latest": "1.0.0" },
                        "versions": {
                            "1.0.0": {
                                "name": "consumer-a",
                                "version": "1.0.0",
                                "dependencies": { "shared": range_a },
                                "dist": {
                                    "tarball": "https://registry.npmjs.org/consumer-a/-/consumer-a-1.0.0.tgz",
                                    "integrity": "sha512-consumer-a"
                                }
                            }
                        }
                    }),
                ),
                (
                    "consumer-b".to_string(),
                    serde_json::json!({
                        "name": "consumer-b",
                        "dist-tags": { "latest": "1.0.0" },
                        "versions": {
                            "1.0.0": {
                                "name": "consumer-b",
                                "version": "1.0.0",
                                "dependencies": { "shared": range_b },
                                "dist": {
                                    "tarball": "https://registry.npmjs.org/consumer-b/-/consumer-b-1.0.0.tgz",
                                    "integrity": "sha512-consumer-b"
                                }
                            }
                        }
                    }),
                ),
                (
                    "shared".to_string(),
                    serde_json::json!({
                        "name": "shared",
                        "dist-tags": { "latest": "2.1.0" },
                        "versions": shared_versions.iter().map(|v| {
                            (v.to_string(), serde_json::json!({
                                "name": "shared",
                                "version": v,
                                "dist": {
                                    "tarball": format!("https://registry.npmjs.org/shared/-/shared-{v}.tgz"),
                                    "integrity": format!("sha512-shared-{v}")
                                }
                            }))
                        }).collect::<serde_json::Map<_, _>>()
                    }),
                ),
            ]));

            let docs = Arc::clone(&packuments);
            let app = Router::new().route(
                "/{name}",
                get(move |AxumPath(name): AxumPath<String>| {
                    let docs = Arc::clone(&docs);
                    async move {
                        let body = docs
                            .get(&name)
                            .cloned()
                            .unwrap_or_else(|| serde_json::json!({}));
                        Json(body)
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });

            // Build the lockfile snapshot for this case.
            let registry_src = "registry+https://registry.npmjs.org";
            let packages = vec![
                make_pkg(
                    1,
                    "consumer-a",
                    "1.0.0",
                    Some(registry_src),
                    &[("shared", 3)],
                ),
                make_pkg(
                    2,
                    "consumer-b",
                    "1.0.0",
                    Some(registry_src),
                    &[("shared", 4)],
                ),
                make_pkg(3, "shared", low_v, Some(registry_src), &[]),
                make_pkg(4, "shared", high_v, Some(registry_src), &[]),
            ];
            let mut imp = ImporterSnapshot::default();
            imp.dependencies
                .insert("consumer-a".into(), "^1.0.0".into());
            imp.dependencies
                .insert("consumer-b".into(), "^1.0.0".into());
            imp.root_resolutions
                .insert("consumer-a".into(), make_root_res("consumer-a", "1.0.0", 1));
            imp.root_resolutions
                .insert("consumer-b".into(), make_root_res("consumer-b", "1.0.0", 2));
            if include_root_shared {
                let root_id = if root_shared_v == low_v { 3 } else { 4 };
                imp.dependencies
                    .insert("shared".into(), root_shared_range.into());
                imp.root_resolutions.insert(
                    "shared".into(),
                    make_root_res("shared", root_shared_v, root_id),
                );
            }
            if mode == ResolutionMode::LowestDirect {
                imp.resolution_mode = Some("lowest-direct".into());
            }
            let lock = base_lockfile(packages, imp);

            let mut consumer_ranges = HashMap::new();
            consumer_ranges.insert(
                consumer_key_for_locked(&lock.packages[0]),
                ConsumerDepRanges {
                    dependencies: BTreeMap::from([("shared".into(), range_a.into())]),
                    ..Default::default()
                },
            );
            consumer_ranges.insert(
                consumer_key_for_locked(&lock.packages[1]),
                ConsumerDepRanges {
                    dependencies: BTreeMap::from([("shared".into(), range_b.into())]),
                    ..Default::default()
                },
            );

            let classification = classify_lockfile_graph_with_ranges(&lock, &consumer_ranges);
            match classification {
                DedupeFastClassification::Unchanged => unchanged_cases += 1,
                DedupeFastClassification::Collapsible => collapsible_cases += 1,
                DedupeFastClassification::Unknown => {}
            }

            // Run the REAL greedy resolver with the exact same `PreferredVersionSet`
            // and `ResolutionMode` used by `lpm dedupe --strategy locked`.
            let client = Arc::new(
                RegistryClient::new()
                    .with_npm_transport_url(format!("http://{addr}"))
                    .without_metadata_memory_cache()
                    .with_cache_dir(None),
            );
            let mut root_deps = HashMap::from([
                ("consumer-a".to_string(), "^1.0.0".to_string()),
                ("consumer-b".to_string(), "^1.0.0".to_string()),
            ]);
            if include_root_shared {
                root_deps.insert("shared".to_string(), root_shared_range.to_string());
            }
            let policy = lpm_resolver::ResolverPolicy::default()
                .with_resolution_mode(mode)
                .with_preferred_versions(Arc::new(build_preferred_versions(&lock)));
            let route_table = RouteTable::new(
                lpm_registry::RouteMode::Direct,
                lpm_registry::NpmrcConfig::default(),
            )
            .unwrap();
            let resolved = lpm_resolver::resolve_dependencies_routed_with_policy(
                client,
                root_deps,
                route_table,
                policy,
            )
            .await
            .expect("differential resolve must succeed");

            if classification == DedupeFastClassification::Unchanged {
                let by_id: HashMap<PackageInstanceId, &lpm_lockfile::LockedPackage> = lock
                    .packages
                    .iter()
                    .map(|p| (p.instance_id.unwrap(), p))
                    .collect();

                let mut resolved_nodes: Vec<(String, String)> = resolved
                    .packages
                    .iter()
                    .map(|p| {
                        (
                            p.package.as_canonical_cow().into_owned(),
                            p.version.to_string(),
                        )
                    })
                    .collect();
                resolved_nodes.sort();
                let mut expected_nodes: Vec<(String, String)> = lock
                    .packages
                    .iter()
                    .map(|p| (p.name.clone(), p.version.clone()))
                    .collect();
                expected_nodes.sort();
                assert_eq!(
                    resolved_nodes, expected_nodes,
                    "case {case_idx} classified Unchanged but resolved package set disagreed (a={range_a}, b={range_b}, root={include_root_shared}:{root_shared_range}@{root_shared_v}, mode={mode:?})"
                );

                let mut resolved_edges: BTreeMap<(String, String), BTreeMap<String, String>> =
                    BTreeMap::new();
                for pkg in &resolved.packages {
                    let edges = pkg.dependencies.iter().cloned().collect();
                    resolved_edges.insert(
                        (
                            pkg.package.as_canonical_cow().into_owned(),
                            pkg.version.to_string(),
                        ),
                        edges,
                    );
                }
                let mut expected_edges: BTreeMap<(String, String), BTreeMap<String, String>> =
                    BTreeMap::new();
                for pkg in &lock.packages {
                    let edges = pkg
                        .dependency_targets
                        .iter()
                        .map(|(dep, id)| (dep.clone(), by_id[id].version.clone()))
                        .collect();
                    expected_edges.insert((pkg.name.clone(), pkg.version.clone()), edges);
                }
                assert_eq!(
                    resolved_edges, expected_edges,
                    "case {case_idx} classified Unchanged but resolved edges disagreed (a={range_a}, b={range_b}, root={include_root_shared}:{root_shared_range}@{root_shared_v}, mode={mode:?})"
                );

                let resolved_roots: BTreeMap<String, String> = resolved
                    .root_resolutions
                    .iter()
                    .map(|(local, root)| (local.clone(), root.version.to_string()))
                    .collect();
                let expected_roots: BTreeMap<String, String> = lock.importers["."]
                    .root_resolutions
                    .iter()
                    .map(|(local, root)| (local.clone(), root.version.clone()))
                    .collect();
                assert_eq!(
                    resolved_roots, expected_roots,
                    "case {case_idx} classified Unchanged but root resolutions disagreed"
                );
            }

            server.abort();
        }

        assert!(
            unchanged_cases > 0 && collapsible_cases > 0,
            "differential suite must exercise both Unchanged ({unchanged_cases}) and Collapsible ({collapsible_cases}) graphs"
        );
    }

    #[test]
    fn fast_classifier_bails_out_on_multi_importer_peer_split_orphan_peer_target_and_catalog_tag() {
        let src = Some("registry+https://registry.npmjs.org");

        // 1. Multi-importer workspace always returns Unknown.
        let mut ws_lock = base_lockfile(
            vec![
                make_pkg(1, "consumer-a", "1.0.0", src, &[("shared", 3)]),
                make_pkg(2, "consumer-b", "1.0.0", src, &[("shared", 4)]),
                make_pkg(3, "shared", "1.0.0", src, &[]),
                make_pkg(4, "shared", "2.0.0", src, &[]),
            ],
            {
                let mut imp = ImporterSnapshot::default();
                imp.dependencies
                    .insert("consumer-a".into(), "^1.0.0".into());
                imp.root_resolutions
                    .insert("consumer-a".into(), make_root_res("consumer-a", "1.0.0", 1));
                imp
            },
        );
        let mut imp_b = ImporterSnapshot::default();
        imp_b
            .dependencies
            .insert("consumer-b".into(), "^1.0.0".into());
        imp_b
            .root_resolutions
            .insert("consumer-b".into(), make_root_res("consumer-b", "1.0.0", 2));
        ws_lock.importers.insert("packages/b".into(), imp_b);
        assert_eq!(
            classify_lockfile_graph_with_ranges(&ws_lock, &HashMap::new()),
            DedupeFastClassification::Unknown
        );

        // 2. Same (name, version) with multiple PackageInstanceIds returns Unknown.
        let peer_split_pkgs = vec![
            make_pkg(1, "consumer-a", "1.0.0", src, &[("shared", 3)]),
            make_pkg(2, "consumer-b", "1.0.0", src, &[("shared", 4)]),
            make_pkg(3, "shared", "1.0.0", src, &[]),
            make_pkg(4, "shared", "2.0.0", src, &[]),
            make_pkg(5, "shared", "1.0.0", src, &[]),
        ];
        let mut imp_split = ImporterSnapshot::default();
        imp_split
            .dependencies
            .insert("consumer-a".into(), "^1.0.0".into());
        imp_split
            .dependencies
            .insert("consumer-b".into(), "^1.0.0".into());
        imp_split
            .root_resolutions
            .insert("consumer-a".into(), make_root_res("consumer-a", "1.0.0", 1));
        imp_split
            .root_resolutions
            .insert("consumer-b".into(), make_root_res("consumer-b", "1.0.0", 2));
        let lock_split = base_lockfile(peer_split_pkgs, imp_split);
        assert_eq!(
            classify_lockfile_graph_with_ranges(&lock_split, &HashMap::new()),
            DedupeFastClassification::Unknown
        );

        // 3. Orphaned non-duplicated row returns Unknown.
        let orphan_pkgs = vec![
            make_pkg(1, "consumer-a", "1.0.0", src, &[("shared", 3)]),
            make_pkg(2, "consumer-b", "1.0.0", src, &[("shared", 4)]),
            make_pkg(3, "shared", "1.0.0", src, &[]),
            make_pkg(4, "shared", "2.0.0", src, &[]),
            make_pkg(5, "orphan-pkg", "1.0.0", src, &[]),
        ];
        let mut imp_orphan = ImporterSnapshot::default();
        imp_orphan
            .dependencies
            .insert("consumer-a".into(), "^1.0.0".into());
        imp_orphan
            .dependencies
            .insert("consumer-b".into(), "^1.0.0".into());
        imp_orphan
            .root_resolutions
            .insert("consumer-a".into(), make_root_res("consumer-a", "1.0.0", 1));
        imp_orphan
            .root_resolutions
            .insert("consumer-b".into(), make_root_res("consumer-b", "1.0.0", 2));
        let lock_orphan = base_lockfile(orphan_pkgs, imp_orphan);
        let mut disjoint_ranges = HashMap::new();
        disjoint_ranges.insert(
            consumer_key_for_locked(&lock_orphan.packages[0]),
            ConsumerDepRanges {
                dependencies: BTreeMap::from([("shared".into(), "^1.0.0".into())]),
                ..Default::default()
            },
        );
        disjoint_ranges.insert(
            consumer_key_for_locked(&lock_orphan.packages[1]),
            ConsumerDepRanges {
                dependencies: BTreeMap::from([("shared".into(), "^2.0.0".into())]),
                ..Default::default()
            },
        );
        assert_eq!(
            classify_lockfile_graph_with_ranges(&lock_orphan, &disjoint_ranges),
            DedupeFastClassification::Unknown
        );

        // 4. `peer_targets` referencing a duplicated name returns Unknown.
        let mut peer_consumer = make_pkg(1, "consumer-a", "1.0.0", src, &[("shared", 3)]);
        peer_consumer
            .peer_targets
            .insert("shared".into(), test_instance_id(3));
        let peer_target_pkgs = vec![
            peer_consumer,
            make_pkg(2, "consumer-b", "1.0.0", src, &[("shared", 4)]),
            make_pkg(3, "shared", "1.0.0", src, &[]),
            make_pkg(4, "shared", "2.0.0", src, &[]),
        ];
        let mut imp_pt = ImporterSnapshot::default();
        imp_pt
            .dependencies
            .insert("consumer-a".into(), "^1.0.0".into());
        imp_pt
            .dependencies
            .insert("consumer-b".into(), "^1.0.0".into());
        imp_pt
            .root_resolutions
            .insert("consumer-a".into(), make_root_res("consumer-a", "1.0.0", 1));
        imp_pt
            .root_resolutions
            .insert("consumer-b".into(), make_root_res("consumer-b", "1.0.0", 2));
        let lock_pt = base_lockfile(peer_target_pkgs, imp_pt);
        assert_eq!(
            classify_lockfile_graph_with_ranges(&lock_pt, &disjoint_ranges),
            DedupeFastClassification::Unknown
        );

        // 5. Catalog-derived dist-tag root returns Unknown.
        let cat_pkgs = vec![
            make_pkg(1, "consumer-a", "1.0.0", src, &[("shared", 3)]),
            make_pkg(2, "consumer-b", "1.0.0", src, &[("shared", 4)]),
            make_pkg(3, "shared", "1.0.0", src, &[]),
            make_pkg(4, "shared", "2.0.0", src, &[]),
        ];
        let mut imp_cat = ImporterSnapshot::default();
        imp_cat
            .dependencies
            .insert("consumer-a".into(), "^1.0.0".into());
        imp_cat
            .dependencies
            .insert("consumer-b".into(), "^1.0.0".into());
        imp_cat
            .dependencies
            .insert("shared".into(), "catalog:".into());
        imp_cat.catalogs.insert(
            "default".into(),
            BTreeMap::from([("shared".into(), "latest".into())]),
        );
        imp_cat
            .root_resolutions
            .insert("consumer-a".into(), make_root_res("consumer-a", "1.0.0", 1));
        imp_cat
            .root_resolutions
            .insert("consumer-b".into(), make_root_res("consumer-b", "1.0.0", 2));
        imp_cat
            .root_resolutions
            .insert("shared".into(), make_root_res("shared", "2.0.0", 4));
        let lock_cat = base_lockfile(cat_pkgs, imp_cat);
        assert_eq!(
            classify_lockfile_graph_with_ranges(&lock_cat, &disjoint_ranges),
            DedupeFastClassification::Unknown
        );
    }

    #[tokio::test]
    async fn mismatched_locked_registry_origin_returns_unknown_without_public_npm_requests() {
        use axum::{Json, Router, routing::get};
        use std::sync::atomic::AtomicUsize;

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let app = Router::new().route(
            "/{*rest}",
            get(move || {
                let hits = Arc::clone(&hits_clone);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!({}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("HOME", home.path().as_os_str().to_owned()),
            ("USERPROFILE", home.path().as_os_str().to_owned()),
        ]);
        let project_dir = tempfile::tempdir().unwrap();
        let private_src = Some("registry+https://private.corp.example");
        let packages = vec![
            make_pkg(
                1,
                "private-consumer-a",
                "1.0.0",
                private_src,
                &[("shared", 3)],
            ),
            make_pkg(
                2,
                "private-consumer-b",
                "1.0.0",
                private_src,
                &[("shared", 4)],
            ),
            make_pkg(3, "shared", "1.0.0", private_src, &[]),
            make_pkg(4, "shared", "2.0.0", private_src, &[]),
        ];
        let mut imp = ImporterSnapshot::default();
        imp.dependencies
            .insert("private-consumer-a".into(), "^1.0.0".into());
        imp.dependencies
            .insert("private-consumer-b".into(), "^1.0.0".into());
        imp.root_resolutions.insert(
            "private-consumer-a".into(),
            make_root_res("private-consumer-a", "1.0.0", 1),
        );
        imp.root_resolutions.insert(
            "private-consumer-b".into(),
            make_root_res("private-consumer-b", "1.0.0", 2),
        );
        let lock = base_lockfile(packages, imp);

        let client = RegistryClient::new()
            .with_npm_transport_url(format!("http://{addr}"))
            .without_metadata_memory_cache()
            .with_cache_dir(None);
        let result = classify_lockfile_dedupe_fast(&client, project_dir.path(), &lock, false).await;
        assert_eq!(result, DedupeFastClassification::Unknown);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "mismatched locked origin must bail out before sending any request to public npm"
        );

        server.abort();
    }

    #[tokio::test]
    async fn dedupe_range_cache_refuses_symlinks_expires_entries_and_respects_no_store() {
        use axum::{Router, http::HeaderMap, http::header::CACHE_CONTROL, routing::get};

        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("HOME", home.path().as_os_str().to_owned()),
            ("USERPROFILE", home.path().as_os_str().to_owned()),
        ]);
        let cache_dir = dedupe_range_cache_dir().unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();

        // 1. Expired and future clock-skewed cache entries are skipped.
        let expired_path = cache_dir.join("expired.json");
        let expired = CachedConsumerDepRanges {
            expires_at_unix_secs: 1,
            ranges: ConsumerDepRanges {
                dependencies: BTreeMap::from([("shared".into(), "^1.0.0".into())]),
                ..Default::default()
            },
        };
        std::fs::write(&expired_path, serde_json::to_vec(&expired).unwrap()).unwrap();
        assert!(read_dedupe_range_cache(&expired_path).is_none());

        let skewed_path = cache_dir.join("skewed.json");
        let skewed = CachedConsumerDepRanges {
            expires_at_unix_secs: unix_now_secs() + DEDUPE_RANGE_CACHE_TTL_SECS + 3600,
            ranges: ConsumerDepRanges {
                dependencies: BTreeMap::from([("shared".into(), "^1.0.0".into())]),
                ..Default::default()
            },
        };
        std::fs::write(&skewed_path, serde_json::to_vec(&skewed).unwrap()).unwrap();
        assert!(
            read_dedupe_range_cache(&skewed_path).is_none(),
            "clock-skewed entries far past TTL must be rejected"
        );

        // 2. Valid cache entry is read; symlink pointing to it is refused.
        let valid_path = cache_dir.join("valid.json");
        write_dedupe_range_cache(
            &valid_path,
            &ConsumerDepRanges {
                dependencies: BTreeMap::from([("shared".into(), "^1.0.0".into())]),
                ..Default::default()
            },
        );
        assert!(read_dedupe_range_cache(&valid_path).is_some());

        #[cfg(unix)]
        {
            let link_path = cache_dir.join("symlink.json");
            std::os::unix::fs::symlink(&valid_path, &link_path).unwrap();
            assert!(
                read_dedupe_range_cache(&link_path).is_none(),
                "dedupe range cache must refuse symlinked entries"
            );
        }

        // 3. Cacheable `200 OK` hits cache on run 2 (1 HTTP total) and populates
        //    `dedupe-ranges`, whereas `Cache-Control: no-store` is never cached
        //    (2 HTTP requests across 2 runs and no `dedupe-ranges` file).
        use std::sync::atomic::AtomicUsize;
        let cacheable_hits = Arc::new(AtomicUsize::new(0));
        let no_store_hits = Arc::new(AtomicUsize::new(0));
        let ch = Arc::clone(&cacheable_hits);
        let nsh = Arc::clone(&no_store_hits);
        let app = Router::new()
            .route(
                "/cacheable-consumer/1.0.0",
                get(move || {
                    let ch = Arc::clone(&ch);
                    async move {
                        ch.fetch_add(1, Ordering::SeqCst);
                        let mut headers = HeaderMap::new();
                        headers.insert(CACHE_CONTROL, "public, max-age=300".parse().unwrap());
                        (
                            headers,
                            axum::Json(serde_json::json!({
                                "name": "cacheable-consumer",
                                "version": "1.0.0",
                                "dependencies": { "shared": "^1.0.0" },
                                "dist": {
                                    "tarball": "https://registry.npmjs.org/cacheable-consumer/-/cacheable-consumer-1.0.0.tgz",
                                    "integrity": "sha512-cacheable"
                                }
                            })),
                        )
                    }
                }),
            )
            .route(
                "/no-store-consumer/1.0.0",
                get(move || {
                    let nsh = Arc::clone(&nsh);
                    async move {
                        nsh.fetch_add(1, Ordering::SeqCst);
                        let mut headers = HeaderMap::new();
                        headers.insert(CACHE_CONTROL, "no-store".parse().unwrap());
                        (
                            headers,
                            axum::Json(serde_json::json!({
                                "name": "no-store-consumer",
                                "version": "1.0.0",
                                "dependencies": { "shared": "^1.0.0" },
                                "dist": {
                                    "tarball": "https://registry.npmjs.org/no-store-consumer/-/no-store-consumer-1.0.0.tgz",
                                    "integrity": "sha512-nostore"
                                }
                            })),
                        )
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let project_dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_npm_transport_url(format!("http://{addr}"))
            .with_cache_dir(Some(home.path().join("cache/metadata")));

        let cacheable_consumer = ConsumerKey {
            name: "cacheable-consumer".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            integrity: Some("sha512-cacheable".into()),
        };
        let no_store_consumer = ConsumerKey {
            name: "no-store-consumer".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            integrity: Some("sha512-nostore".into()),
        };

        for _ in 0..2 {
            let ranges = fetch_consumer_ranges(
                &client,
                project_dir.path(),
                &[cacheable_consumer.clone(), no_store_consumer.clone()],
                false,
            )
            .await
            .expect("consumer range fetch should succeed");
            client.flush_pending_cache_writes().await;
            assert_eq!(
                ranges[&cacheable_consumer]
                    .dependencies
                    .get("shared")
                    .map(String::as_str),
                Some("^1.0.0")
            );
            assert_eq!(
                ranges[&no_store_consumer]
                    .dependencies
                    .get("shared")
                    .map(String::as_str),
                Some("^1.0.0")
            );
        }

        assert_eq!(
            cacheable_hits.load(Ordering::SeqCst),
            1,
            "cacheable 200 OK response must hit cache on run 2"
        );
        assert_eq!(
            no_store_hits.load(Ordering::SeqCst),
            2,
            "Cache-Control: no-store response must never be served from cache on run 2"
        );
        let cacheable_route_id = client
            .routed_cache_identity(&cacheable_consumer.name, &UpstreamRoute::NpmDirect)
            .unwrap();
        let cacheable_file =
            dedupe_range_cache_path(&cache_dir, &cacheable_route_id, &cacheable_consumer);
        assert!(
            cacheable_file.is_file(),
            "cacheable consumer should populate dedupe-ranges once confirmed cached"
        );
        let no_store_route_id = client
            .routed_cache_identity(&no_store_consumer.name, &UpstreamRoute::NpmDirect)
            .unwrap();
        let no_store_file =
            dedupe_range_cache_path(&cache_dir, &no_store_route_id, &no_store_consumer);
        assert!(
            !no_store_file.exists(),
            "Cache-Control: no-store responses must never be persisted to dedupe-ranges"
        );

        server.abort();
    }

    #[tokio::test]
    async fn same_host_different_registry_base_path_returns_unknown_without_network_requests() {
        use axum::{Json, Router, routing::get};
        use std::sync::atomic::AtomicUsize;

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let app = Router::new().route(
            "/{*rest}",
            get(move || {
                let hits = Arc::clone(&hits_clone);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!({}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // `.npmrc` routes `@corp` to `/npm/team-b`, while `lpm.lock` locked
        // the consumer from `/npm/team-a` on the EXACT same host and port.
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("HOME", home.path().as_os_str().to_owned()),
            ("USERPROFILE", home.path().as_os_str().to_owned()),
        ]);
        let project_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            project_dir.path().join(".npmrc"),
            format!("@corp:registry=http://{addr}/npm/team-b\n"),
        )
        .unwrap();

        let team_a_src = format!("registry+http://{addr}/npm/team-a");
        let packages = vec![
            make_pkg(
                1,
                "@corp/consumer-a",
                "1.0.0",
                Some(&team_a_src),
                &[("shared", 3)],
            ),
            make_pkg(
                2,
                "@corp/consumer-b",
                "1.0.0",
                Some(&team_a_src),
                &[("shared", 4)],
            ),
            make_pkg(
                3,
                "shared",
                "1.0.0",
                Some("registry+https://registry.npmjs.org"),
                &[],
            ),
            make_pkg(
                4,
                "shared",
                "2.0.0",
                Some("registry+https://registry.npmjs.org"),
                &[],
            ),
        ];
        let mut imp = ImporterSnapshot::default();
        imp.dependencies
            .insert("@corp/consumer-a".into(), "^1.0.0".into());
        imp.dependencies
            .insert("@corp/consumer-b".into(), "^1.0.0".into());
        imp.root_resolutions.insert(
            "@corp/consumer-a".into(),
            make_root_res("@corp/consumer-a", "1.0.0", 1),
        );
        imp.root_resolutions.insert(
            "@corp/consumer-b".into(),
            make_root_res("@corp/consumer-b", "1.0.0", 2),
        );
        let lock = base_lockfile(packages, imp);

        let client = RegistryClient::new()
            .without_metadata_memory_cache()
            .with_cache_dir(None);
        let result = classify_lockfile_dedupe_fast(&client, project_dir.path(), &lock, false).await;
        assert_eq!(result, DedupeFastClassification::Unknown);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "different registry base path on the same host must return Unknown without HTTP requests"
        );

        // Also verify an `@lpm.dev/` consumer locked to the default origin does
        // NOT match when the active client targets a custom LPM base URL.
        let route_table = RouteTable::from_env_and_filesystem(project_dir.path()).unwrap();
        let custom_lpm_client = RegistryClient::new()
            .with_base_url("https://lpm.internal.example/api")
            .without_metadata_memory_cache();
        let lpm_consumer = ConsumerKey {
            name: "@lpm.dev/owner.pkg".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://lpm.dev".into()),
            integrity: None,
        };
        assert!(
            route_for_consumer(&lpm_consumer, &route_table, &custom_lpm_client).is_none(),
            "@lpm.dev/ consumer must match active client base_url, not hardcoded default origin"
        );

        server.abort();
    }

    #[test]
    fn fast_classifier_accepts_provably_unchanged_peer_edge_to_duplicated_package() {
        let src = Some("registry+https://registry.npmjs.org");
        // Root provides `esbuild@0.25.0`; `other-tool` needs `esbuild@0.21.5`;
        // `esbuild-register` has a peer edge to root's `esbuild@0.25.0` with
        // peerDependencies `>=0.12 <1` (both versions satisfy, root uniquely provides 0.25.0).
        let mut esbuild_register = make_pkg(1, "esbuild-register", "3.6.0", src, &[]);
        esbuild_register
            .peer_targets
            .insert("esbuild".into(), test_instance_id(4));
        let packages = vec![
            esbuild_register,
            make_pkg(2, "other-tool", "1.0.0", src, &[("esbuild", 3)]),
            make_pkg(3, "esbuild", "0.21.5", src, &[]),
            make_pkg(4, "esbuild", "0.25.0", src, &[]),
        ];
        let mut imp = ImporterSnapshot::default();
        imp.dependencies.insert("esbuild".into(), "^0.25.0".into());
        imp.dependencies
            .insert("esbuild-register".into(), "^3.6.0".into());
        imp.dependencies
            .insert("other-tool".into(), "^1.0.0".into());
        imp.root_resolutions
            .insert("esbuild".into(), make_root_res("esbuild", "0.25.0", 4));
        imp.root_resolutions.insert(
            "esbuild-register".into(),
            make_root_res("esbuild-register", "3.6.0", 1),
        );
        imp.root_resolutions
            .insert("other-tool".into(), make_root_res("other-tool", "1.0.0", 2));
        let lock = base_lockfile(packages, imp);
        let mut ranges = HashMap::new();
        ranges.insert(
            consumer_key_for_locked(&lock.packages[0]),
            ConsumerDepRanges {
                peer_dependencies: BTreeMap::from([("esbuild".into(), ">=0.12 <1".into())]),
                ..Default::default()
            },
        );
        ranges.insert(
            consumer_key_for_locked(&lock.packages[1]),
            ConsumerDepRanges {
                dependencies: BTreeMap::from([("esbuild".into(), "^0.21.0".into())]),
                ..Default::default()
            },
        );
        assert_eq!(
            classify_lockfile_graph_with_ranges(&lock, &ranges),
            DedupeFastClassification::Unchanged
        );

        // If `esbuild-register` were bound to non-root `0.21.5` while root
        // provides `0.25.0` and the peer range accepts both, it must bail to Unknown.
        let mut stale_peer_lock = lock.clone();
        stale_peer_lock.packages[0]
            .peer_targets
            .insert("esbuild".into(), test_instance_id(3));
        assert_eq!(
            classify_lockfile_graph_with_ranges(&stale_peer_lock, &ranges),
            DedupeFastClassification::Unknown
        );

        // If an intermediate ancestor of `esbuild-register` supplies `0.21.5`,
        // peer resolution depends on ancestor precedence, so bail to Unknown.
        let mut ancestor_lock = lock;
        ancestor_lock.packages[1]
            .dependency_targets
            .insert("esbuild-register".into(), test_instance_id(1));
        assert_eq!(
            classify_lockfile_graph_with_ranges(&ancestor_lock, &ranges),
            DedupeFastClassification::Unknown
        );
    }

    #[test]
    fn fast_classifier_accepts_peer_edge_when_only_one_locked_version_satisfies_peer_range() {
        let src = Some("registry+https://registry.npmjs.org");
        let mut plugin = make_pkg(1, "plugin", "1.0.0", src, &[]);
        plugin
            .peer_targets
            .insert("shared".into(), test_instance_id(4));
        let packages = vec![
            plugin,
            make_pkg(2, "consumer-old", "1.0.0", src, &[("shared", 3)]),
            make_pkg(3, "shared", "1.0.0", src, &[]),
            make_pkg(4, "shared", "2.0.0", src, &[]),
            make_pkg(5, "consumer-new", "1.0.0", src, &[("shared", 4)]),
        ];
        let mut imp = ImporterSnapshot::default();
        imp.dependencies.insert("plugin".into(), "^1.0.0".into());
        imp.dependencies
            .insert("consumer-old".into(), "^1.0.0".into());
        imp.dependencies
            .insert("consumer-new".into(), "^1.0.0".into());
        imp.root_resolutions
            .insert("plugin".into(), make_root_res("plugin", "1.0.0", 1));
        imp.root_resolutions.insert(
            "consumer-old".into(),
            make_root_res("consumer-old", "1.0.0", 2),
        );
        imp.root_resolutions.insert(
            "consumer-new".into(),
            make_root_res("consumer-new", "1.0.0", 5),
        );
        let lock = base_lockfile(packages, imp);
        let mut ranges = HashMap::new();
        ranges.insert(
            consumer_key_for_locked(&lock.packages[0]),
            ConsumerDepRanges {
                peer_dependencies: BTreeMap::from([("shared".into(), "^2.0.0".into())]),
                ..Default::default()
            },
        );
        ranges.insert(
            consumer_key_for_locked(&lock.packages[1]),
            ConsumerDepRanges {
                dependencies: BTreeMap::from([("shared".into(), "^1.0.0".into())]),
                ..Default::default()
            },
        );
        ranges.insert(
            consumer_key_for_locked(&lock.packages[4]),
            ConsumerDepRanges {
                dependencies: BTreeMap::from([("shared".into(), "^2.0.0".into())]),
                ..Default::default()
            },
        );
        assert_eq!(
            classify_lockfile_graph_with_ranges(&lock, &ranges),
            DedupeFastClassification::Unchanged
        );
    }

    #[test]
    fn fast_classifier_rejects_aliased_root_dependency_for_peer_edge_to_duplicated_package() {
        let src = Some("registry+https://registry.npmjs.org");
        let mut plugin = make_pkg(1, "plugin", "1.0.0", src, &[]);
        plugin
            .peer_targets
            .insert("shared".into(), test_instance_id(3));
        let packages = vec![
            plugin,
            make_pkg(2, "consumer-new", "1.0.0", src, &[("shared", 4)]),
            make_pkg(3, "shared", "1.0.0", src, &[]),
            make_pkg(4, "shared", "2.0.0", src, &[]),
        ];
        let mut imp = ImporterSnapshot::default();
        imp.dependencies
            .insert("legacy".into(), "npm:shared@^1.0.0".into());
        imp.dependencies.insert("plugin".into(), "^1.0.0".into());
        imp.dependencies
            .insert("consumer-new".into(), "^1.0.0".into());
        imp.root_resolutions
            .insert("legacy".into(), make_root_res("shared", "1.0.0", 3));
        imp.root_resolutions
            .insert("plugin".into(), make_root_res("plugin", "1.0.0", 1));
        imp.root_resolutions.insert(
            "consumer-new".into(),
            make_root_res("consumer-new", "1.0.0", 2),
        );
        let lock = base_lockfile(packages, imp);
        let mut ranges = HashMap::new();
        ranges.insert(
            consumer_key_for_locked(&lock.packages[0]),
            ConsumerDepRanges {
                peer_dependencies: BTreeMap::from([("shared".into(), ">=1.0.0 <3.0.0".into())]),
                ..Default::default()
            },
        );
        ranges.insert(
            consumer_key_for_locked(&lock.packages[1]),
            ConsumerDepRanges {
                dependencies: BTreeMap::from([("shared".into(), "^2.0.0".into())]),
                ..Default::default()
            },
        );

        assert_eq!(
            classify_lockfile_graph_with_ranges(&lock, &ranges),
            DedupeFastClassification::Unknown,
            "aliased root dependency `legacy: npm:shared@1.0.0` must never satisfy a peer requirement on `shared`"
        );
    }
}
