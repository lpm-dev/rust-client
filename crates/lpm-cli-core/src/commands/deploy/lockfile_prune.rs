use lpm_common::LpmError;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::DEPLOY_WORKSPACE_DIR;
use super::manifest_rewrite::read_manifest_value;
use crate::commands::migrate::lockfile_failure;

type RemotePinKey = (String, String, Option<String>, Option<String>);
type LocalTarballPinKey = (String, String, Option<String>);

#[derive(Debug, Clone)]
pub(in crate::commands::deploy) struct PrunedDeployLockfile {
    pub(in crate::commands::deploy) package_count: usize,
    pub(in crate::commands::deploy) strict_frozen: bool,
    pub(in crate::commands::deploy) preferred_versions:
        Option<Arc<lpm_resolver::PreferredVersionSet>>,
    pub(in crate::commands::deploy) source_lock_path: PathBuf,
    pub(in crate::commands::deploy) allowed_remote: HashSet<RemotePinKey>,
    pub(in crate::commands::deploy) allowed_local_tarballs: HashSet<LocalTarballPinKey>,
}

fn workspace_importer_key(workspace_root: &Path, dir: &Path) -> Option<String> {
    let relative = dir.strip_prefix(workspace_root).ok().map(Path::to_path_buf);
    let relative = match relative {
        Some(rel) => rel,
        None => {
            let canon_root = workspace_root.canonicalize().ok()?;
            let canon_dir = dir.canonicalize().ok()?;
            canon_dir.strip_prefix(&canon_root).ok()?.to_path_buf()
        }
    };
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(seg) => parts.push(seg.to_string_lossy().into_owned()),
            _ => return None,
        }
    }
    if parts.is_empty() {
        Some(".".to_string())
    } else {
        Some(parts.join("/"))
    }
}

fn collect_allowed_pins<'a>(
    lockfiles: impl IntoIterator<Item = &'a lpm_lockfile::Lockfile>,
) -> (HashSet<RemotePinKey>, HashSet<LocalTarballPinKey>) {
    let mut allowed_remote = HashSet::new();
    let mut allowed_local_tarballs = HashSet::new();
    for lockfile in lockfiles {
        for pkg in lockfile
            .packages
            .iter()
            .chain(lockfile.workspace_packages.values())
        {
            if is_local_dir_or_link(pkg) {
                continue;
            }
            if is_local_file_tarball(pkg) {
                allowed_local_tarballs.insert((
                    pkg.name.clone(),
                    pkg.version.clone(),
                    pkg.integrity.clone(),
                ));
            } else {
                allowed_remote.insert((
                    pkg.name.clone(),
                    pkg.version.clone(),
                    normalized_remote_source(pkg.source.as_deref()),
                    pkg.integrity.clone(),
                ));
            }
        }
    }
    (allowed_remote, allowed_local_tarballs)
}

fn is_local_or_protocol_override_spec(spec: &str) -> bool {
    let trimmed = spec.trim();
    trimmed.starts_with("workspace:")
        || lpm_resolver::specifier::local_file_specifier_path(trimmed).is_some()
        || trimmed.starts_with("link:")
        || trimmed.starts_with("portal:")
        || trimmed.starts_with("catalog:")
        || trimmed.starts_with("patch:")
}

fn override_selector_target_name(selector: &str, is_yarn_resolution: bool) -> Option<String> {
    if is_yarn_resolution {
        let segments = lpm_common::split_yarn_resolution_segments(selector);
        if let Some(leaf) = segments.last().map(|s| s.trim())
            && !leaf.is_empty()
        {
            if let Ok(name) = lpm_resolver::override_selector_target_name(leaf) {
                return Some(name);
            }
            if let Some(rest) = leaf.strip_prefix('@') {
                return Some(
                    rest.split_once('@')
                        .map_or_else(|| leaf.to_string(), |(head, _)| format!("@{head}")),
                );
            }
            return Some(
                leaf.split_once('@')
                    .map_or_else(|| leaf.to_string(), |(name, _)| name.to_string()),
            );
        }
    }
    lpm_resolver::override_selector_target_name(selector).ok()
}

enum ExpandedRootOverride {
    Propagate(String),
    Local {
        spec: String,
        is_link: bool,
        rel_path: String,
    },
    Ignore,
}

fn expand_root_override_spec_classified(
    workspace_root_pkg: &lpm_workspace::PackageJson,
    selector: &str,
    raw_spec: &str,
    is_yarn_resolution: bool,
) -> Result<ExpandedRootOverride, LpmError> {
    let trimmed = raw_spec.trim();
    if trimmed.is_empty() {
        return Ok(ExpandedRootOverride::Ignore);
    }
    let resolved = if let Some(ref_name) = trimmed.strip_prefix('$') {
        if ref_name.is_empty() || ref_name.starts_with('$') {
            return Err(LpmError::Deploy(format!(
                "deploy: invalid workspace root override `{selector}`: `{raw_spec}` is not a valid `$<package>` reference"
            )));
        }
        // Match installer precedence (`optionalDependencies` before `dependencies`).
        let ref_spec = workspace_root_pkg
            .optional_dependencies
            .get(ref_name)
            .or_else(|| workspace_root_pkg.dependencies.get(ref_name))
            .or_else(|| workspace_root_pkg.dev_dependencies.get(ref_name))
            .or_else(|| workspace_root_pkg.peer_dependencies.get(ref_name))
            .ok_or_else(|| {
                LpmError::Deploy(format!(
                    "deploy: workspace root override `{selector}` references `${ref_name}`, which is not declared in workspace root dependencies"
                ))
            })?;
        let ref_trimmed = ref_spec.trim();
        if ref_trimmed.starts_with('$') {
            return Err(LpmError::Deploy(format!(
                "deploy: workspace root override `{selector}` cannot recursively reference `{ref_spec}`"
            )));
        }
        ref_trimmed.to_string()
    } else {
        trimmed.to_string()
    };

    let final_spec = if let Some(catalog_rest) = resolved.strip_prefix("catalog:") {
        let catalog_name = catalog_rest.trim();
        let pkg_name = if let Some(ref_name) = trimmed.strip_prefix('$') {
            ref_name.to_string()
        } else {
            override_selector_target_name(selector, is_yarn_resolution).ok_or_else(|| {
                LpmError::Deploy(format!(
                    "deploy: could not determine target package name for catalog override selector `{selector}`"
                ))
            })?
        };
        let entry = if catalog_name.is_empty() || catalog_name == "default" {
            workspace_root_pkg
                .catalogs
                .get("default")
                .and_then(|c| c.get(pkg_name.as_str()))
        } else {
            workspace_root_pkg
                .catalogs
                .get(catalog_name)
                .and_then(|c| c.get(pkg_name.as_str()))
        }
        .ok_or_else(|| {
            LpmError::Deploy(format!(
                "deploy: workspace root override `{selector}` references `{resolved}`, which is missing `{pkg_name}` in workspace catalogs"
            ))
        })?;
        entry.trim().to_string()
    } else {
        resolved
    };

    if let Some(rel) = final_spec.strip_prefix("link:") {
        return Ok(ExpandedRootOverride::Local {
            spec: final_spec.clone(),
            is_link: true,
            rel_path: rel.trim().to_string(),
        });
    }
    if let Some(rel) = lpm_resolver::specifier::local_file_specifier_path(&final_spec) {
        return Ok(ExpandedRootOverride::Local {
            spec: final_spec.clone(),
            is_link: false,
            rel_path: rel.trim().to_string(),
        });
    }
    if final_spec.is_empty()
        || final_spec.starts_with('$')
        || is_local_or_protocol_override_spec(&final_spec)
    {
        return Ok(ExpandedRootOverride::Ignore);
    }
    Ok(ExpandedRootOverride::Propagate(final_spec))
}

#[cfg(test)]
fn expand_root_override_spec(
    workspace_root_pkg: &lpm_workspace::PackageJson,
    selector: &str,
    raw_spec: &str,
    is_yarn_resolution: bool,
) -> Result<Option<String>, LpmError> {
    match expand_root_override_spec_classified(
        workspace_root_pkg,
        selector,
        raw_spec,
        is_yarn_resolution,
    )? {
        ExpandedRootOverride::Propagate(spec) => Ok(Some(spec)),
        ExpandedRootOverride::Local { .. } | ExpandedRootOverride::Ignore => Ok(None),
    }
}

#[derive(Debug, Clone)]
struct RootLocalOverride {
    source: lpm_resolver::OverrideSource,
    normalized_selector: String,
    selector: String,
    spec: String,
    is_link: bool,
    rel_path: String,
}

#[derive(Debug, Default)]
pub(in crate::commands::deploy) struct ExpandedRootOverrides {
    overrides: Vec<(String, String)>,
    resolutions: Vec<(String, String)>,
    lpm_overrides: Vec<(String, String)>,
    pnpm_overrides: Vec<(String, String)>,
    local_overrides: Vec<RootLocalOverride>,
}

impl ExpandedRootOverrides {
    fn is_empty(&self) -> bool {
        self.overrides.is_empty()
            && self.resolutions.is_empty()
            && self.lpm_overrides.is_empty()
            && self.pnpm_overrides.is_empty()
    }

    fn scan_payload_bytes(&self) -> Vec<u8> {
        let mut obj = serde_json::Map::new();
        for (label, entries) in [
            ("overrides", &self.overrides),
            ("resolutions", &self.resolutions),
            ("lpm.overrides", &self.lpm_overrides),
            ("pnpm.overrides", &self.pnpm_overrides),
        ] {
            if !entries.is_empty() {
                let mut m = serde_json::Map::new();
                for (k, v) in entries {
                    m.insert(k.clone(), serde_json::Value::String(v.clone()));
                }
                obj.insert(label.to_string(), serde_json::Value::Object(m));
            }
        }
        serde_json::to_vec(&obj).unwrap_or_default()
    }
}

fn normalized_override_selector_for_source(
    selector: &str,
    source: lpm_resolver::OverrideSource,
) -> String {
    lpm_resolver::normalized_override_selector_key(selector, source)
        .unwrap_or_else(|_| selector.trim().to_string())
}

fn expand_all_workspace_root_overrides(
    workspace_root_pkg: &lpm_workspace::PackageJson,
) -> Result<ExpandedRootOverrides, LpmError> {
    let mut out = ExpandedRootOverrides::default();
    let mut claimed_selectors: HashMap<String, lpm_resolver::OverrideSource> = HashMap::new();
    let mut collect_map = |source_kind: lpm_resolver::OverrideSource,
                           source: &HashMap<String, String>,
                           dest: &mut Vec<(String, String)>|
     -> Result<(), LpmError> {
        let is_yarn_resolution = source_kind == lpm_resolver::OverrideSource::Resolutions;
        let mut keys: Vec<&String> = source.keys().collect();
        keys.sort();
        for key in keys {
            let value = &source[key];
            let normalized_selector = normalized_override_selector_for_source(key, source_kind);
            let shadowed_by_higher_root_source = claimed_selectors
                .get(&normalized_selector)
                .is_some_and(|winner| winner.priority() > source_kind.priority());
            match expand_root_override_spec_classified(
                workspace_root_pkg,
                key,
                value,
                is_yarn_resolution,
            )? {
                ExpandedRootOverride::Propagate(expanded) => {
                    claimed_selectors
                        .entry(normalized_selector)
                        .or_insert(source_kind);
                    dest.push((key.clone(), expanded));
                }
                ExpandedRootOverride::Local {
                    spec,
                    is_link,
                    rel_path,
                } => {
                    if !shadowed_by_higher_root_source {
                        claimed_selectors
                            .entry(normalized_selector.clone())
                            .or_insert(source_kind);
                        out.local_overrides.push(RootLocalOverride {
                            source: source_kind,
                            normalized_selector,
                            selector: key.clone(),
                            spec,
                            is_link,
                            rel_path,
                        });
                    }
                }
                ExpandedRootOverride::Ignore => {
                    if !value.trim().is_empty() {
                        claimed_selectors
                            .entry(normalized_selector)
                            .or_insert(source_kind);
                    }
                }
            }
        }
        Ok(())
    };

    // Process in descending cross-source precedence order (`lpm.overrides >
    // overrides > resolutions > pnpm.overrides`) so root self-shadowing drops
    // superseded local overrides.
    if let Some(lpm_overrides) = workspace_root_pkg.lpm.as_ref().map(|l| &l.overrides) {
        collect_map(
            lpm_resolver::OverrideSource::LpmOverrides,
            lpm_overrides,
            &mut out.lpm_overrides,
        )?;
    }
    collect_map(
        lpm_resolver::OverrideSource::Overrides,
        &workspace_root_pkg.overrides,
        &mut out.overrides,
    )?;
    collect_map(
        lpm_resolver::OverrideSource::Resolutions,
        &workspace_root_pkg.resolutions,
        &mut out.resolutions,
    )?;
    if let Some(pnpm_overrides) = workspace_root_pkg
        .pnpm
        .as_ref()
        .and_then(|p| p.overrides.as_object())
    {
        let mut pnpm_map = HashMap::with_capacity(pnpm_overrides.len());
        for (key, value) in pnpm_overrides {
            if let Some(spec) = value.as_str() {
                pnpm_map.insert(key.clone(), spec.to_string());
            }
        }
        collect_map(
            lpm_resolver::OverrideSource::PnpmOverrides,
            &pnpm_map,
            &mut out.pnpm_overrides,
        )?;
    }
    Ok(out)
}

fn member_shadows_root_local_override(
    member_pkg: &lpm_workspace::PackageJson,
    local_override: &RootLocalOverride,
) -> bool {
    let min_prio = local_override.source.priority();
    let matches_source =
        |source: lpm_resolver::OverrideSource, map: &HashMap<String, String>| -> bool {
            source.priority() >= min_prio
                && map.keys().any(|k| {
                    normalized_override_selector_for_source(k, source)
                        == local_override.normalized_selector
                })
        };
    if let Some(lpm) = member_pkg.lpm.as_ref()
        && matches_source(lpm_resolver::OverrideSource::LpmOverrides, &lpm.overrides)
    {
        return true;
    }
    if matches_source(
        lpm_resolver::OverrideSource::Overrides,
        &member_pkg.overrides,
    ) {
        return true;
    }
    if matches_source(
        lpm_resolver::OverrideSource::Resolutions,
        &member_pkg.resolutions,
    ) {
        return true;
    }
    let pnpm_map = member_pkg.pnpm_overrides_map();
    matches_source(lpm_resolver::OverrideSource::PnpmOverrides, pnpm_map)
}

fn kept_manifest_dependencies(
    pkg: &lpm_workspace::PackageJson,
    mode: super::DependencyMode,
    no_optional: bool,
) -> HashMap<String, String> {
    let mut deps = match mode {
        super::DependencyMode::Production => pkg.dependencies.clone(),
        super::DependencyMode::Development => pkg
            .dev_dependencies
            .iter()
            .filter(|(name, _)| Some(name.as_str()) != pkg.name.as_deref())
            .map(|(name, spec)| (name.clone(), spec.clone()))
            .collect(),
    };
    for (name, spec) in &pkg.optional_dependencies {
        if !no_optional && matches!(mode, super::DependencyMode::Production) {
            deps.insert(name.clone(), spec.clone());
        } else {
            deps.remove(name);
        }
    }
    deps
}

fn collect_kept_member_closure<'a>(
    workspace: &'a lpm_workspace::Workspace,
    root_member: &'a lpm_workspace::WorkspaceMember,
    dependency_mode: super::DependencyMode,
    no_optional: bool,
) -> Vec<(&'a lpm_workspace::WorkspaceMember, HashMap<String, String>)> {
    let members_by_name: HashMap<&str, &'a lpm_workspace::WorkspaceMember> = workspace
        .members
        .iter()
        .filter_map(|m| m.package.name.as_deref().map(|n| (n, m)))
        .collect();
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut out = Vec::new();
    let mut queue = VecDeque::new();
    visited.insert(root_member.path.clone());
    queue.push_back((root_member, dependency_mode));

    while let Some((member, mode)) = queue.pop_front() {
        let kept = kept_manifest_dependencies(&member.package, mode, no_optional);
        for (local_name, raw_spec) in &kept {
            let trimmed = raw_spec.trim();
            if !trimmed.starts_with("workspace:") {
                continue;
            }
            let target_member = if let Some(rel) = lpm_workspace::workspace_relative_path(trimmed) {
                let target_path = member.path.join(rel);
                let target_canon = target_path.canonicalize().ok();
                workspace.members.iter().find(|candidate| {
                    candidate.path == target_path
                        || target_canon
                            .as_ref()
                            .zip(candidate.path.canonicalize().ok())
                            .is_some_and(|(a, b)| a == &b)
                })
            } else {
                lpm_workspace::parse_workspace_protocol(local_name, trimmed)
                    .and_then(|(target_name, _)| members_by_name.get(target_name).copied())
            };
            if let Some(provider) = target_member
                && visited.insert(provider.path.clone())
            {
                queue.push_back((provider, super::DependencyMode::Production));
            }
        }
        out.push((member, kept));
    }
    out
}

fn collect_reachable_locked_packages<'a>(
    projected: &'a lpm_lockfile::Lockfile,
    kept_dep_names: &HashSet<String>,
    no_optional: bool,
) -> Vec<&'a lpm_lockfile::LockedPackage> {
    if kept_dep_names.is_empty() || projected.packages.is_empty() {
        return Vec::new();
    }
    let exact_schema = projected.metadata.lockfile_version
        >= lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES;
    if exact_schema {
        let by_instance: HashMap<_, _> = projected
            .packages
            .iter()
            .filter_map(|pkg| pkg.instance_id.map(|id| (id, pkg)))
            .collect();
        let mut queue = VecDeque::new();
        for name in kept_dep_names {
            if let Some(root) = projected.root_resolutions.get(name)
                && let Some(id) = root.instance_id
            {
                queue.push_back(id);
            } else {
                for pkg in &projected.packages {
                    if pkg.name == *name
                        && let Some(id) = pkg.instance_id
                    {
                        queue.push_back(id);
                    }
                }
            }
        }
        let mut visited = HashSet::new();
        let mut out = Vec::new();
        while let Some(id) = queue.pop_front() {
            if !visited.insert(id) {
                continue;
            }
            let Some(&pkg) = by_instance.get(&id) else {
                continue;
            };
            out.push(pkg);
            let optional_set: HashSet<&str> = pkg
                .optional_dependencies
                .iter()
                .map(String::as_str)
                .collect();
            for (local_name, &child_id) in &pkg.dependency_targets {
                if no_optional && optional_set.contains(local_name.as_str()) {
                    continue;
                }
                queue.push_back(child_id);
            }
            for &peer_id in pkg.peer_targets.values() {
                queue.push_back(peer_id);
            }
        }
        return out;
    }

    let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, pkg) in projected.packages.iter().enumerate() {
        by_name.entry(pkg.name.as_str()).or_default().push(idx);
    }
    let mut visited = vec![false; projected.packages.len()];
    let mut queue = VecDeque::new();
    for name in kept_dep_names {
        let target_name = projected
            .root_resolutions
            .get(name)
            .map_or(name.as_str(), |r| r.package.as_str());
        if let Some(indices) = by_name.get(target_name) {
            for &idx in indices {
                if !visited[idx] {
                    visited[idx] = true;
                    queue.push_back(idx);
                }
            }
        }
    }
    let mut out = Vec::new();
    while let Some(idx) = queue.pop_front() {
        let pkg = &projected.packages[idx];
        out.push(pkg);
        let optional_set: HashSet<&str> = pkg
            .optional_dependencies
            .iter()
            .map(String::as_str)
            .collect();
        let alias_map: HashMap<&str, &str> = pkg
            .alias_dependencies
            .iter()
            .map(|[local, target]| (local.as_str(), target.as_str()))
            .collect();
        for dep_spec in &pkg.dependencies {
            let local_name = dep_spec
                .rsplit_once('@')
                .map_or(dep_spec.as_str(), |(name, _)| name);
            if no_optional && optional_set.contains(local_name) {
                continue;
            }
            let target_name = alias_map.get(local_name).copied().unwrap_or(local_name);
            if let Some(indices) = by_name.get(target_name) {
                for &child_idx in indices {
                    if !visited[child_idx] {
                        visited[child_idx] = true;
                        queue.push_back(child_idx);
                    }
                }
            }
        }
        for peer in &pkg.peer_edges {
            if let Some(indices) = by_name.get(peer.target_name.as_str()) {
                for &peer_idx in indices {
                    if !visited[peer_idx] {
                        visited[peer_idx] = true;
                        queue.push_back(peer_idx);
                    }
                }
            }
        }
        for peer_spec in &pkg.peers {
            let target_name = peer_spec
                .rsplit_once('@')
                .map_or(peer_spec.as_str(), |(name, _)| name);
            if let Some(indices) = by_name.get(target_name) {
                for &peer_idx in indices {
                    if !visited[peer_idx] {
                        visited[peer_idx] = true;
                        queue.push_back(peer_idx);
                    }
                }
            }
        }
    }
    out
}

fn manifest_closure_may_use_local_override(
    closure: &[(&lpm_workspace::WorkspaceMember, HashMap<String, String>)],
    local_override: &RootLocalOverride,
) -> bool {
    let mut closure_dep_targets: HashSet<String> = HashSet::new();
    let mut closure_member_names: HashSet<&str> = HashSet::new();
    for (member, kept_deps) in closure {
        if let Some(name) = member.package.name.as_deref() {
            closure_member_names.insert(name);
        }
        for (local_name, raw_spec) in kept_deps {
            let trimmed = raw_spec.trim();
            if let Some(alias) = lpm_resolver::ranges::parse_npm_alias(trimmed) {
                closure_dep_targets.insert(alias.target);
            } else {
                closure_dep_targets.insert(local_name.clone());
            }
        }
    }
    match lpm_resolver::parse_override_selector(&local_override.selector, local_override.source) {
        Ok(
            lpm_resolver::OverrideSelector::Name { name }
            | lpm_resolver::OverrideSelector::NameRange { name, .. },
        ) => closure_dep_targets.contains(&name),
        Ok(lpm_resolver::OverrideSelector::Path { parent, name, .. }) => {
            closure_dep_targets.contains(&parent)
                || (closure_member_names.contains(parent.as_str())
                    && closure_dep_targets.contains(&name))
        }
        Err(_) => override_selector_target_name(
            &local_override.selector,
            local_override.source == lpm_resolver::OverrideSource::Resolutions,
        )
        .is_some_and(|name| closure_dep_targets.contains(&name)),
    }
}

fn root_local_override_matches_locked_package(
    workspace_root: &Path,
    member_dir: &Path,
    override_entry: &RootLocalOverride,
    pkg: &lpm_lockfile::LockedPackage,
) -> bool {
    let Some(Ok(source)) = pkg.source_kind() else {
        return false;
    };
    let (pkg_is_link, pkg_rel) = match source {
        lpm_lockfile::Source::Link { path } => (true, path),
        lpm_lockfile::Source::Directory { path } => (false, path),
        _ => return false,
    };
    if pkg_is_link != override_entry.is_link {
        return false;
    }
    let override_path = workspace_root.join(&override_entry.rel_path);
    let override_canon = override_path.canonicalize().ok();
    let candidates = if Path::new(&pkg_rel).is_absolute() {
        vec![PathBuf::from(&pkg_rel)]
    } else {
        vec![member_dir.join(&pkg_rel), workspace_root.join(&pkg_rel)]
    };
    candidates.into_iter().any(
        |pkg_path| match (&override_canon, pkg_path.canonicalize().ok()) {
            (Some(a), Some(b)) => a == &b,
            _ => override_path == pkg_path,
        },
    )
}

/// Validate workspace-lockfile member membership and expand + secret-scan
/// workspace-root overrides BEFORE removing or writing anything in `output_dir`.
pub(in crate::commands::deploy) fn preflight_workspace_lockfile_and_overrides(
    member_dir: &Path,
    member_name: &str,
    dependency_mode: super::DependencyMode,
    no_optional: bool,
    secrets: Option<&mut super::secret_scan::DeploySecretScan>,
) -> Result<ExpandedRootOverrides, LpmError> {
    let workspace = lpm_workspace::discover_workspace(member_dir)
        .map_err(|e| LpmError::Workspace(format!("workspace discovery failed: {e}")))?
        .ok_or_else(|| {
            LpmError::Workspace(
                "deploy: source must be inside a workspace (no workspace found)".into(),
            )
        })?;

    let member_key =
        workspace_importer_key(&workspace.root, member_dir).unwrap_or_else(|| ".".to_string());
    let source_lockfile_path = workspace.root.join(lpm_lockfile::LOCKFILE_NAME);
    let union_with_projections = if source_lockfile_path.is_file() {
        let union = lpm_lockfile::Lockfile::read_from_file(&source_lockfile_path).map_err(|e| {
            lockfile_failure(
                format_args!("deploy: failed to read source lockfile {source_lockfile_path:?}"),
                e,
            )
        })?;
        if union.has_workspace_projections() {
            if !union.importers.contains_key(&member_key) {
                return Err(LpmError::Deploy(format!(
                    "deploy: workspace member `{member_key}` is not recorded in {}; run `lpm install` to update lpm.lock before deploying",
                    source_lockfile_path.display()
                )));
            }
            Some(union)
        } else {
            None
        }
    } else {
        None
    };

    let expanded = expand_all_workspace_root_overrides(&workspace.root_package)?;
    if member_key != "." && !expanded.local_overrides.is_empty() {
        let member_entry = workspace.members.iter().find(|m| {
            m.path == member_dir
                || m.path
                    .canonicalize()
                    .ok()
                    .zip(member_dir.canonicalize().ok())
                    .is_some_and(|(a, b)| a == b)
        });
        let closure = member_entry
            .map(|entry| {
                collect_kept_member_closure(&workspace, entry, dependency_mode, no_optional)
            })
            .unwrap_or_default();

        // When workspace projections exist, pre-project the kept closure once
        // and collect only packages reachable from kept dependencies.
        let projected_closure_lockfiles: Option<
            Vec<(PathBuf, lpm_lockfile::Lockfile, HashSet<String>)>,
        > = if let Some(union) = union_with_projections.as_ref() {
            let mut entries = Vec::with_capacity(closure.len());
            for (member, kept_deps) in &closure {
                let Some(key) = workspace_importer_key(&workspace.root, &member.path) else {
                    continue;
                };
                if !union.importers.contains_key(&key) {
                    continue;
                }
                let projected = union.project_importer(&key).map_err(|e| {
                    lockfile_failure(
                        format_args!(
                            "deploy: failed to project source lockfile {source_lockfile_path:?}"
                        ),
                        e,
                    )
                })?;
                let kept_names: HashSet<String> = kept_deps.keys().cloned().collect();
                entries.push((member.path.clone(), projected, kept_names));
            }
            Some(entries)
        } else {
            None
        };

        for local_override in &expanded.local_overrides {
            if member_entry.is_some_and(|entry| {
                member_shadows_root_local_override(&entry.package, local_override)
            }) {
                continue;
            }
            let used_by_member = match projected_closure_lockfiles.as_ref() {
                Some(projected_entries) => {
                    projected_entries
                        .iter()
                        .any(|(dir, projected, kept_names)| {
                            let reachable = collect_reachable_locked_packages(
                                projected,
                                kept_names,
                                no_optional,
                            );
                            reachable.into_iter().any(|pkg| {
                                root_local_override_matches_locked_package(
                                    &workspace.root,
                                    dir,
                                    local_override,
                                    pkg,
                                )
                            })
                        })
                }
                None => manifest_closure_may_use_local_override(&closure, local_override),
            };
            if used_by_member {
                return Err(LpmError::Deploy(format!(
                    "deploy: workspace root local override `{}` = `{}` is used by `{member_name}` but cannot be materialized into a standalone deploy output; publish the package, declare it as a workspace member, or move the override inside the deployed member",
                    local_override.selector, local_override.spec,
                )));
            }
        }
    }
    if !expanded.is_empty()
        && let Some(scanner) = secrets
    {
        let payload = expanded.scan_payload_bytes();
        scanner.scan_content(member_name, &workspace.root, "package.json", &payload)?;
    }
    Ok(expanded)
}

fn propagate_workspace_root_overrides_to_output(
    expanded: &ExpandedRootOverrides,
    output_dir: &Path,
) -> Result<(), LpmError> {
    if expanded.is_empty() {
        return Ok(());
    }

    let manifest_path = output_dir.join("package.json");
    let mut doc = read_manifest_value(&manifest_path)?;
    let Some(root_obj) = doc.as_object_mut() else {
        return Ok(());
    };
    let mut changed = false;

    let insert_top_level = |root_obj: &mut serde_json::Map<String, serde_json::Value>,
                            field: &str,
                            entries: &[(String, String)],
                            changed: &mut bool| {
        if entries.is_empty() {
            return;
        }
        let existing_keys: HashSet<String> = root_obj
            .get(field)
            .and_then(|v| v.as_object())
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        let to_insert: Vec<&(String, String)> = entries
            .iter()
            .filter(|(k, _)| !existing_keys.contains(k))
            .collect();
        if to_insert.is_empty() {
            return;
        }
        let entry = root_obj
            .entry(field.to_string())
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
        if let Some(map) = entry.as_object_mut() {
            for (k, v) in to_insert {
                map.insert(k.clone(), serde_json::Value::String(v.clone()));
                *changed = true;
            }
        }
    };

    let insert_nested = |root_obj: &mut serde_json::Map<String, serde_json::Value>,
                         parent: &str,
                         child: &str,
                         entries: &[(String, String)],
                         changed: &mut bool| {
        if entries.is_empty() {
            return;
        }
        let existing_keys: HashSet<String> = root_obj
            .get(parent)
            .and_then(|v| v.as_object())
            .and_then(|p| p.get(child))
            .and_then(|v| v.as_object())
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        let to_insert: Vec<&(String, String)> = entries
            .iter()
            .filter(|(k, _)| !existing_keys.contains(k))
            .collect();
        if to_insert.is_empty() {
            return;
        }
        let parent_entry = root_obj
            .entry(parent.to_string())
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
        if let Some(parent_obj) = parent_entry.as_object_mut() {
            let child_entry = parent_obj
                .entry(child.to_string())
                .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
            if let Some(map) = child_entry.as_object_mut() {
                for (k, v) in to_insert {
                    map.insert(k.clone(), serde_json::Value::String(v.clone()));
                    *changed = true;
                }
            }
        }
    };

    insert_top_level(root_obj, "overrides", &expanded.overrides, &mut changed);
    insert_top_level(root_obj, "resolutions", &expanded.resolutions, &mut changed);
    insert_nested(
        root_obj,
        "lpm",
        "overrides",
        &expanded.lpm_overrides,
        &mut changed,
    );
    insert_nested(
        root_obj,
        "pnpm",
        "overrides",
        &expanded.pnpm_overrides,
        &mut changed,
    );

    if changed {
        let mut rendered = serde_json::to_string_pretty(&doc).map_err(|e| {
            LpmError::PackageJson(format!(
                "deploy: failed to serialize output manifest {manifest_path:?}: {e}"
            ))
        })?;
        rendered.push('\n');
        std::fs::write(&manifest_path, rendered).map_err(|e| {
            LpmError::Io(std::io::Error::new(
                e.kind(),
                format!("deploy: failed to write output manifest {manifest_path:?}: {e}"),
            ))
        })?;
    }

    Ok(())
}

fn collect_peer_dependency_names(output_dir: &Path) -> Result<HashSet<String>, LpmError> {
    let mut names = HashSet::new();
    let mut manifests = vec![output_dir.join("package.json")];
    let deploy_workspace = output_dir.join(DEPLOY_WORKSPACE_DIR);
    if deploy_workspace.exists() {
        collect_provider_manifests(&deploy_workspace, &mut manifests)?;
    }
    for manifest in manifests {
        if !manifest.is_file() {
            continue;
        }
        let doc = read_manifest_value(&manifest)?;
        if let Some(peers) = doc
            .get("peerDependencies")
            .and_then(serde_json::Value::as_object)
        {
            names.extend(peers.keys().cloned());
        }
    }
    Ok(names)
}

fn filter_lockfile_to_peer_providers(
    root_lockfile: &lpm_lockfile::Lockfile,
    peer_names: &HashSet<String>,
) -> Option<lpm_lockfile::Lockfile> {
    if peer_names.is_empty() {
        return None;
    }
    let exact_schema = root_lockfile.metadata.lockfile_version
        >= lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES;
    let mut filtered = lpm_lockfile::Lockfile::new();
    if exact_schema {
        let by_instance: HashMap<_, _> = root_lockfile
            .packages
            .iter()
            .filter_map(|pkg| pkg.instance_id.map(|id| (id, pkg)))
            .collect();
        let mut queue = VecDeque::new();
        for name in peer_names {
            if let Some(root) = root_lockfile.root_resolutions.get(name)
                && let Some(id) = root.instance_id
            {
                queue.push_back(id);
            }
        }
        let mut selected = HashSet::new();
        while let Some(id) = queue.pop_front() {
            if !selected.insert(id) {
                continue;
            }
            if let Some(pkg) = by_instance.get(&id) {
                queue.extend(pkg.dependency_targets.values().copied());
                queue.extend(pkg.peer_targets.values().copied());
            }
        }
        filtered.packages = root_lockfile
            .packages
            .iter()
            .filter(|pkg| pkg.instance_id.is_some_and(|id| selected.contains(&id)))
            .cloned()
            .collect();
    } else {
        filtered.packages = root_lockfile
            .packages
            .iter()
            .filter(|pkg| peer_names.contains(&pkg.name))
            .cloned()
            .collect();
    }
    (!filtered.packages.is_empty()).then_some(filtered)
}

#[cfg(test)]
pub(in crate::commands::deploy) fn write_pruned_deploy_lockfile_if_possible(
    member_dir: &Path,
    provider_source_dirs: &[PathBuf],
    output_dir: &Path,
) -> Result<Option<PrunedDeployLockfile>, LpmError> {
    write_pruned_deploy_lockfile_with_overrides(member_dir, provider_source_dirs, output_dir, None)
}

pub(in crate::commands::deploy) fn write_pruned_deploy_lockfile_with_overrides(
    member_dir: &Path,
    provider_source_dirs: &[PathBuf],
    output_dir: &Path,
    precomputed_overrides: Option<&ExpandedRootOverrides>,
) -> Result<Option<PrunedDeployLockfile>, LpmError> {
    let workspace = lpm_workspace::discover_workspace(member_dir)
        .map_err(|e| LpmError::Workspace(format!("workspace discovery failed: {e}")))?
        .ok_or_else(|| {
            LpmError::Workspace(
                "deploy: source must be inside a workspace (no workspace found)".into(),
            )
        })?;
    let owned_overrides;
    let expanded_overrides = match precomputed_overrides {
        Some(existing) => existing,
        None => {
            owned_overrides = expand_all_workspace_root_overrides(&workspace.root_package)?;
            &owned_overrides
        }
    };
    propagate_workspace_root_overrides_to_output(expanded_overrides, output_dir)?;

    let source_lockfile_path = workspace.root.join(lpm_lockfile::LOCKFILE_NAME);
    if !source_lockfile_path.is_file() {
        return Ok(None);
    }

    let union = lpm_lockfile::Lockfile::read_from_file(&source_lockfile_path).map_err(|e| {
        lockfile_failure(
            format_args!("deploy: failed to read source lockfile {source_lockfile_path:?}"),
            e,
        )
    })?;

    let member_key =
        workspace_importer_key(&workspace.root, member_dir).unwrap_or_else(|| ".".to_string());
    let source_lockfile = if union.has_workspace_projections() {
        if !union.importers.contains_key(&member_key) {
            return Err(LpmError::Deploy(format!(
                "deploy: workspace member `{member_key}` is not recorded in {}; run `lpm install` to update lpm.lock before deploying",
                source_lockfile_path.display()
            )));
        }
        union.project_importer(&member_key).map_err(|e| {
            lockfile_failure(
                format_args!("deploy: failed to project source lockfile {source_lockfile_path:?}"),
                e,
            )
        })?
    } else {
        union.clone()
    };

    let mut provider_lockfiles = Vec::with_capacity(provider_source_dirs.len() + 1);
    if union.has_workspace_projections() {
        for provider_dir in provider_source_dirs {
            if let Some(provider_key) = workspace_importer_key(&workspace.root, provider_dir)
                && provider_key != member_key
                && union.importers.contains_key(&provider_key)
                && let Ok(projected) = union.project_importer(&provider_key)
            {
                provider_lockfiles.push(projected);
            }
        }
        if member_key != "." && union.importers.contains_key(".") {
            let peer_names = collect_peer_dependency_names(output_dir)?;
            if !peer_names.is_empty()
                && let Ok(root_projected) = union.project_importer(".")
                && let Some(peer_only) =
                    filter_lockfile_to_peer_providers(&root_projected, &peer_names)
            {
                provider_lockfiles.push(peer_only);
            }
        }
    }

    let (allowed_remote, allowed_local_tarballs) =
        collect_allowed_pins(std::iter::once(&source_lockfile).chain(provider_lockfiles.iter()));
    let preferred_versions = build_preferred_versions(
        std::iter::once(&source_lockfile).chain(provider_lockfiles.iter()),
    );

    let fallback_result = |preferred_versions| {
        Ok(Some(PrunedDeployLockfile {
            package_count: 0,
            strict_frozen: false,
            preferred_versions,
            source_lock_path: source_lockfile_path.clone(),
            allowed_remote: allowed_remote.clone(),
            allowed_local_tarballs: allowed_local_tarballs.clone(),
        }))
    };

    let root_specs = match collect_registry_specs_from_deploy_manifests(output_dir)? {
        Some(specs) => specs,
        None => return fallback_result(preferred_versions),
    };

    let exact_schema = source_lockfile.metadata.lockfile_version
        >= lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES;
    let selected_instances = if exact_schema {
        let Some(selected) = select_exact_instances(&source_lockfile, &root_specs) else {
            return fallback_result(preferred_versions);
        };
        Some(selected)
    } else {
        None
    };
    let selected_artifacts = if exact_schema {
        None
    } else {
        let Some(selected) = select_legacy_artifacts(&source_lockfile, &root_specs) else {
            return fallback_result(preferred_versions);
        };
        Some(selected)
    };

    let ambient_peer_names: HashSet<String> = source_lockfile
        .ambient_peer_installs
        .iter()
        .cloned()
        .collect();

    let mut pruned = lpm_lockfile::Lockfile::new();
    pruned.metadata = source_lockfile.metadata.clone();
    pruned.packages = source_lockfile
        .packages
        .into_iter()
        .filter(|package| {
            if let Some(selected) = selected_instances.as_ref() {
                package.instance_id.is_some_and(|id| selected.contains(&id))
            } else {
                selected_artifacts
                    .as_ref()
                    .is_some_and(|selected| selected.contains(&locked_package_key(package)))
            }
        })
        .collect();
    pruned.root_aliases = source_lockfile
        .root_aliases
        .into_iter()
        .filter(|(local, _)| root_specs.contains_key(local))
        .collect();
    pruned.root_resolutions = source_lockfile
        .root_resolutions
        .into_iter()
        .filter(|(local, root)| {
            (root_specs.contains_key(local) || ambient_peer_names.contains(local))
                && root.instance_id.is_none_or(|id| {
                    selected_instances
                        .as_ref()
                        .is_none_or(|selected| selected.contains(&id))
                })
        })
        .collect();
    pruned.ambient_peer_installs = source_lockfile
        .ambient_peer_installs
        .into_iter()
        .filter(|name| pruned.packages.iter().any(|package| &package.name == name))
        .collect();
    if !source_lockfile.patches.is_empty() {
        let kept_names_versions: HashSet<(&str, &str)> = pruned
            .packages
            .iter()
            .map(|package| (package.name.as_str(), package.version.as_str()))
            .collect();
        let kept_names: HashSet<&str> = pruned
            .packages
            .iter()
            .map(|package| package.name.as_str())
            .collect();
        pruned.patches = source_lockfile
            .patches
            .into_iter()
            .filter(|(selector, _)| {
                split_locked_edge(selector).map_or_else(
                    || kept_names.contains(selector.as_str()),
                    |(name, version)| kept_names_versions.contains(&(name, version)),
                )
            })
            .collect();
    }
    if !source_lockfile.removed_peers.is_empty() {
        let kept_instances: HashSet<_> = pruned
            .packages
            .iter()
            .filter_map(|package| package.instance_id)
            .collect();
        pruned.removed_peers = source_lockfile
            .removed_peers
            .into_iter()
            .filter(|(id, peers)| kept_instances.contains(id) && !peers.is_empty())
            .collect();
    }
    let package_count = pruned.packages.len();
    let strict_frozen = populate_deploy_root_importer(
        &mut pruned,
        source_lockfile.importers.get("."),
        output_dir,
        exact_schema,
    )?;
    if !strict_frozen {
        // Do not pre-write `output_dir/lpm.lock` when standalone frozen mode is
        // unsafe: let standalone install resolve freshly with `preferred_versions`
        // and then enforce exact pin verification afterwards.
        return Ok(Some(PrunedDeployLockfile {
            package_count: 0,
            strict_frozen: false,
            preferred_versions,
            source_lock_path: source_lockfile_path,
            allowed_remote,
            allowed_local_tarballs,
        }));
    }
    pruned
        .write_all(&output_dir.join(lpm_lockfile::LOCKFILE_NAME))
        .map_err(|e| lockfile_failure("deploy: failed to write pruned lockfile", e))?;

    Ok(Some(PrunedDeployLockfile {
        package_count,
        strict_frozen: true,
        preferred_versions,
        source_lock_path: source_lockfile_path,
        allowed_remote,
        allowed_local_tarballs,
    }))
}

fn populate_deploy_root_importer(
    pruned: &mut lpm_lockfile::Lockfile,
    source_importer: Option<&lpm_lockfile::ImporterSnapshot>,
    output_dir: &Path,
    exact_schema: bool,
) -> Result<bool, LpmError> {
    let manifest_path = output_dir.join("package.json");
    let pkg = lpm_workspace::read_package_json(&manifest_path).map_err(|e| {
        LpmError::PackageJson(format!(
            "deploy: failed to read output manifest {manifest_path:?}: {e}"
        ))
    })?;
    let has_local_dep = pkg
        .dependencies
        .values()
        .chain(pkg.dev_dependencies.values())
        .chain(pkg.optional_dependencies.values())
        .chain(pkg.peer_dependencies.values())
        .any(|spec| {
            lpm_resolver::specifier::local_file_specifier_path(spec).is_some()
                || spec.starts_with("link:")
                || spec.starts_with("portal:")
                || spec.starts_with("workspace:")
        });

    let global_config = lpm_cli_config::GlobalConfig::load();
    let effective_auto_install_peers = pkg
        .lpm
        .as_ref()
        .and_then(|l| l.auto_install_peers)
        .or_else(|| global_config.get_bool("auto-install-peers"))
        .unwrap_or(true);
    let effective_resolution_mode =
        lpm_cli_install::resolution_mode_config::resolve_resolution_mode(
            output_dir,
            Some(&pkg),
            None,
            None,
            Some(&global_config),
        )
        .ok()
        .and_then(lpm_cli_install::resolution_mode_config::lockfile_resolution_mode)
        .map(str::to_string);

    let snapshot = lpm_lockfile::ImporterSnapshot {
        dependencies: pkg
            .dependencies
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        dev_dependencies: pkg
            .dev_dependencies
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        optional_dependencies: pkg
            .optional_dependencies
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        peer_dependencies: pkg
            .peer_dependencies
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        lpm_overrides: pkg
            .lpm
            .as_ref()
            .map(|l| {
                l.overrides
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            })
            .unwrap_or_default(),
        overrides: pkg
            .overrides
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        resolutions: pkg
            .resolutions
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        pnpm_overrides: pkg
            .pnpm
            .as_ref()
            .and_then(|p| p.overrides.as_object())
            .map(|obj| {
                obj.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            })
            .unwrap_or_default(),
        resolution_mode: effective_resolution_mode.clone(),
        auto_install_peers: Some(effective_auto_install_peers),
        ..Default::default()
    };

    // Standalone installs cannot satisfy `--frozen-lockfile` when the source
    // workspace importer relied on workspace-only resolver settings, legacy
    // lockfile schemas, ambient peers, root peer providers, or patches. Fall
    // back to preferred-version pinning + post-install pin verification.
    let standalone_has_patches = pkg
        .lpm
        .as_ref()
        .is_some_and(|l| !l.patched_dependencies.is_empty());
    let has_patch_protocol_override = snapshot
        .overrides
        .values()
        .chain(snapshot.resolutions.values())
        .chain(snapshot.pnpm_overrides.values())
        .chain(snapshot.lpm_overrides.values())
        .any(|spec| spec.trim().starts_with("patch:"));
    let has_standalone_catalogs = !pkg.catalogs.is_empty();
    let json_val_non_empty =
        |v: &serde_json::Value| !v.is_null() && v.as_object().is_none_or(|m| !m.is_empty());
    let has_standalone_peer_rules = pkg
        .lpm
        .as_ref()
        .is_some_and(|l| !l.peer_dependency_rules.is_empty())
        || pkg
            .pnpm
            .as_ref()
            .is_some_and(|p| json_val_non_empty(&p.peer_dependency_rules));
    let has_standalone_extensions = pkg
        .lpm
        .as_ref()
        .and_then(|l| l.package_extensions.as_ref())
        .is_some_and(json_val_non_empty)
        || pkg
            .pnpm
            .as_ref()
            .is_some_and(|p| json_val_non_empty(&p.package_extensions));
    let has_workspace_only_resolver_settings = source_importer.is_some_and(|src| {
        src.auto_install_peers
            .is_some_and(|v| v != effective_auto_install_peers)
            || src.resolution_mode != effective_resolution_mode
            || src.peer_dependency_rules_fingerprint.is_some()
            || src.package_extensions_fingerprint.is_some()
            || src.patches_fingerprint.is_some()
            || src.workspace_root_peer_providers_fingerprint.is_some()
            || src.lpm_overrides != snapshot.lpm_overrides
            || src.overrides != snapshot.overrides
            || src.resolutions != snapshot.resolutions
            || src.pnpm_overrides != snapshot.pnpm_overrides
    });

    pruned.importers.insert(".".to_string(), snapshot);

    if !exact_schema
        || has_local_dep
        || has_workspace_only_resolver_settings
        || standalone_has_patches
        || has_patch_protocol_override
        || has_standalone_catalogs
        || has_standalone_peer_rules
        || has_standalone_extensions
        || !pruned.ambient_peer_installs.is_empty()
    {
        return Ok(false);
    }

    let Ok(serialized) = pruned.to_toml() else {
        return Ok(false);
    };
    let Ok(validated) = lpm_lockfile::ValidatedLockfile::from_toml(&serialized) else {
        return Ok(false);
    };
    Ok(
        lpm_lockfile::verify_frozen_fixed_point_for_layout(validated.as_lockfile(), Some(false))
            .is_ok(),
    )
}

fn is_local_dir_or_link(pkg: &lpm_lockfile::LockedPackage) -> bool {
    matches!(
        pkg.source_kind(),
        Some(Ok(
            lpm_lockfile::Source::Directory { .. } | lpm_lockfile::Source::Link { .. }
        ))
    )
}

fn is_local_file_tarball(pkg: &lpm_lockfile::LockedPackage) -> bool {
    matches!(
        pkg.source_kind(),
        Some(Ok(lpm_lockfile::Source::Tarball { url })) if url.starts_with("file:")
    )
}

fn normalized_remote_source(source: Option<&str>) -> Option<String> {
    let raw = source?.trim();
    if raw.is_empty() {
        return None;
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.eq_ignore_ascii_case("registry+https://registry.npmjs.org") {
        return None;
    }
    Some(trimmed.to_string())
}

fn build_preferred_versions<'a>(
    lockfiles: impl IntoIterator<Item = &'a lpm_lockfile::Lockfile>,
) -> Option<Arc<lpm_resolver::PreferredVersionSet>> {
    let mut map: lpm_resolver::PreferredVersionMap = lpm_resolver::PreferredVersionMap::default();
    for lockfile in lockfiles {
        let mut local_map: HashMap<lpm_resolver::CanonicalKey, Vec<lpm_resolver::NpmVersion>> =
            HashMap::new();
        for pkg in &lockfile.packages {
            if is_local_dir_or_link(pkg) || is_local_file_tarball(pkg) {
                continue;
            }
            if let Ok(ver) = lpm_resolver::NpmVersion::parse(&pkg.version) {
                let key = lpm_resolver::CanonicalKey::from_dep_name(&pkg.name);
                let list = local_map.entry(key).or_default();
                if !list.contains(&ver) {
                    list.push(ver);
                }
            }
        }
        // Preserve lockfile precedence (target member first, then providers,
        // then root peer providers) while ordering multiple versions within
        // each lockfile highest-first.
        for (key, mut versions) in local_map {
            versions.sort_unstable_by(|a, b| b.cmp(a));
            let target = map.entry(key).or_default();
            for ver in versions {
                if !target.contains(&ver) {
                    target.push(ver);
                }
            }
        }
    }
    if map.is_empty() {
        return None;
    }
    Some(Arc::new(lpm_resolver::PreferredVersionSet::new(map)))
}

fn deploy_output_declares_dependencies(output_dir: &Path) -> Result<bool, LpmError> {
    let mut manifests = vec![output_dir.join("package.json")];
    let deploy_workspace = output_dir.join(DEPLOY_WORKSPACE_DIR);
    if deploy_workspace.exists() {
        collect_provider_manifests(&deploy_workspace, &mut manifests)?;
    }
    for manifest in manifests {
        if !manifest.is_file() {
            continue;
        }
        let doc = read_manifest_value(&manifest)?;
        for section in [
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
        ] {
            if doc
                .get(section)
                .and_then(serde_json::Value::as_object)
                .is_some_and(|deps| !deps.is_empty())
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Fail-closed verification that every remote/registry package locked in the
/// deployed output matches an exact `(name, version, source, integrity)` row
/// from the deployed member and its workspace providers' locked closures.
pub(in crate::commands::deploy) fn verify_deployed_registry_pins_match_pruned(
    pruned: Option<&PrunedDeployLockfile>,
    output_dir: &Path,
) -> Result<(), LpmError> {
    let Some(pruned) = pruned else {
        return Ok(());
    };
    let output_lock_path = output_dir.join(lpm_lockfile::LOCKFILE_NAME);
    if !output_lock_path.is_file() {
        if deploy_output_declares_dependencies(output_dir)? {
            return Err(LpmError::Deploy(format!(
                "deploy lockfile verification failed: expected output lockfile at {} when source lockfile {} exists",
                output_lock_path.display(),
                pruned.source_lock_path.display()
            )));
        }
        return Ok(());
    }

    let output_lock = lpm_lockfile::Lockfile::read_from_file(&output_lock_path).map_err(|e| {
        lockfile_failure(
            format_args!("deploy: failed to read output lockfile {output_lock_path:?}"),
            e,
        )
    })?;

    for pkg in output_lock
        .packages
        .iter()
        .chain(output_lock.workspace_packages.values())
    {
        if is_local_dir_or_link(pkg) {
            continue;
        }
        if is_local_file_tarball(pkg) {
            let key = (pkg.name.clone(), pkg.version.clone(), pkg.integrity.clone());
            if !pruned.allowed_local_tarballs.contains(&key) {
                return Err(LpmError::Deploy(format!(
                    "deploy lockfile verification failed: resolved local tarball `{}@{}` does not match any locked version/integrity for this member in {}",
                    pkg.name,
                    pkg.version,
                    pruned.source_lock_path.display()
                )));
            }
            continue;
        }
        let key = (
            pkg.name.clone(),
            pkg.version.clone(),
            normalized_remote_source(pkg.source.as_deref()),
            pkg.integrity.clone(),
        );
        if !pruned.allowed_remote.contains(&key) {
            return Err(LpmError::Deploy(format!(
                "deploy lockfile verification failed: resolved remote package `{}@{}` does not match any locked version/integrity for this member in {}",
                pkg.name,
                pkg.version,
                pruned.source_lock_path.display()
            )));
        }
    }

    Ok(())
}

fn select_exact_instances(
    lockfile: &lpm_lockfile::Lockfile,
    root_specs: &HashMap<String, String>,
) -> Option<HashSet<lpm_common::PackageInstanceId>> {
    let by_instance = lockfile
        .packages
        .iter()
        .filter_map(|package| package.instance_id.map(|id| (id, package)))
        .collect::<HashMap<_, _>>();
    let mut queue = VecDeque::with_capacity(lockfile.packages.len());
    for (local_name, spec) in root_specs {
        let root = lockfile.root_resolutions.get(local_name)?;
        let instance_id = root.instance_id?;
        let package = by_instance.get(&instance_id)?;
        if !locked_package_matches_spec(package, local_name, spec) {
            return None;
        }
        queue.push_back(instance_id);
    }
    for ambient_peer in &lockfile.ambient_peer_installs {
        if let Some(root) = lockfile.root_resolutions.get(ambient_peer)
            && let Some(instance_id) = root.instance_id
            && by_instance.contains_key(&instance_id)
        {
            queue.push_back(instance_id);
        }
    }

    let mut selected = HashSet::with_capacity(lockfile.packages.len());
    while let Some(instance_id) = queue.pop_front() {
        if !selected.insert(instance_id) {
            continue;
        }
        let package = by_instance.get(&instance_id)?;
        queue.extend(package.dependency_targets.values().copied());
        queue.extend(package.peer_targets.values().copied());
    }
    Some(selected)
}

fn select_legacy_artifacts(
    lockfile: &lpm_lockfile::Lockfile,
    root_specs: &HashMap<String, String>,
) -> Option<HashSet<(String, String, Option<String>)>> {
    let mut queue = VecDeque::new();
    for (name, spec) in root_specs {
        queue.push_back(select_locked_package_for_spec(lockfile, name, spec)?.clone());
    }

    let mut selected = HashSet::new();
    while let Some(package) = queue.pop_front() {
        let key = locked_package_key(&package);
        if !selected.insert(key) {
            continue;
        }
        let alias_targets: HashMap<&str, &str> = package
            .alias_dependencies
            .iter()
            .map(|pair| (pair[0].as_str(), pair[1].as_str()))
            .collect();
        for edge in package.dependencies.iter().chain(package.peers.iter()) {
            let Some((local_name, version)) = split_locked_edge(edge) else {
                continue;
            };
            let target = alias_targets.get(local_name).copied().unwrap_or(local_name);
            if let Some(child) = find_locked_package_exact(lockfile, target, version) {
                queue.push_back(child.clone());
            }
        }
    }
    Some(selected)
}

fn locked_package_matches_spec(
    package: &lpm_lockfile::LockedPackage,
    local_name: &str,
    spec: &str,
) -> bool {
    let (target, range_spec) = match lpm_resolver::ranges::parse_npm_alias(spec) {
        Some(alias) => (alias.target, alias.range),
        None => (local_name.to_string(), spec.to_string()),
    };
    if package.name != target {
        return false;
    }
    let Ok(range) = lpm_resolver::NpmRange::parse(&range_spec) else {
        return false;
    };
    lpm_resolver::NpmVersion::parse(&package.version).is_ok_and(|version| range.satisfies(&version))
}

fn collect_registry_specs_from_deploy_manifests(
    output_dir: &Path,
) -> Result<Option<HashMap<String, String>>, LpmError> {
    let mut specs = HashMap::new();
    let mut manifests = vec![output_dir.join("package.json")];
    let deploy_workspace = output_dir.join(DEPLOY_WORKSPACE_DIR);
    if deploy_workspace.exists() {
        collect_provider_manifests(&deploy_workspace, &mut manifests)?;
    }

    for manifest in manifests {
        let doc = read_manifest_value(&manifest)?;
        for section in ["dependencies", "devDependencies", "optionalDependencies"] {
            let Some(deps) = doc.get(section).and_then(|value| value.as_object()) else {
                continue;
            };
            for (name, value) in deps {
                let Some(spec) = value.as_str() else {
                    return Ok(None);
                };
                if spec.starts_with("workspace:")
                    || lpm_resolver::specifier::local_file_specifier_path(spec).is_some()
                    || spec.starts_with("link:")
                    || spec.starts_with("portal:")
                {
                    continue;
                }
                if spec.starts_with("catalog:") {
                    return Ok(None);
                }
                specs
                    .entry(name.clone())
                    .or_insert_with(|| spec.to_string());
            }
        }
    }

    Ok(Some(specs))
}

fn collect_provider_manifests(dir: &Path, manifests: &mut Vec<PathBuf>) -> Result<(), LpmError> {
    let io_error = |e: std::io::Error, context: std::fmt::Arguments<'_>| {
        LpmError::Io(std::io::Error::new(
            e.kind(),
            format!("deploy: {context}: {e}"),
        ))
    };
    for entry in
        std::fs::read_dir(dir).map_err(|e| io_error(e, format_args!("failed to read {dir:?}")))?
    {
        let entry = entry.map_err(|e| io_error(e, format_args!("failed to read dir entry")))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|e| io_error(e, format_args!("failed to stat {path:?}")))?;
        if file_type.is_dir() {
            let manifest = path.join("package.json");
            if manifest.exists() {
                manifests.push(manifest);
            }
            // Provider directories are disjoint direct children. Nested fixture
            // manifests are package contents, not additional deploy providers.
        }
    }
    Ok(())
}

fn select_locked_package_for_spec<'a>(
    lockfile: &'a lpm_lockfile::Lockfile,
    local_name: &str,
    spec: &str,
) -> Option<&'a lpm_lockfile::LockedPackage> {
    let (target, range_spec) = match lpm_resolver::ranges::parse_npm_alias(spec) {
        Some(alias) => (alias.target, alias.range),
        None => (local_name.to_string(), spec.to_string()),
    };
    let range = lpm_resolver::NpmRange::parse(&range_spec).ok()?;
    lockfile
        .packages
        .iter()
        .filter_map(|package| {
            if package.name != target {
                return None;
            }
            let version = lpm_resolver::NpmVersion::parse(&package.version).ok()?;
            range.satisfies(&version).then_some((version, package))
        })
        .max_by(|(left, _), (right, _)| left.cmp(right))
        .map(|(_, package)| package)
}

fn find_locked_package_exact<'a>(
    lockfile: &'a lpm_lockfile::Lockfile,
    name: &str,
    version: &str,
) -> Option<&'a lpm_lockfile::LockedPackage> {
    lockfile
        .packages
        .iter()
        .find(|package| package.name == name && package.version == version)
}

fn split_locked_edge(edge: &str) -> Option<(&str, &str)> {
    edge.rfind('@')
        .map(|at| (&edge[..at], &edge[at + 1..]))
        .filter(|(name, version)| !name.is_empty() && !version.is_empty())
}

fn locked_package_key(package: &lpm_lockfile::LockedPackage) -> (String, String, Option<String>) {
    (
        package.name.clone(),
        package.version.clone(),
        package.source.clone(),
    )
}

#[cfg(test)]
mod override_expansion_tests {
    use super::*;

    #[test]
    fn root_override_expansion_matches_installer_precedence_ranges_yarn_selectors_and_fails_on_missing()
     {
        let mut root_pkg = lpm_workspace::PackageJson::default();
        root_pkg
            .dependencies
            .insert("ms".to_string(), "2.1.1".to_string());
        root_pkg
            .optional_dependencies
            .insert("ms".to_string(), "2.1.3".to_string());
        root_pkg.catalogs.insert(
            "default".to_string(),
            HashMap::from([("ms".to_string(), "2.1.3".to_string())]),
        );

        // `optionalDependencies` takes precedence over `dependencies` for `$ms`.
        assert_eq!(
            expand_root_override_spec(&root_pkg, "ms", "$ms", false)
                .unwrap()
                .as_deref(),
            Some("2.1.3")
        );

        // Semver `>=` comparator inside selector must not split on `>`.
        assert_eq!(
            expand_root_override_spec(&root_pkg, "ms@>=2.0.0", "catalog:", false)
                .unwrap()
                .as_deref(),
            Some("2.1.3")
        );

        // Yarn `parent/child` resolution selector resolves catalog entry for `ms`.
        assert_eq!(
            expand_root_override_spec(&root_pkg, "debug/ms", "catalog:", true)
                .unwrap()
                .as_deref(),
            Some("2.1.3")
        );

        // Missing `$dep` and missing catalog entries fail closed instead of dropping silently.
        assert!(expand_root_override_spec(&root_pkg, "missing", "$missing", false).is_err());
        assert!(expand_root_override_spec(&root_pkg, "missing", "catalog:", false).is_err());
    }

    #[test]
    fn preflight_scans_expanded_root_overrides_for_secrets_before_writing() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let app = root.join("apps/web");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{
                "name": "root",
                "private": true,
                "workspaces": ["apps/*"],
                "dependencies": {
                    "priv": "https://user:ghp_1234567890abcdefghijklmnopqrstuvwxyz1234@github.com/org/repo.git"
                },
                "overrides": {
                    "priv": "$priv"
                }
            }"#,
        )
        .unwrap();
        std::fs::write(
            app.join("package.json"),
            r#"{"name":"@acme/web","version":"1.0.0"}"#,
        )
        .unwrap();

        let mut scanner = super::super::secret_scan::DeploySecretScan::new();
        preflight_workspace_lockfile_and_overrides(
            &app,
            "@acme/web",
            super::super::DependencyMode::Production,
            false,
            Some(&mut scanner),
        )
        .unwrap();
        let err = scanner
            .refuse_findings(root, false)
            .expect_err("secret-bearing expanded $dep override must be caught before writing");
        assert!(matches!(err, LpmError::ExitCode(1)), "got: {err:?}");
    }

    #[test]
    fn preflight_refuses_root_local_override_used_by_deployed_member_and_allows_unused() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let app_used = root.join("apps/used");
        let app_unused = root.join("apps/unused");
        let shim_ms = root.join("shims/ms");
        std::fs::create_dir_all(&app_used).unwrap();
        std::fs::create_dir_all(&app_unused).unwrap();
        std::fs::create_dir_all(&shim_ms).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{
                "name": "root",
                "private": true,
                "workspaces": ["apps/*"],
                "overrides": {
                    "ms": "link:./shims/ms"
                }
            }"#,
        )
        .unwrap();
        std::fs::write(
            app_used.join("package.json"),
            r#"{"name":"@acme/used","version":"1.0.0","dependencies":{"ms":"^2.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            app_unused.join("package.json"),
            r#"{"name":"@acme/unused","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            shim_ms.join("package.json"),
            r#"{"name":"ms","version":"2.1.98"}"#,
        )
        .unwrap();

        let ms_id =
            lpm_common::PackageInstanceId::derive("ms", "2.1.98", "link+../../shims/ms", "root/ms");
        let mut used_standalone = lpm_lockfile::Lockfile::new();
        used_standalone.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(ms_id),
            name: "ms".to_string(),
            version: "2.1.98".to_string(),
            source: Some("link+../../shims/ms".to_string()),
            manifest_fingerprint: Some(
                "sha256-0000000000000000000000000000000000000000000000000000000000000000"
                    .to_string(),
            ),
            ..Default::default()
        });
        used_standalone.root_resolutions.insert(
            "ms".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(ms_id),
                package: "ms".to_string(),
                version: "2.1.98".to_string(),
                source: Some("link+../../shims/ms".to_string()),
            },
        );
        used_standalone.importers.insert(
            ".".to_string(),
            lpm_lockfile::ImporterSnapshot {
                dependencies: std::collections::BTreeMap::from([(
                    "ms".to_string(),
                    "^2.0.0".to_string(),
                )]),
                ..Default::default()
            },
        );
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile
            .absorb_importer("apps/used", used_standalone)
            .unwrap();
        lockfile
            .absorb_importer("apps/unused", lpm_lockfile::Lockfile::new())
            .unwrap();
        lockfile
            .write_all(&root.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let used_err = preflight_workspace_lockfile_and_overrides(
            &app_used,
            "@acme/used",
            super::super::DependencyMode::Production,
            false,
            None,
        )
        .expect_err("root link: override used by deployed member must fail preflight");
        assert!(
            matches!(used_err, LpmError::Deploy(_))
                && used_err
                    .to_string()
                    .contains("workspace root local override `ms`")
                && used_err.to_string().contains("link:./shims/ms"),
            "expected actionable deploy error, got: {used_err}"
        );

        preflight_workspace_lockfile_and_overrides(
            &app_unused,
            "@acme/unused",
            super::super::DependencyMode::Production,
            false,
            None,
        )
        .expect("member that does not use the root local override must pass preflight");
    }

    #[test]
    fn preflight_allows_dev_only_root_local_override_on_prod_deploy_and_blocks_on_dev_deploy() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let app = root.join("apps/web");
        let shim_ms = root.join("shims/ms");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::create_dir_all(&shim_ms).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{
                "name": "root",
                "private": true,
                "workspaces": ["apps/*"],
                "overrides": { "ms": "link:./shims/ms" }
            }"#,
        )
        .unwrap();
        std::fs::write(
            app.join("package.json"),
            r#"{
                "name": "@acme/web",
                "version": "1.0.0",
                "dependencies": { "prod-pkg": "^1.0.0" },
                "devDependencies": { "ms": "^2.0.0" }
            }"#,
        )
        .unwrap();
        std::fs::write(
            shim_ms.join("package.json"),
            r#"{"name":"ms","version":"2.1.98"}"#,
        )
        .unwrap();

        let prod_id = lpm_common::PackageInstanceId::derive(
            "prod-pkg",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "root/prod-pkg",
        );
        let ms_id =
            lpm_common::PackageInstanceId::derive("ms", "2.1.98", "link+../../shims/ms", "root/ms");
        let mut web_lock = lpm_lockfile::Lockfile::new();
        web_lock.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(prod_id),
            name: "prod-pkg".to_string(),
            version: "1.0.0".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            ..Default::default()
        });
        web_lock.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(ms_id),
            name: "ms".to_string(),
            version: "2.1.98".to_string(),
            source: Some("link+../../shims/ms".to_string()),
            manifest_fingerprint: Some(
                "sha256-0000000000000000000000000000000000000000000000000000000000000000"
                    .to_string(),
            ),
            ..Default::default()
        });
        web_lock.root_resolutions.insert(
            "prod-pkg".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(prod_id),
                package: "prod-pkg".to_string(),
                version: "1.0.0".to_string(),
                source: Some("registry+https://registry.npmjs.org".to_string()),
            },
        );
        web_lock.root_resolutions.insert(
            "ms".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(ms_id),
                package: "ms".to_string(),
                version: "2.1.98".to_string(),
                source: Some("link+../../shims/ms".to_string()),
            },
        );
        web_lock.importers.insert(
            ".".to_string(),
            lpm_lockfile::ImporterSnapshot {
                dependencies: std::collections::BTreeMap::from([
                    ("prod-pkg".to_string(), "^1.0.0".to_string()),
                    ("ms".to_string(), "^2.0.0".to_string()),
                ]),
                ..Default::default()
            },
        );
        let mut union = lpm_lockfile::Lockfile::new();
        union.absorb_importer("apps/web", web_lock).unwrap();
        union
            .write_all(&root.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        preflight_workspace_lockfile_and_overrides(
            &app,
            "@acme/web",
            super::super::DependencyMode::Production,
            false,
            None,
        )
        .expect("dev-only root local override must NOT block production deploy");

        let dev_err = preflight_workspace_lockfile_and_overrides(
            &app,
            "@acme/web",
            super::super::DependencyMode::Development,
            false,
            None,
        )
        .expect_err("dev-only root local override must block development deploy");
        assert!(matches!(dev_err, LpmError::Deploy(_)), "{dev_err}");
    }

    #[test]
    fn preflight_respects_cross_source_override_precedence_for_root_and_member_shadowing() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let app = root.join("apps/web");
        let shim_ms = root.join("shims/ms");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::create_dir_all(&shim_ms).unwrap();
        std::fs::write(
            shim_ms.join("package.json"),
            r#"{"name":"ms","version":"2.1.98"}"#,
        )
        .unwrap();

        // 1. Root self-shadowing: `lpm.overrides.ms = "2.1.3"` shadows `overrides.ms = "link:./shims/ms"`.
        std::fs::write(
            root.join("package.json"),
            r#"{
                "name": "root",
                "private": true,
                "workspaces": ["apps/*"],
                "lpm": { "overrides": { "ms": "2.1.3" } },
                "overrides": { "ms": "link:./shims/ms" }
            }"#,
        )
        .unwrap();
        std::fs::write(
            app.join("package.json"),
            r#"{"name":"@acme/web","version":"1.0.0","dependencies":{"ms":"^2.0.0"}}"#,
        )
        .unwrap();
        preflight_workspace_lockfile_and_overrides(
            &app,
            "@acme/web",
            super::super::DependencyMode::Production,
            false,
            None,
        )
        .expect("root lpm.overrides shadowing root overrides.ms link: must pass preflight");

        // 2. Member `overrides.ms` (lower priority) does NOT shadow root `lpm.overrides.ms` (higher priority).
        std::fs::write(
            root.join("package.json"),
            r#"{
                "name": "root",
                "private": true,
                "workspaces": ["apps/*"],
                "lpm": { "overrides": { "ms": "link:./shims/ms" } }
            }"#,
        )
        .unwrap();
        std::fs::write(
            app.join("package.json"),
            r#"{
                "name": "@acme/web",
                "version": "1.0.0",
                "dependencies": { "ms": "^2.0.0" },
                "overrides": { "ms": "2.1.3" }
            }"#,
        )
        .unwrap();
        let err = preflight_workspace_lockfile_and_overrides(
            &app,
            "@acme/web",
            super::super::DependencyMode::Production,
            false,
            None,
        )
        .expect_err("member overrides.ms must NOT shadow higher-priority root lpm.overrides.ms");
        assert!(matches!(err, LpmError::Deploy(_)), "{err}");

        // 3. Member `lpm.overrides.ms` DOES shadow root `overrides.ms = "link:./shims/ms"`.
        std::fs::write(
            root.join("package.json"),
            r#"{
                "name": "root",
                "private": true,
                "workspaces": ["apps/*"],
                "overrides": { "ms": "link:./shims/ms" }
            }"#,
        )
        .unwrap();
        std::fs::write(
            app.join("package.json"),
            r#"{
                "name": "@acme/web",
                "version": "1.0.0",
                "dependencies": { "ms": "^2.0.0" },
                "lpm": { "overrides": { "ms": "2.1.3" } }
            }"#,
        )
        .unwrap();
        preflight_workspace_lockfile_and_overrides(
            &app,
            "@acme/web",
            super::super::DependencyMode::Production,
            false,
            None,
        )
        .expect("member lpm.overrides.ms shadowing root overrides.ms link: must pass preflight");
    }

    #[test]
    fn preflight_without_lockfile_or_projections_does_not_reject_unrelated_member() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let app_unrelated = root.join("apps/unrelated");
        let app_uses_ms = root.join("apps/uses-ms");
        let shim_ms = root.join("shims/ms");
        std::fs::create_dir_all(&app_unrelated).unwrap();
        std::fs::create_dir_all(&app_uses_ms).unwrap();
        std::fs::create_dir_all(&shim_ms).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{
                "name": "root",
                "private": true,
                "workspaces": ["apps/*"],
                "overrides": { "ms": "link:./shims/ms" }
            }"#,
        )
        .unwrap();
        std::fs::write(
            app_unrelated.join("package.json"),
            r#"{"name":"@acme/unrelated","version":"1.0.0","dependencies":{"lodash":"^4.17.21"}}"#,
        )
        .unwrap();
        std::fs::write(
            app_uses_ms.join("package.json"),
            r#"{"name":"@acme/uses-ms","version":"1.0.0","dependencies":{"ms":"^2.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            shim_ms.join("package.json"),
            r#"{"name":"ms","version":"2.1.98"}"#,
        )
        .unwrap();

        // No lpm.lock at all: unrelated member must NOT fail just because shims/ms exists on disk.
        preflight_workspace_lockfile_and_overrides(
            &app_unrelated,
            "@acme/unrelated",
            super::super::DependencyMode::Production,
            false,
            None,
        )
        .expect("without lpm.lock, unrelated member must not be rejected by bare is_dir()");

        // Member that declares ms directly in its kept manifest closure IS rejected.
        let used_err = preflight_workspace_lockfile_and_overrides(
            &app_uses_ms,
            "@acme/uses-ms",
            super::super::DependencyMode::Production,
            false,
            None,
        )
        .expect_err("without lpm.lock, member declaring ms must fail preflight");
        assert!(matches!(used_err, LpmError::Deploy(_)), "{used_err}");

        // Legacy/unprojected lpm.lock containing shims/ms from another member must STILL
        // allow the unrelated member to deploy.
        let legacy_ms_id =
            lpm_common::PackageInstanceId::derive("ms", "2.1.98", "link+shims/ms", "root/ms");
        let mut legacy_lock = lpm_lockfile::Lockfile::new();
        legacy_lock.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(legacy_ms_id),
            name: "ms".to_string(),
            version: "2.1.98".to_string(),
            source: Some("link+shims/ms".to_string()),
            manifest_fingerprint: Some(
                "sha256-0000000000000000000000000000000000000000000000000000000000000000"
                    .to_string(),
            ),
            ..Default::default()
        });
        legacy_lock.root_resolutions.insert(
            "ms".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(legacy_ms_id),
                package: "ms".to_string(),
                version: "2.1.98".to_string(),
                source: Some("link+shims/ms".to_string()),
            },
        );
        legacy_lock
            .write_all(&root.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();
        preflight_workspace_lockfile_and_overrides(
            &app_unrelated,
            "@acme/unrelated",
            super::super::DependencyMode::Production,
            false,
            None,
        )
        .expect(
            "unprojected lockfile packages from other members must not reject unrelated member",
        );
    }
}
