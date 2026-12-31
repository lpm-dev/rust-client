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
    let canonical_nodes = super::manifest_rewrite::build_canonical_workspace_nodes(workspace);
    let target_index = lpm_workspace::WorkspaceTargetIndex::new(workspace);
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
            if let lpm_workspace::WorkspaceDependencyTarget::Member(idx) =
                super::manifest_rewrite::resolve_deploy_workspace_target(
                    &canonical_nodes,
                    &target_index,
                    &member.path,
                    local_name,
                    trimmed,
                )
            {
                let provider = &workspace.members[idx];
                if visited.insert(provider.path.clone()) {
                    queue.push_back((provider, super::DependencyMode::Production));
                }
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
    write_pruned_deploy_lockfile_with_overrides(
        member_dir,
        provider_source_dirs,
        output_dir,
        None,
        None,
        None,
    )
}

pub(in crate::commands::deploy) fn write_pruned_deploy_lockfile_with_overrides(
    member_dir: &Path,
    provider_source_dirs: &[PathBuf],
    output_dir: &Path,
    precomputed_overrides: Option<&ExpandedRootOverrides>,
    preloaded_workspace: Option<&lpm_workspace::Workspace>,
    preloaded_lockfile: Option<&lpm_lockfile::Lockfile>,
) -> Result<Option<PrunedDeployLockfile>, LpmError> {
    let owned_workspace;
    let workspace = match preloaded_workspace {
        Some(ws) => ws,
        None => {
            owned_workspace = lpm_workspace::discover_workspace(member_dir)
                .map_err(|e| LpmError::Workspace(format!("workspace discovery failed: {e}")))?
                .ok_or_else(|| {
                    LpmError::Workspace(
                        "deploy: source must be inside a workspace (no workspace found)".into(),
                    )
                })?;
            &owned_workspace
        }
    };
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
    let owned_union;
    let union = match preloaded_lockfile {
        Some(lockfile) => lockfile,
        None => {
            if !source_lockfile_path.is_file() {
                return Ok(None);
            }
            owned_union =
                lpm_lockfile::Lockfile::read_from_file(&source_lockfile_path).map_err(|e| {
                    lockfile_failure(
                        format_args!(
                            "deploy: failed to read source lockfile {source_lockfile_path:?}"
                        ),
                        e,
                    )
                })?;
            &owned_union
        }
    };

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

#[derive(Debug, Clone)]
struct PlannedDeployPatch {
    selector: String,
    owner_label: String,
    owner_dir: PathBuf,
    source_rel_path: String,
    dest_rel_path: String,
    bytes: Vec<u8>,
    sha256: String,
    original_integrity: Option<String>,
}

#[derive(Debug, Default)]
pub(in crate::commands::deploy) struct DeployPatchPlan {
    patches: Vec<PlannedDeployPatch>,
    deployed_packages: Option<HashSet<(String, String)>>,
    stripped_only_dep_names: HashSet<String>,
    source_lockfile: Option<lpm_lockfile::Lockfile>,
    speculative_selectors: HashSet<String>,
    non_root_conflict_candidates: Vec<Vec<PlannedDeployPatch>>,
}

impl DeployPatchPlan {
    pub(in crate::commands::deploy) fn deployed_packages(
        &self,
    ) -> Option<&HashSet<(String, String)>> {
        self.deployed_packages.as_ref()
    }

    pub(in crate::commands::deploy) fn is_lockfile_less(&self) -> bool {
        self.deployed_packages.is_none()
    }

    pub(in crate::commands::deploy) fn stripped_only_dep_names(&self) -> &HashSet<String> {
        &self.stripped_only_dep_names
    }

    pub(in crate::commands::deploy) fn source_lockfile(&self) -> Option<&lpm_lockfile::Lockfile> {
        self.source_lockfile.as_ref()
    }

    pub(in crate::commands::deploy) fn speculative_selectors(&self) -> &HashSet<String> {
        &self.speculative_selectors
    }
}

#[derive(Debug, Clone)]
pub(in crate::commands::deploy) struct TrustedDependenciesPruneResult {
    pub(in crate::commands::deploy) changed: bool,
    pub(in crate::commands::deploy) pruned_trusted: lpm_workspace::TrustedDependencies,
}

impl Default for TrustedDependenciesPruneResult {
    fn default() -> Self {
        Self {
            changed: false,
            pruned_trusted: lpm_workspace::TrustedDependencies::Legacy(Vec::new()),
        }
    }
}

fn canonical_dir_key(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| super::paths::lexical_normalize(path))
}

fn collect_stripped_only_dep_names(
    pkg: &lpm_workspace::PackageJson,
    kept_direct: &HashSet<String>,
    mode: super::DependencyMode,
    no_optional: bool,
) -> HashSet<String> {
    let mut stripped = HashSet::new();
    match mode {
        super::DependencyMode::Production => {
            for name in pkg.dev_dependencies.keys() {
                if !kept_direct.contains(name) {
                    stripped.insert(name.clone());
                }
            }
            if no_optional {
                for name in pkg.optional_dependencies.keys() {
                    if !kept_direct.contains(name) {
                        stripped.insert(name.clone());
                    }
                }
            }
        }
        super::DependencyMode::Development => {
            for name in pkg
                .dependencies
                .keys()
                .chain(pkg.optional_dependencies.keys())
            {
                if !kept_direct.contains(name) {
                    stripped.insert(name.clone());
                }
            }
        }
    }
    stripped
}

type DeployedLockfilePackages = (
    Option<HashSet<(String, String)>>,
    Option<lpm_lockfile::Lockfile>,
);

fn resolve_member_auto_install_peers(
    workspace: &lpm_workspace::Workspace,
    pkg: &lpm_workspace::PackageJson,
    global_auto_install_peers: Option<bool>,
) -> bool {
    pkg.lpm
        .as_ref()
        .and_then(|lpm| lpm.auto_install_peers)
        .or_else(|| {
            workspace
                .root_package
                .lpm
                .as_ref()
                .and_then(|lpm| lpm.auto_install_peers)
        })
        .or(global_auto_install_peers)
        .unwrap_or(true)
}

fn non_optional_auto_installed_peers(
    pkg: &lpm_workspace::PackageJson,
    auto_install_peers: bool,
) -> Vec<String> {
    if !auto_install_peers {
        return Vec::new();
    }
    pkg.peer_dependencies
        .keys()
        .filter(|name| {
            !pkg.peer_dependencies_meta
                .get(*name)
                .is_some_and(|meta| meta.optional)
        })
        .cloned()
        .collect()
}

fn collect_reachable_with_required_ambient_peers<'a>(
    lockfile: &'a lpm_lockfile::Lockfile,
    initial_kept: &HashSet<String>,
    no_optional: bool,
) -> Vec<&'a lpm_lockfile::LockedPackage> {
    let mut roots = initial_kept.clone();
    let ambient: HashSet<&str> = lockfile
        .ambient_peer_installs
        .iter()
        .map(String::as_str)
        .collect();
    loop {
        let reached = collect_reachable_locked_packages(lockfile, &roots, no_optional);
        if ambient.is_empty() {
            return reached;
        }
        let mut added = false;
        for pkg in &reached {
            if !pkg.peer_edges.is_empty() {
                for edge in &pkg.peer_edges {
                    if !edge.optional
                        && ambient.contains(edge.target_name.as_str())
                        && roots.insert(edge.target_name.clone())
                    {
                        added = true;
                    }
                }
            } else {
                for spec in &pkg.peers {
                    if let Some((peer_name, _)) = spec.rsplit_once('@')
                        && ambient.contains(peer_name)
                        && roots.insert(peer_name.to_string())
                    {
                        added = true;
                    }
                }
            }
        }
        if !added {
            return reached;
        }
    }
}

fn collect_deployed_packages_from_lockfile(
    workspace: &lpm_workspace::Workspace,
    member_dir: &Path,
    provider_source_dirs: &[PathBuf],
    dependency_mode: super::DependencyMode,
    no_optional: bool,
    target_auto_install_peers: bool,
) -> Result<DeployedLockfilePackages, LpmError> {
    let source_lockfile_path = workspace.root.join(lpm_lockfile::LOCKFILE_NAME);
    if !source_lockfile_path.is_file() {
        return Ok((None, None));
    }
    let union = lpm_lockfile::Lockfile::read_from_file(&source_lockfile_path).map_err(|e| {
        lockfile_failure(
            format_args!("deploy: failed to read source lockfile {source_lockfile_path:?}"),
            e,
        )
    })?;

    let mut targets: Vec<(&Path, super::DependencyMode)> =
        Vec::with_capacity(provider_source_dirs.len() + 1);
    targets.push((member_dir, dependency_mode));
    for dir in provider_source_dirs {
        targets.push((dir.as_path(), super::DependencyMode::Production));
    }

    let mut deployed: HashSet<(String, String)> = HashSet::new();
    if union.has_workspace_projections() {
        let mut peer_names: HashSet<String> = HashSet::new();
        for (dir, mode) in targets {
            let Some(importer_key) = workspace_importer_key(&workspace.root, dir) else {
                continue;
            };
            if !union.importers.contains_key(&importer_key) {
                continue;
            }
            let Ok(pkg) = lpm_workspace::read_package_json(&dir.join("package.json")) else {
                continue;
            };
            let kept = kept_manifest_dependencies(&pkg, mode, no_optional);
            let mut kept_names: HashSet<String> = kept.into_keys().collect();
            for peer_name in non_optional_auto_installed_peers(&pkg, target_auto_install_peers) {
                kept_names.insert(peer_name.clone());
                peer_names.insert(peer_name);
            }
            let projected = union.project_importer(&importer_key).map_err(|e| {
                lockfile_failure(
                    format_args!(
                        "deploy: failed to project source lockfile {source_lockfile_path:?}"
                    ),
                    e,
                )
            })?;
            for locked in
                collect_reachable_with_required_ambient_peers(&projected, &kept_names, no_optional)
            {
                deployed.insert((locked.name.clone(), locked.version.clone()));
            }
        }
        if !peer_names.is_empty()
            && union.importers.contains_key(".")
            && let Ok(root_projected) = union.project_importer(".")
        {
            for locked in collect_reachable_with_required_ambient_peers(
                &root_projected,
                &peer_names,
                no_optional,
            ) {
                deployed.insert((locked.name.clone(), locked.version.clone()));
            }
        }
    } else {
        let mut all_kept: HashSet<String> = HashSet::new();
        for (dir, mode) in targets {
            if let Ok(pkg) = lpm_workspace::read_package_json(&dir.join("package.json")) {
                let kept = kept_manifest_dependencies(&pkg, mode, no_optional);
                all_kept.extend(kept.into_keys());
                all_kept.extend(non_optional_auto_installed_peers(
                    &pkg,
                    target_auto_install_peers,
                ));
            }
        }
        for locked in collect_reachable_with_required_ambient_peers(&union, &all_kept, no_optional)
        {
            deployed.insert((locked.name.clone(), locked.version.clone()));
        }
    }

    Ok((Some(deployed), Some(union)))
}

fn normalize_rel_patch_path(raw: &str) -> String {
    let slash = raw.replace('\\', "/");
    let normalized = super::paths::lexical_normalize(Path::new(&slash));
    normalized
        .to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

/// Build and secret-scan the effective patch set for a deploy output BEFORE
/// `--force` clears anything or any file is written.
///
/// Merges `lpm.patchedDependencies` from the deploy target, copied workspace
/// providers, and the workspace root using workspace install precedence
/// (`Exact > Range > Unversioned`, with member/provider overriding identical
/// selector keys from the root) and resolves active selectors against the
/// deployed closure. Refuses with an error naming both owners when two
/// independent non-root owners define conflicting patches for the same selector
/// or resolved package.
pub(in crate::commands::deploy) fn preflight_deploy_patches(
    workspace: &lpm_workspace::Workspace,
    member_dir: &Path,
    provider_source_dirs: &[PathBuf],
    member_copied_files: &HashSet<String>,
    dependency_mode: super::DependencyMode,
    no_optional: bool,
    mut secrets: Option<&mut super::secret_scan::DeploySecretScan>,
) -> Result<DeployPatchPlan, LpmError> {
    let global_auto_install_peers = lpm_cli_config::GlobalConfig::load_checked()
        .ok()
        .and_then(|cfg| cfg.get_bool("auto-install-peers"));
    let target_pkg = lpm_workspace::read_package_json(&member_dir.join("package.json"))
        .map_err(|e| LpmError::PackageJson(format!("deploy: failed to read manifest: {e}")))?;
    let target_auto_peers =
        resolve_member_auto_install_peers(workspace, &target_pkg, global_auto_install_peers);
    let (deployed_packages, source_lockfile) = collect_deployed_packages_from_lockfile(
        workspace,
        member_dir,
        provider_source_dirs,
        dependency_mode,
        no_optional,
        target_auto_peers,
    )?;

    let mut kept_direct_dep_names: HashSet<String> = HashSet::new();
    let mut kept_direct_dep_names_by_owner: HashMap<PathBuf, HashSet<String>> = HashMap::new();
    {
        let mut target_kept = HashSet::new();
        for (name, spec) in kept_manifest_dependencies(&target_pkg, dependency_mode, no_optional) {
            if let Some(alias) = lpm_resolver::ranges::parse_npm_alias(spec.trim()) {
                target_kept.insert(alias.target);
            } else {
                target_kept.insert(name);
            }
        }
        target_kept.extend(non_optional_auto_installed_peers(
            &target_pkg,
            target_auto_peers,
        ));
        kept_direct_dep_names.extend(target_kept.iter().cloned());
        kept_direct_dep_names_by_owner.insert(canonical_dir_key(member_dir), target_kept);
    }
    for provider_dir in provider_source_dirs {
        if let Ok(pkg) = lpm_workspace::read_package_json(&provider_dir.join("package.json")) {
            let mut provider_kept = HashSet::new();
            for (name, spec) in
                kept_manifest_dependencies(&pkg, super::DependencyMode::Production, no_optional)
            {
                if let Some(alias) = lpm_resolver::ranges::parse_npm_alias(spec.trim()) {
                    provider_kept.insert(alias.target);
                } else {
                    provider_kept.insert(name);
                }
            }
            provider_kept.extend(non_optional_auto_installed_peers(&pkg, target_auto_peers));
            kept_direct_dep_names.extend(provider_kept.iter().cloned());
            kept_direct_dep_names_by_owner.insert(canonical_dir_key(provider_dir), provider_kept);
        }
    }
    let stripped_only_dep_names = collect_stripped_only_dep_names(
        &target_pkg,
        &kept_direct_dep_names,
        dependency_mode,
        no_optional,
    );

    let mut owners: Vec<(PathBuf, String, bool)> =
        Vec::with_capacity(provider_source_dirs.len() + 2);
    let mut seen_owner_dirs: HashSet<PathBuf> = HashSet::new();
    let mut push_owner = |dir: &Path, is_root: bool| {
        let key = canonical_dir_key(dir);
        if !seen_owner_dirs.insert(key) {
            return;
        }
        let pkg_name = lpm_workspace::read_package_json(&dir.join("package.json"))
            .ok()
            .and_then(|pkg| pkg.name);
        let label = if is_root {
            match pkg_name {
                Some(name) => format!("workspace root `{name}` ({})", dir.display()),
                None => format!("workspace root ({})", dir.display()),
            }
        } else {
            match pkg_name {
                Some(name) => format!("package `{name}` ({})", dir.display()),
                None => format!("package ({})", dir.display()),
            }
        };
        owners.push((dir.to_path_buf(), label, is_root));
    };

    push_owner(member_dir, false);
    for provider_dir in provider_source_dirs {
        push_owner(provider_dir, false);
    }
    push_owner(&workspace.root, true);

    type OwnerPatchEntries = Vec<(
        String,
        lpm_cli_install::patch_engine::ParsedPatchKey,
        PlannedDeployPatch,
    )>;
    let mut non_root_owner_entries: Vec<OwnerPatchEntries> = Vec::new();
    let mut root_entries: OwnerPatchEntries = Vec::new();

    for (owner_dir, owner_label, is_root) in owners {
        let pkg = match lpm_workspace::read_package_json(&owner_dir.join("package.json")) {
            Ok(pkg) => pkg,
            Err(_) => continue,
        };
        let Some(patches) = pkg
            .lpm
            .as_ref()
            .map(|lpm| &lpm.patched_dependencies)
            .filter(|patches| !patches.is_empty())
        else {
            continue;
        };
        let mut selectors: Vec<&String> = patches.keys().collect();
        selectors.sort();

        let mut owner_list = Vec::new();
        for selector in selectors {
            let entry = &patches[selector];
            let parsed = lpm_cli_install::patch_engine::parse_persisted_patch_key(selector)?;
            let is_active = match &deployed_packages {
                Some(deployed) => deployed
                    .iter()
                    .any(|(name, version)| parsed.matches(name, version)),
                None => true,
            };
            if !is_active {
                continue;
            }

            let artifact = lpm_cli_install::patch_fs::load_patch_artifact(&owner_dir, &entry.path)
                .map_err(|error| {
                    LpmError::Deploy(format!(
                        "deploy: failed to read patch `{selector}` from {owner_label} at {:?}: {error}",
                        entry.path
                    ))
                })?;

            owner_list.push((
                selector.clone(),
                parsed,
                PlannedDeployPatch {
                    selector: selector.clone(),
                    owner_label: owner_label.clone(),
                    owner_dir: owner_dir.clone(),
                    source_rel_path: entry.path.clone(),
                    dest_rel_path: String::new(),
                    bytes: artifact.bytes,
                    sha256: artifact.sha256,
                    original_integrity: entry.original_integrity.clone(),
                },
            ));
        }

        if !owner_list.is_empty() {
            if is_root {
                root_entries.extend(owner_list);
            } else {
                non_root_owner_entries.push(owner_list);
            }
        }
    }

    let patches_conflict = |left: &PlannedDeployPatch, right: &PlannedDeployPatch| {
        let integrity_conflict = left.original_integrity.is_some()
            && right.original_integrity.is_some()
            && left.original_integrity != right.original_integrity;
        left.sha256 != right.sha256 || integrity_conflict
    };

    let mut merged: std::collections::BTreeMap<String, PlannedDeployPatch> =
        std::collections::BTreeMap::new();
    let mut speculative_selectors: HashSet<String> = HashSet::new();

    let mut non_root_conflict_candidates: Vec<Vec<PlannedDeployPatch>> = Vec::new();
    if let Some(deployed) = &deployed_packages {
        let mut sorted_deployed: Vec<(&str, &str)> = deployed
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        sorted_deployed.sort_unstable();

        // Check identical-selector conflicts across independent non-root owners first.
        for owner_list in &non_root_owner_entries {
            for (selector, _, candidate) in owner_list {
                if let Some(existing) = merged.get_mut(selector) {
                    if patches_conflict(existing, candidate) {
                        return Err(LpmError::Deploy(format!(
                            "deploy: conflicting patches for `{selector}` — {} ({}) and {} ({}) define different patches for the same selector",
                            existing.owner_label,
                            existing.source_rel_path,
                            candidate.owner_label,
                            candidate.source_rel_path
                        )));
                    }
                    if existing.original_integrity.is_none()
                        && candidate.original_integrity.is_some()
                    {
                        existing.original_integrity = candidate.original_integrity.clone();
                    }
                } else {
                    merged.insert(selector.clone(), candidate.clone());
                }
            }
        }

        // Check per-package conflicts across independent non-root owners so
        // different selectors targeting the same deployed package with different
        // content fail preflight naming both owners.
        let owner_indices: Vec<lpm_cli_install::patch_engine::PatchIndex<'_, PlannedDeployPatch>> =
            non_root_owner_entries
                .iter()
                .map(|entries| lpm_cli_install::patch_engine::PatchIndex::build(entries))
                .collect();
        for &(name, version) in &sorted_deployed {
            let mut winner_for_pkg: Option<(&str, &PlannedDeployPatch)> = None;
            for index in &owner_indices {
                if let Some((selector, _, candidate)) = index.resolve(name, version)? {
                    if let Some((existing_sel, existing)) = winner_for_pkg {
                        if patches_conflict(existing, candidate) {
                            return Err(LpmError::Deploy(format!(
                                "deploy: conflicting patches for `{name}@{version}` — {} (`{existing_sel}`, {}) and {} (`{selector}`, {}) define different patches for the same package",
                                existing.owner_label,
                                existing.source_rel_path,
                                candidate.owner_label,
                                candidate.source_rel_path
                            )));
                        }
                    } else {
                        winner_for_pkg = Some((selector, candidate));
                    }
                }
            }
        }

        // Union workspace-root selectors with non-root selectors by key
        // (member/provider overrides identical selector key), mirroring
        // workspace install's `effective_patches_for_package`, then resolve the
        // single winning selector per `(name, version)` via `PatchIndex`
        // (`Exact > Range > Unversioned` regardless of owner).
        for (selector, _, candidate) in root_entries {
            merged.entry(selector).or_insert(candidate);
        }

        let mut unified_entries: Vec<(
            String,
            lpm_cli_install::patch_engine::ParsedPatchKey,
            PlannedDeployPatch,
        )> = merged
            .iter()
            .map(|(selector, candidate)| {
                Ok((
                    selector.clone(),
                    lpm_cli_install::patch_engine::parse_persisted_patch_key(selector)?,
                    candidate.clone(),
                ))
            })
            .collect::<Result<_, LpmError>>()?;
        // If two non-root owners declared overlapping range selectors with
        // identical patch content, filter strictly to matching Range selectors
        // (never mixing in lower-precedence Unversioned selectors), prefer a
        // selector already chosen for another version, and rewrite multi-version
        // partial-overlap ranges into exact selectors if both survive.
        let mut winning_selectors: HashSet<String> = HashSet::new();
        {
            let unified_index = lpm_cli_install::patch_engine::PatchIndex::build(&unified_entries);
            for &(name, version) in &sorted_deployed {
                match unified_index.resolve(name, version) {
                    Ok(Some((selector, _, _))) => {
                        winning_selectors.insert(selector.to_string());
                    }
                    Ok(None) => {}
                    Err(LpmError::Ambiguous(msg)) => {
                        let matching_ranges: Vec<&(
                            String,
                            lpm_cli_install::patch_engine::ParsedPatchKey,
                            PlannedDeployPatch,
                        )> = unified_entries
                            .iter()
                            .filter(|(_, parsed, _)| {
                                matches!(
                                    parsed,
                                    lpm_cli_install::patch_engine::ParsedPatchKey::Range { .. }
                                ) && parsed.matches(name, version)
                            })
                            .collect();
                        let all_identical = matching_ranges.len() >= 2
                            && matching_ranges[1..]
                                .iter()
                                .all(|other| !patches_conflict(&matching_ranges[0].2, &other.2));
                        if all_identical {
                            let chosen = matching_ranges
                                .iter()
                                .find(|entry| winning_selectors.contains(&entry.0))
                                .unwrap_or(&matching_ranges[0]);
                            winning_selectors.insert(chosen.0.clone());
                        } else {
                            return Err(LpmError::Ambiguous(msg));
                        }
                    }
                    Err(err) => return Err(err),
                }
            }
        }
        unified_entries.retain(|(selector, _, _)| winning_selectors.contains(selector));
        merged.retain(|selector, _| winning_selectors.contains(selector));

        let mut ambiguous_range_packages: HashSet<String> = HashSet::new();
        {
            let final_index = lpm_cli_install::patch_engine::PatchIndex::build(&unified_entries);
            for &(name, version) in &sorted_deployed {
                match final_index.resolve(name, version) {
                    Ok(_) => {}
                    Err(LpmError::Ambiguous(msg)) => {
                        let matching_ranges: Vec<&(
                            String,
                            lpm_cli_install::patch_engine::ParsedPatchKey,
                            PlannedDeployPatch,
                        )> = unified_entries
                            .iter()
                            .filter(|(_, parsed, _)| {
                                matches!(
                                    parsed,
                                    lpm_cli_install::patch_engine::ParsedPatchKey::Range { .. }
                                ) && parsed.matches(name, version)
                            })
                            .collect();
                        let all_identical = matching_ranges.len() >= 2
                            && matching_ranges[1..]
                                .iter()
                                .all(|other| !patches_conflict(&matching_ranges[0].2, &other.2));
                        if all_identical {
                            ambiguous_range_packages.insert(name.to_string());
                        } else {
                            return Err(LpmError::Ambiguous(msg));
                        }
                    }
                    Err(err) => return Err(err),
                }
            }
        }
        if !ambiguous_range_packages.is_empty() {
            let mut locked_integrities: HashMap<(&str, &str), &str> = HashMap::new();
            if let Some(lockfile) = &source_lockfile {
                for pkg in lockfile
                    .packages
                    .iter()
                    .chain(lockfile.workspace_packages.values())
                {
                    if let Some(sri) = pkg.integrity.as_deref().filter(|s| !s.is_empty()) {
                        locked_integrities.insert((pkg.name.as_str(), pkg.version.as_str()), sri);
                    }
                }
            }
            let mut exact_replacements: Vec<(String, PlannedDeployPatch)> = Vec::new();
            let mut selectors_to_drop: HashSet<String> = HashSet::new();
            for pkg_name in &ambiguous_range_packages {
                let range_entries: Vec<&(
                    String,
                    lpm_cli_install::patch_engine::ParsedPatchKey,
                    PlannedDeployPatch,
                )> = unified_entries
                    .iter()
                    .filter(|(_, parsed, _)| {
                        parsed.name() == pkg_name
                            && matches!(
                                parsed,
                                lpm_cli_install::patch_engine::ParsedPatchKey::Range { .. }
                            )
                    })
                    .collect();
                for &(name, version) in &sorted_deployed {
                    if name != pkg_name {
                        continue;
                    }
                    let exact_sel = format!("{name}@{version}");
                    if merged.contains_key(&exact_sel) {
                        continue;
                    }
                    if let Some((source_sel, _, template)) = range_entries
                        .iter()
                        .find(|(_, parsed, _)| parsed.matches(name, version))
                    {
                        let locked_sri = source_lockfile
                            .as_ref()
                            .and_then(|lf| {
                                lf.patches
                                    .get(source_sel)
                                    .into_iter()
                                    .chain(
                                        lf.importers
                                            .values()
                                            .filter_map(|imp| imp.patches.get(source_sel)),
                                    )
                                    .find_map(|rec| {
                                        rec.applied
                                            .get(version)
                                            .map(|applied| applied.original_integrity.as_str())
                                            .filter(|s| !s.is_empty())
                                    })
                            })
                            .or_else(|| locked_integrities.get(&(name, version)).copied());
                        let mut replacement = template.clone();
                        if let Some(sri) = locked_sri {
                            replacement.selector = exact_sel.clone();
                            replacement.original_integrity = Some(sri.to_string());
                            exact_replacements.push((exact_sel, replacement));
                        } else {
                            let pinned_range = format!("{name}@={version}");
                            replacement.selector = pinned_range.clone();
                            replacement.original_integrity = None;
                            exact_replacements.push((pinned_range, replacement));
                        }
                    }
                }
                for (selector, _, _) in range_entries {
                    selectors_to_drop.insert(selector.clone());
                }
            }
            for selector in selectors_to_drop {
                merged.remove(&selector);
            }
            for (selector, patch) in exact_replacements {
                merged.entry(selector).or_insert(patch);
            }
            unified_entries = merged
                .iter()
                .map(|(selector, candidate)| {
                    Ok((
                        selector.clone(),
                        lpm_cli_install::patch_engine::parse_persisted_patch_key(selector)?,
                        candidate.clone(),
                    ))
                })
                .collect::<Result<_, LpmError>>()?;
        }

        // Verify the final winning selector set resolves cleanly with zero
        // overlaps on every deployed package before writing anything.
        let final_index = lpm_cli_install::patch_engine::PatchIndex::build(&unified_entries);
        for &(name, version) in &sorted_deployed {
            let _ = final_index.resolve(name, version)?;
        }
    } else {
        // Lockfile-less deploy: carry every owner's selectors (member, provider,
        // and root), preserving member/provider-over-root precedence on identical
        // selector keys. Record per-owner non-root candidates so post-install
        // reconciliation enforces the exact same cross-owner conflict check once
        // resolved versions are known (neither silently discarding conflicting
        // member/provider patches nor refusing unused dev-only conflicts).
        let mut parsed_name_by_selector: HashMap<String, String> = HashMap::new();
        for owner_list in non_root_owner_entries {
            let mut owner_candidates = Vec::with_capacity(owner_list.len());
            for (selector, parsed, candidate) in owner_list {
                let pkg_name = parsed.name().to_string();
                let owner_dir_key = canonical_dir_key(&candidate.owner_dir);
                let owner_keeps_direct = kept_direct_dep_names_by_owner
                    .get(&owner_dir_key)
                    .is_some_and(|kept| kept.contains(pkg_name.as_str()));
                owner_candidates.push(candidate.clone());
                if let Some(existing) = merged.get_mut(&selector) {
                    if patches_conflict(existing, &candidate) {
                        let existing_dir_key = canonical_dir_key(&existing.owner_dir);
                        let existing_keeps_direct = kept_direct_dep_names_by_owner
                            .get(&existing_dir_key)
                            .is_some_and(|kept| kept.contains(pkg_name.as_str()));
                        if existing_keeps_direct && owner_keeps_direct {
                            return Err(LpmError::Deploy(format!(
                                "deploy: conflicting patches for `{selector}` — {} ({}) and {} ({}) define different patches for the same selector",
                                existing.owner_label,
                                existing.source_rel_path,
                                candidate.owner_label,
                                candidate.source_rel_path
                            )));
                        }
                        speculative_selectors.insert(selector.clone());
                    } else if existing.original_integrity.is_none()
                        && candidate.original_integrity.is_some()
                    {
                        existing.original_integrity = candidate.original_integrity;
                    }
                } else {
                    if !owner_keeps_direct {
                        speculative_selectors.insert(selector.clone());
                    }
                    parsed_name_by_selector.insert(selector.clone(), pkg_name);
                    merged.insert(selector, candidate);
                }
            }
            if !owner_candidates.is_empty() {
                non_root_conflict_candidates.push(owner_candidates);
            }
        }
        for (selector, parsed, candidate) in root_entries {
            if merged.contains_key(&selector) {
                continue;
            }
            speculative_selectors.insert(selector.clone());
            parsed_name_by_selector.insert(selector.clone(), parsed.name().to_string());
            merged.insert(selector, candidate);
        }
        let mut selector_count_by_name: HashMap<&str, usize> = HashMap::new();
        for pkg_name in parsed_name_by_selector.values() {
            *selector_count_by_name.entry(pkg_name.as_str()).or_insert(0) += 1;
        }
        for (selector, pkg_name) in &parsed_name_by_selector {
            if selector_count_by_name
                .get(pkg_name.as_str())
                .copied()
                .unwrap_or(0)
                > 1
            {
                speculative_selectors.insert(selector.clone());
            }
        }
    }

    let member_dir_key = canonical_dir_key(member_dir);
    let normalized_member_files: HashSet<String> = member_copied_files
        .iter()
        .map(|p| normalize_rel_patch_path(p))
        .collect();
    let mut used_dest_paths: HashMap<String, String> = HashMap::new();
    let mut patches: Vec<PlannedDeployPatch> = merged.into_values().collect();
    for (idx, patch) in patches.iter_mut().enumerate() {
        let trimmed = normalize_rel_patch_path(&patch.source_rel_path);
        let preferred = if trimmed.starts_with("patches/") && trimmed.len() > "patches/".len() {
            trimmed.clone()
        } else {
            let file_name = Path::new(&trimmed)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| format!("patch-{idx}.patch"));
            format!("patches/{file_name}")
        };
        let collides_with_member_file = |candidate: &str| {
            let normalized_candidate = normalize_rel_patch_path(candidate);
            if canonical_dir_key(&patch.owner_dir) == member_dir_key
                && normalized_candidate == trimmed
            {
                return false;
            }
            if !normalized_member_files.contains(&normalized_candidate) {
                return false;
            }
            let existing_path = member_dir.join(&normalized_candidate);
            let same_len = std::fs::metadata(&existing_path)
                .ok()
                .is_some_and(|meta| meta.len() == patch.bytes.len() as u64);
            if !same_len {
                return true;
            }
            std::fs::read(&existing_path)
                .ok()
                .is_none_or(|existing_bytes| existing_bytes != patch.bytes)
        };
        let dest = if !collides_with_member_file(&preferred) {
            match used_dest_paths.get(&preferred) {
                None => {
                    used_dest_paths.insert(preferred.clone(), patch.sha256.clone());
                    preferred
                }
                Some(existing_sha) if existing_sha == &patch.sha256 => preferred,
                Some(_) => allocate_unique_patch_dest(
                    &preferred,
                    idx,
                    &patch.sha256,
                    &mut used_dest_paths,
                    &collides_with_member_file,
                ),
            }
        } else {
            allocate_unique_patch_dest(
                &preferred,
                idx,
                &patch.sha256,
                &mut used_dest_paths,
                &collides_with_member_file,
            )
        };
        patch.dest_rel_path = dest;

        if let Some(scanner) = secrets.as_deref_mut() {
            scanner.scan_content(
                &patch.owner_label,
                &patch.owner_dir,
                &patch.source_rel_path,
                &patch.bytes,
            )?;
        }
    }

    Ok(DeployPatchPlan {
        patches,
        deployed_packages,
        stripped_only_dep_names,
        source_lockfile,
        speculative_selectors,
        non_root_conflict_candidates,
    })
}

/// After a lockfile-less deploy finishes installing, prune any carried
/// speculative patch selectors that did not win on any installed package in
/// `<output_dir>/lpm.lock`, rewrite any surviving overlapping identical-content
/// range selectors into exact selectors, recompute the lockfile's patch
/// fingerprint and patch state, refresh `.lpm/install-hash` so both `lpm ci`
/// and `LPM_VERIFY_DEPS_BEFORE_RUN=error lpm run` succeed immediately, and
/// delete unused copied `.patch` files.
pub(in crate::commands::deploy) fn prune_unused_speculative_root_patches_after_deploy_install(
    output_dir: &Path,
    patch_plan: &DeployPatchPlan,
    member_copied_files: &HashSet<String>,
) -> Result<(), LpmError> {
    if patch_plan.speculative_selectors.is_empty()
        && (!patch_plan.is_lockfile_less() || patch_plan.patches.is_empty())
    {
        return Ok(());
    }
    let lockfile_path = output_dir.join(lpm_lockfile::LOCKFILE_NAME);
    let mut lockfile = match std::fs::symlink_metadata(&lockfile_path) {
        Ok(_) => Some(
            lpm_lockfile::Lockfile::read_from_file(&lockfile_path).map_err(|err| {
                LpmError::Lockfile(format!(
                    "deploy: failed to read output lockfile {}: {err}",
                    lockfile_path.display()
                ))
            })?,
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(LpmError::Io(std::io::Error::new(
                err.kind(),
                format!(
                    "deploy: failed to inspect output lockfile {}: {err}",
                    lockfile_path.display()
                ),
            )));
        }
    };

    let manifest_path = output_dir.join("package.json");
    let pre_pkg_content = std::fs::read_to_string(&manifest_path).map_err(|e| {
        LpmError::Io(std::io::Error::new(
            e.kind(),
            format!("deploy: failed to read output manifest {manifest_path:?}: {e}"),
        ))
    })?;
    let pre_lock_content = if lockfile.is_some() {
        std::fs::read_to_string(&lockfile_path).map_err(|e| {
            LpmError::Io(std::io::Error::new(
                e.kind(),
                format!(
                    "deploy: failed to read output lockfile {}: {e}",
                    lockfile_path.display()
                ),
            ))
        })?
    } else {
        String::new()
    };

    let installed_coords: HashSet<(String, String)> = lockfile
        .as_ref()
        .map(|lf| {
            lf.packages
                .iter()
                .map(|pkg| (pkg.name.clone(), pkg.version.clone()))
                .collect()
        })
        .unwrap_or_default();

    // Enforce cross-owner non-root conflict detection against the resolved
    // installed package set before pruning speculative selectors, matching the
    // lockfile-backed preflight contract.
    if patch_plan.non_root_conflict_candidates.len() >= 2 && !installed_coords.is_empty() {
        let mut sorted_installed: Vec<(&str, &str)> = installed_coords
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        sorted_installed.sort_unstable();
        let owner_parsed_lists: Vec<
            Vec<(
                String,
                lpm_cli_install::patch_engine::ParsedPatchKey,
                &PlannedDeployPatch,
            )>,
        > = patch_plan
            .non_root_conflict_candidates
            .iter()
            .map(|owner_list| {
                owner_list
                    .iter()
                    .filter_map(|patch| {
                        lpm_cli_install::patch_engine::parse_persisted_patch_key(&patch.selector)
                            .ok()
                            .map(|parsed| (patch.selector.clone(), parsed, patch))
                    })
                    .collect()
            })
            .collect();
        let owner_indices: Vec<_> = owner_parsed_lists
            .iter()
            .map(|entries| lpm_cli_install::patch_engine::PatchIndex::build(entries))
            .collect();
        for &(name, version) in &sorted_installed {
            let mut winner: Option<&PlannedDeployPatch> = None;
            for index in &owner_indices {
                let Some((_, _, candidate)) = index.resolve(name, version)? else {
                    continue;
                };
                if let Some(existing) = winner {
                    let integrity_conflict = existing.original_integrity.is_some()
                        && candidate.original_integrity.is_some()
                        && existing.original_integrity != candidate.original_integrity;
                    if existing.sha256 != candidate.sha256 || integrity_conflict {
                        return Err(LpmError::Deploy(format!(
                            "deploy: conflicting patches for `{name}@{version}` — {} ({}) and {} ({}) define different patches for the same package",
                            existing.owner_label,
                            existing.source_rel_path,
                            candidate.owner_label,
                            candidate.source_rel_path
                        )));
                    }
                } else {
                    winner = Some(candidate);
                }
            }
        }
    }

    let parsed_deployed: Vec<(
        String,
        lpm_cli_install::patch_engine::ParsedPatchKey,
        &PlannedDeployPatch,
    )> = patch_plan
        .patches
        .iter()
        .filter_map(|patch| {
            lpm_cli_install::patch_engine::parse_persisted_patch_key(&patch.selector)
                .ok()
                .map(|parsed| (patch.selector.clone(), parsed, patch))
        })
        .collect();
    let patch_index = lpm_cli_install::patch_engine::PatchIndex::build(&parsed_deployed);
    let mut winning_selectors: HashSet<String> = HashSet::new();
    for (name, version) in &installed_coords {
        if let Ok(Some((selector, _, _))) =
            patch_index.resolve_with_overlap_dedup(name, version, |_, left, _, right| {
                left.sha256 == right.sha256
            })
        {
            winning_selectors.insert(selector.to_string());
        }
    }

    let unused_selectors: HashSet<String> = patch_plan
        .speculative_selectors
        .iter()
        .filter(|selector| !winning_selectors.contains(selector.as_str()))
        .cloned()
        .collect();

    // Detect any surviving identical-content overlapping range selectors that
    // both won on different installed versions (e.g. ^1.0.0 on 1.0.0/1.5.0 and
    // >=1.2.0 <3.0.0 on 2.0.0) so we rewrite them into exact pins for `lpm ci`.
    let surviving_entries: Vec<(
        String,
        lpm_cli_install::patch_engine::ParsedPatchKey,
        &PlannedDeployPatch,
    )> = parsed_deployed
        .iter()
        .filter(|(selector, _, _)| !unused_selectors.contains(selector))
        .map(|(selector, parsed, patch)| (selector.clone(), parsed.clone(), *patch))
        .collect();
    let surviving_index = lpm_cli_install::patch_engine::PatchIndex::build(&surviving_entries);
    let mut ambiguous_range_packages: HashSet<String> = HashSet::new();
    for (name, version) in &installed_coords {
        if let Err(LpmError::Ambiguous(_)) = surviving_index.resolve(name, version) {
            let matching_ranges: Vec<&PlannedDeployPatch> = surviving_entries
                .iter()
                .filter(|(_, parsed, _)| {
                    matches!(
                        parsed,
                        lpm_cli_install::patch_engine::ParsedPatchKey::Range { .. }
                    ) && parsed.matches(name, version)
                })
                .map(|(_, _, patch)| *patch)
                .collect();
            if matching_ranges.len() >= 2
                && matching_ranges[1..]
                    .iter()
                    .all(|other| other.sha256 == matching_ranges[0].sha256)
            {
                ambiguous_range_packages.insert(name.clone());
            }
        }
    }

    if unused_selectors.is_empty() && ambiguous_range_packages.is_empty() {
        return Ok(());
    }

    let mut doc = read_manifest_value(&manifest_path)?;
    let mut remaining_patch_paths: HashSet<String> = HashSet::new();
    let mut manifest_changed = false;
    let mut rewritten_range_selectors: HashSet<String> = HashSet::new();
    struct LockfilePatchRewrite {
        selector: String,
        path: String,
        sha256: String,
        original_integrity: Option<String>,
        applied: std::collections::BTreeMap<String, lpm_lockfile::LockfilePatchApplied>,
    }
    let mut exact_rewrites_for_lockfile: Vec<LockfilePatchRewrite> = Vec::new();
    if let Some(root_obj) = doc.as_object_mut()
        && let Some(lpm_obj) = root_obj.get_mut("lpm").and_then(|v| v.as_object_mut())
    {
        if let Some(patches_map) = lpm_obj
            .get_mut("patchedDependencies")
            .and_then(|v| v.as_object_mut())
        {
            for selector in &unused_selectors {
                if patches_map.remove(selector).is_some() {
                    manifest_changed = true;
                }
            }
            if !ambiguous_range_packages.is_empty() {
                let mut installed_integrities: HashMap<(&str, &str), &str> = HashMap::new();
                if let Some(lf) = lockfile.as_ref() {
                    for pkg in &lf.packages {
                        if let Some(sri) = pkg.integrity.as_deref().filter(|s| !s.is_empty()) {
                            installed_integrities
                                .insert((pkg.name.as_str(), pkg.version.as_str()), sri);
                        }
                    }
                }
                let mut sorted_coords: Vec<(&str, &str)> = installed_coords
                    .iter()
                    .map(|(n, v)| (n.as_str(), v.as_str()))
                    .collect();
                sorted_coords.sort_unstable();
                for pkg_name in &ambiguous_range_packages {
                    let range_entries: Vec<&(
                        String,
                        lpm_cli_install::patch_engine::ParsedPatchKey,
                        &PlannedDeployPatch,
                    )> = surviving_entries
                        .iter()
                        .filter(|(_, parsed, _)| {
                            parsed.name() == pkg_name
                                && matches!(
                                    parsed,
                                    lpm_cli_install::patch_engine::ParsedPatchKey::Range { .. }
                                )
                        })
                        .collect();
                    let mut replacements: Vec<(serde_json::Value, LockfilePatchRewrite)> =
                        Vec::new();
                    for &(name, version) in &sorted_coords {
                        if name != pkg_name {
                            continue;
                        }
                        let exact_sel = format!("{name}@{version}");
                        if patches_map.contains_key(&exact_sel) {
                            continue;
                        }
                        if let Some((source_sel, _, template)) = range_entries
                            .iter()
                            .find(|(_, parsed, _)| parsed.matches(name, version))
                        {
                            let applied_record = lockfile.as_ref().and_then(|lf| {
                                lf.patches
                                    .get(source_sel)
                                    .and_then(|rec| rec.applied.get(version))
                                    .or_else(|| {
                                        range_entries.iter().find_map(|(sel, _, _)| {
                                            lf.patches
                                                .get(sel)
                                                .and_then(|rec| rec.applied.get(version))
                                        })
                                    })
                            });
                            let sri = applied_record
                                .map(|rec| rec.original_integrity.as_str())
                                .filter(|s| !s.is_empty())
                                .or_else(|| installed_integrities.get(&(name, version)).copied());
                            if let Some(sri) = sri {
                                replacements.push((
                                    serde_json::json!({
                                        "path": template.dest_rel_path,
                                        "originalIntegrity": sri,
                                    }),
                                    LockfilePatchRewrite {
                                        selector: exact_sel,
                                        path: template.dest_rel_path.clone(),
                                        sha256: template.sha256.clone(),
                                        original_integrity: Some(sri.to_string()),
                                        applied: std::collections::BTreeMap::new(),
                                    },
                                ));
                            } else {
                                let pinned_range = format!("{name}@={version}");
                                let mut applied = std::collections::BTreeMap::new();
                                if let Some(rec) = applied_record {
                                    applied.insert(version.to_string(), rec.clone());
                                }
                                replacements.push((
                                    serde_json::json!({
                                        "path": template.dest_rel_path,
                                    }),
                                    LockfilePatchRewrite {
                                        selector: pinned_range,
                                        path: template.dest_rel_path.clone(),
                                        sha256: template.sha256.clone(),
                                        original_integrity: None,
                                        applied,
                                    },
                                ));
                            }
                            manifest_changed = true;
                        }
                    }
                    // Remove superseded overlapping range selectors BEFORE
                    // inserting replacements so an existing `name@=version`
                    // selector is never deleted right after insertion.
                    for (selector, _, _) in range_entries {
                        if patches_map.remove(selector).is_some() {
                            manifest_changed = true;
                        }
                        rewritten_range_selectors.insert(selector.clone());
                    }
                    for (manifest_value, rewrite) in replacements {
                        patches_map.insert(rewrite.selector.clone(), manifest_value);
                        exact_rewrites_for_lockfile.push(rewrite);
                    }
                }
            }
            for entry in patches_map.values() {
                if let Some(path) = entry.get("path").and_then(|v| v.as_str()) {
                    remaining_patch_paths.insert(normalize_rel_patch_path(path));
                }
            }
            if patches_map.is_empty() {
                lpm_obj.remove("patchedDependencies");
            }
        }
        if lpm_obj.is_empty() {
            root_obj.remove("lpm");
        }
    }
    let remaining_patches: HashMap<String, lpm_workspace::PatchedDependencyEntry> = doc
        .get("lpm")
        .and_then(|lpm| lpm.get("patchedDependencies"))
        .and_then(|value| serde_json::from_value(value.clone()).ok())
        .unwrap_or_default();
    let allow_unused_patches = doc
        .get("lpm")
        .and_then(|lpm| lpm.get("allowUnusedPatches"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);

    let post_pkg_content = if manifest_changed {
        let mut rendered = serde_json::to_string_pretty(&doc).map_err(|e| {
            LpmError::PackageJson(format!(
                "deploy: failed to serialize output manifest {manifest_path:?}: {e}"
            ))
        })?;
        rendered.push('\n');
        std::fs::write(&manifest_path, &rendered).map_err(|e| {
            LpmError::Io(std::io::Error::new(
                e.kind(),
                format!("deploy: failed to write output manifest {manifest_path:?}: {e}"),
            ))
        })?;
        rendered
    } else {
        pre_pkg_content.clone()
    };

    let mut post_lock_content = pre_lock_content.clone();
    if let Some(mut lf) = lockfile.take() {
        let mut lockfile_changed = false;
        for selector in unused_selectors
            .iter()
            .chain(rewritten_range_selectors.iter())
        {
            if lf.patches.remove(selector).is_some() {
                lockfile_changed = true;
            }
        }
        for rewrite in exact_rewrites_for_lockfile {
            lf.patches.insert(
                rewrite.selector,
                lpm_lockfile::LockfilePatch {
                    path: rewrite.path,
                    sha256: rewrite.sha256,
                    original_integrity: rewrite.original_integrity,
                    applied: rewrite.applied,
                },
            );
            lockfile_changed = true;
        }
        let next_fingerprint = (!remaining_patches.is_empty())
            .then(|| lpm_cli_install::patch_state::compute_fingerprint(&remaining_patches));
        let next_allow_unused =
            (allow_unused_patches && !remaining_patches.is_empty()).then_some(true);
        if let Some(importer) = lf.importers.get_mut(".") {
            if importer.patches_fingerprint != next_fingerprint {
                importer.patches_fingerprint = next_fingerprint;
                lockfile_changed = true;
            }
            if importer.allow_unused_patches != next_allow_unused {
                importer.allow_unused_patches = next_allow_unused;
                lockfile_changed = true;
            }
        }
        if lockfile_changed {
            lf.write_to_file(&lockfile_path).map_err(|e| {
                LpmError::Lockfile(format!("deploy: failed to update lpm.lock: {e}"))
            })?;
            let lockb_path = lockfile_path.with_extension("lockb");
            if lockb_path.exists() {
                let _ = std::fs::remove_file(&lockb_path);
            }
            post_lock_content = std::fs::read_to_string(&lockfile_path).map_err(|e| {
                LpmError::Io(std::io::Error::new(
                    e.kind(),
                    format!(
                        "deploy: failed to re-read updated lockfile {}: {e}",
                        lockfile_path.display()
                    ),
                ))
            })?;
        }
    }

    if remaining_patches.is_empty() {
        let _ = lpm_cli_install::patch_state::delete_state(output_dir);
    } else if let Some(mut state) = lpm_cli_install::patch_state::read_state(output_dir) {
        if !rewritten_range_selectors.is_empty() {
            for hit in &mut state.applied {
                if rewritten_range_selectors.contains(hit.raw_key.as_str()) {
                    let exact = format!("{}@{}", hit.name, hit.version);
                    if remaining_patches.contains_key(&exact) {
                        hit.raw_key = exact;
                    } else {
                        let pinned = format!("{}@={}", hit.name, hit.version);
                        if remaining_patches.contains_key(&pinned) {
                            hit.raw_key = pinned;
                        }
                    }
                }
            }
        }
        state
            .applied
            .retain(|hit| remaining_patches.contains_key(hit.raw_key.as_str()));
        if state.applied.is_empty() {
            let _ = lpm_cli_install::patch_state::delete_state(output_dir);
        } else {
            let _ = lpm_cli_install::patch_state::write_state(output_dir, &state);
        }
    }

    // Refresh `.lpm/install-hash` in place so `LPM_VERIFY_DEPS_BEFORE_RUN=error`
    // succeeds immediately in the deployed output; fall back to removing a stale
    // hash only if no matching install-hash was present.
    let refreshed =
        lpm_cli_install::install_state::refresh_install_hash_after_manifest_and_lockfile_sync(
            output_dir,
            &lockfile_path,
            &pre_pkg_content,
            &pre_lock_content,
            &post_pkg_content,
            &post_lock_content,
        )
        .unwrap_or(false);
    if !refreshed {
        let install_hash = output_dir.join(".lpm").join("install-hash");
        if install_hash.is_file() {
            let _ = std::fs::remove_file(&install_hash);
        }
    }

    let normalized_member_files: HashSet<String> = member_copied_files
        .iter()
        .map(|p| normalize_rel_patch_path(p))
        .collect();
    for patch in &patch_plan.patches {
        if !unused_selectors.contains(&patch.selector) {
            continue;
        }
        let dest_norm = normalize_rel_patch_path(&patch.dest_rel_path);
        if remaining_patch_paths.contains(&dest_norm)
            || normalized_member_files.contains(&dest_norm)
        {
            continue;
        }
        let dest_path = output_dir.join(&dest_norm);
        if dest_path.is_file() {
            let _ = std::fs::remove_file(&dest_path);
        }
    }

    Ok(())
}

fn allocate_unique_patch_dest(
    preferred: &str,
    idx: usize,
    sha256: &str,
    used_dest_paths: &mut HashMap<String, String>,
    collides_with_member_file: &impl Fn(&str) -> bool,
) -> String {
    let file_name = Path::new(preferred).file_name().map_or_else(
        || format!("patch-{idx}.patch"),
        |n| n.to_string_lossy().into_owned(),
    );
    let mut counter = 0usize;
    loop {
        let candidate = format!("patches/deploy-{counter}-{file_name}");
        if collides_with_member_file(&candidate) {
            counter += 1;
            continue;
        }
        match used_dest_paths.get(&candidate) {
            None => {
                used_dest_paths.insert(candidate.clone(), sha256.to_string());
                return candidate;
            }
            Some(existing_sha) if existing_sha == sha256 => return candidate,
            Some(_) => counter += 1,
        }
    }
}

/// Write active patch files into `<output_dir>/patches/` and update
/// `<output_dir>/package.json`'s `lpm.patchedDependencies`.
pub(in crate::commands::deploy) fn write_deploy_patches_to_output(
    plan: &DeployPatchPlan,
    output_dir: &Path,
) -> Result<(), LpmError> {
    let mut dir_builder = std::fs::DirBuilder::new();
    dir_builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        dir_builder.mode(0o755);
    }

    for patch in &plan.patches {
        let dest_path = output_dir.join(&patch.dest_rel_path);
        if let Some(parent) = dest_path.parent() {
            dir_builder.create(parent).map_err(|e| {
                LpmError::Io(std::io::Error::new(
                    e.kind(),
                    format!("deploy: failed to create patch directory {parent:?}: {e}"),
                ))
            })?;
        }
        lpm_common::write_file_atomic_with_options(
            &dest_path,
            &patch.bytes,
            lpm_common::AtomicWriteOptions::new().unix_mode(0o644),
        )
        .map_err(|e| {
            LpmError::Io(std::io::Error::new(
                e.kind(),
                format!("deploy: failed to write patch file {dest_path:?}: {e}"),
            ))
        })?;
    }

    let manifest_path = output_dir.join("package.json");
    let mut doc = read_manifest_value(&manifest_path)?;
    let Some(root_obj) = doc.as_object_mut() else {
        return Ok(());
    };

    if plan.patches.is_empty() {
        let mut changed = false;
        if let Some(lpm_obj) = root_obj.get_mut("lpm").and_then(|v| v.as_object_mut()) {
            if lpm_obj.remove("patchedDependencies").is_some() {
                changed = true;
            }
            if lpm_obj.is_empty() {
                root_obj.remove("lpm");
            }
        }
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
        return Ok(());
    }

    let mut patch_map = serde_json::Map::new();
    for patch in &plan.patches {
        let mut entry = serde_json::Map::new();
        entry.insert(
            "path".to_string(),
            serde_json::Value::String(patch.dest_rel_path.clone()),
        );
        if let Some(integrity) = &patch.original_integrity {
            entry.insert(
                "originalIntegrity".to_string(),
                serde_json::Value::String(integrity.clone()),
            );
        }
        patch_map.insert(patch.selector.clone(), serde_json::Value::Object(entry));
    }
    let lpm_entry = root_obj
        .entry("lpm".to_string())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    if let Some(lpm_obj) = lpm_entry.as_object_mut() {
        lpm_obj.insert(
            "patchedDependencies".to_string(),
            serde_json::Value::Object(patch_map),
        );
    }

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

    Ok(())
}

fn parse_trusted_dependency_key(key: &str) -> (&str, Option<&str>) {
    let coord = key.split_once('#').map_or(key, |(c, _)| c);
    let after_scope = coord
        .strip_prefix('@')
        .and_then(|rest| rest.find('/').map(|idx| idx + 2))
        .unwrap_or(0);
    if let Some(at_rel) = coord[after_scope..].find('@') {
        let at = after_scope + at_rel;
        let name = &coord[..at];
        let version = &coord[at + 1..];
        if !name.is_empty() && !version.is_empty() {
            return (name, Some(version));
        }
    }
    (coord, None)
}

fn trusted_dependency_key_is_deployed(
    key: &str,
    deployed_packages: Option<&HashSet<(String, String)>>,
    stripped_only_dep_names: &HashSet<String>,
) -> bool {
    let (name, version) = parse_trusted_dependency_key(key);
    match deployed_packages {
        Some(deployed) => match version {
            Some(ver) if lpm_semver::Version::parse(ver).is_ok() => {
                deployed.contains(&(name.to_string(), ver.to_string()))
            }
            _ => deployed.iter().any(|(pkg_name, _)| pkg_name == name),
        },
        None => !stripped_only_dep_names.contains(name),
    }
}

/// Remove `lpm.trustedDependencies` entries from `<output_dir>/package.json`
/// that belong only to packages omitted from this deploy (such as devDependencies
/// in a production deploy).
pub(in crate::commands::deploy) fn prune_omitted_trusted_dependencies_in_output(
    output_dir: &Path,
    deployed_packages: Option<&HashSet<(String, String)>>,
    stripped_only_dep_names: &HashSet<String>,
) -> Result<TrustedDependenciesPruneResult, LpmError> {
    let manifest_path = output_dir.join("package.json");
    let mut doc = read_manifest_value(&manifest_path)?;
    let Some(root_obj) = doc.as_object_mut() else {
        return Ok(TrustedDependenciesPruneResult::default());
    };
    let Some(lpm_obj) = root_obj.get_mut("lpm").and_then(|v| v.as_object_mut()) else {
        return Ok(TrustedDependenciesPruneResult::default());
    };
    let Some(trusted_val) = lpm_obj.get_mut("trustedDependencies") else {
        return Ok(TrustedDependenciesPruneResult::default());
    };

    let mut has_entries_after = false;
    let mut changed = false;

    match trusted_val {
        serde_json::Value::Array(items) => {
            let before_len = items.len();
            items.retain(|item| {
                item.as_str().is_none_or(|key| {
                    trusted_dependency_key_is_deployed(
                        key,
                        deployed_packages,
                        stripped_only_dep_names,
                    )
                })
            });
            changed = items.len() != before_len;
            has_entries_after = !items.is_empty();
        }
        serde_json::Value::Object(map) => {
            let before_len = map.len();
            map.retain(|key, _| {
                trusted_dependency_key_is_deployed(key, deployed_packages, stripped_only_dep_names)
            });
            changed = map.len() != before_len;
            has_entries_after = !map.is_empty();
        }
        _ => {}
    }

    let pruned_trusted = if has_entries_after {
        serde_json::from_value::<lpm_workspace::TrustedDependencies>(trusted_val.clone())
            .unwrap_or_else(|_| lpm_workspace::TrustedDependencies::Legacy(Vec::new()))
    } else {
        lpm_workspace::TrustedDependencies::Legacy(Vec::new())
    };

    if changed {
        if !has_entries_after {
            lpm_obj.remove("trustedDependencies");
            if lpm_obj.is_empty() {
                root_obj.remove("lpm");
            }
        }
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

    Ok(TrustedDependenciesPruneResult {
        changed,
        pruned_trusted,
    })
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

    #[test]
    fn preflight_deploy_patches_rewrites_identical_overlapping_ranges_across_versions() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let app_dir = root.join("packages/app");
        let prov_dir = root.join("packages/prov");
        std::fs::create_dir_all(app_dir.join("patches")).unwrap();
        std::fs::create_dir_all(prov_dir.join("patches")).unwrap();
        std::fs::create_dir_all(root.join("patches")).unwrap();

        let patch_bytes = "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-old\n+new\n";
        std::fs::write(app_dir.join("patches/same.patch"), patch_bytes).unwrap();
        std::fs::write(prov_dir.join("patches/same.patch"), patch_bytes).unwrap();
        std::fs::write(
            root.join("patches/unversioned.patch"),
            "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-old\n+root-unversioned\n",
        )
        .unwrap();

        std::fs::write(
            root.join("package.json"),
            r#"{
                "name": "root",
                "private": true,
                "workspaces": ["packages/*"],
                "lpm": {
                    "patchedDependencies": {
                        "multi-lib": { "path": "patches/unversioned.patch" }
                    }
                }
            }"#,
        )
        .unwrap();
        std::fs::write(
            app_dir.join("package.json"),
            r#"{
                "name": "app",
                "version": "1.0.0",
                "dependencies": {
                    "multi-v1": "npm:multi-lib@1.0.0",
                    "multi-v15": "npm:multi-lib@1.5.0",
                    "prov": "workspace:*"
                },
                "lpm": {
                    "patchedDependencies": {
                        "multi-lib@^1.0.0": { "path": "patches/same.patch" }
                    }
                }
            }"#,
        )
        .unwrap();
        std::fs::write(
            prov_dir.join("package.json"),
            r#"{
                "name": "prov",
                "version": "1.0.0",
                "dependencies": {
                    "multi-v2": "npm:multi-lib@2.0.0"
                },
                "lpm": {
                    "patchedDependencies": {
                        "multi-lib@>=1.2.0 <3.0.0": { "path": "patches/same.patch" }
                    }
                }
            }"#,
        )
        .unwrap();

        let mut lockfile = lpm_lockfile::Lockfile::new();
        let registry_source = format!("registry+{}", lpm_common::NPM_REGISTRY_URL);
        for (alias, ver, fill) in [
            ("multi-v1", "1.0.0", "A"),
            ("multi-v15", "1.5.0", "B"),
            ("multi-v2", "2.0.0", "C"),
        ] {
            let sri = format!("sha512-{}A==", fill.repeat(85));
            let id =
                lpm_common::PackageInstanceId::derive("multi-lib", ver, &registry_source, alias);
            lockfile.add_package(lpm_lockfile::LockedPackage {
                instance_id: Some(id),
                name: "multi-lib".to_string(),
                version: ver.to_string(),
                source: Some(registry_source.clone()),
                tarball: Some(format!(
                    "{}/multi-lib/-/multi-lib-{ver}.tgz",
                    lpm_common::NPM_REGISTRY_URL
                )),
                integrity: Some(sri),
                ..Default::default()
            });
            lockfile.root_resolutions.insert(
                alias.to_string(),
                lpm_lockfile::LockedRootResolution {
                    instance_id: Some(id),
                    package: "multi-lib".to_string(),
                    version: ver.to_string(),
                    source: Some(registry_source.clone()),
                },
            );
        }
        lockfile
            .write_all(&root.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let workspace = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        let plan = preflight_deploy_patches(
            &workspace,
            &app_dir,
            std::slice::from_ref(&prov_dir),
            &HashSet::new(),
            super::super::DependencyMode::Production,
            false,
            None,
        )
        .expect("identical partially overlapping ranges must rewrite cleanly to exact selectors");
        let selectors: HashSet<&str> = plan.patches.iter().map(|p| p.selector.as_str()).collect();
        assert_eq!(
            selectors,
            HashSet::from(["multi-lib@1.0.0", "multi-lib@1.5.0", "multi-lib@2.0.0"]),
            "overlapping identical ranges must be rewritten to exact selectors and ignore lower-precedence unversioned patch"
        );
    }

    #[test]
    fn preflight_deploy_patches_rewrites_identical_overlapping_ranges_with_union_lockfile_integrity()
     {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let app_dir = root.join("packages/app");
        let prov_dir = root.join("packages/prov");
        std::fs::create_dir_all(app_dir.join("patches")).unwrap();
        std::fs::create_dir_all(prov_dir.join("patches")).unwrap();

        let patch_bytes = "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-old\n+new\n";
        std::fs::write(app_dir.join("patches/same.patch"), patch_bytes).unwrap();
        std::fs::write(prov_dir.join("patches/same.patch"), patch_bytes).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            app_dir.join("package.json"),
            r#"{
                "name": "app",
                "version": "1.0.0",
                "dependencies": {
                    "multi-v1": "npm:multi-lib@1.0.0",
                    "multi-v15": "npm:multi-lib@1.5.0",
                    "prov": "workspace:*"
                },
                "lpm": {
                    "patchedDependencies": {
                        "multi-lib@^1.0.0": { "path": "patches/same.patch" }
                    }
                }
            }"#,
        )
        .unwrap();
        std::fs::write(
            prov_dir.join("package.json"),
            r#"{
                "name": "prov",
                "version": "1.0.0",
                "dependencies": {
                    "multi-v2": "npm:multi-lib@2.0.0"
                },
                "lpm": {
                    "patchedDependencies": {
                        "multi-lib@>=1.2.0 <3.0.0": { "path": "patches/same.patch" }
                    }
                }
            }"#,
        )
        .unwrap();

        let registry_source = format!("registry+{}", lpm_common::NPM_REGISTRY_URL);
        let sri_v1 = format!("sha512-{}A==", "A".repeat(85));
        let sri_v15 = format!("sha512-{}A==", "B".repeat(85));
        let sri_v2 = format!("sha512-{}A==", "C".repeat(85));

        let build_member_lock = |entries: &[(&str, &str, &str)]| {
            let mut lf = lpm_lockfile::Lockfile::new();
            let mut deps = std::collections::BTreeMap::new();
            for &(alias, ver, sri) in entries {
                let id = lpm_common::PackageInstanceId::derive(
                    "multi-lib",
                    ver,
                    &registry_source,
                    alias,
                );
                lf.add_package(lpm_lockfile::LockedPackage {
                    instance_id: Some(id),
                    name: "multi-lib".to_string(),
                    version: ver.to_string(),
                    source: Some(registry_source.clone()),
                    tarball: Some(format!(
                        "{}/multi-lib/-/multi-lib-{ver}.tgz",
                        lpm_common::NPM_REGISTRY_URL
                    )),
                    integrity: Some(sri.to_string()),
                    ..Default::default()
                });
                lf.root_resolutions.insert(
                    alias.to_string(),
                    lpm_lockfile::LockedRootResolution {
                        instance_id: Some(id),
                        package: "multi-lib".to_string(),
                        version: ver.to_string(),
                        source: Some(registry_source.clone()),
                    },
                );
                deps.insert(alias.to_string(), format!("npm:multi-lib@{ver}"));
            }
            lf.importers.insert(
                ".".to_string(),
                lpm_lockfile::ImporterSnapshot {
                    dependencies: deps,
                    ..Default::default()
                },
            );
            lf
        };

        let app_lock = build_member_lock(&[
            ("multi-v1", "1.0.0", &sri_v1),
            ("multi-v15", "1.5.0", &sri_v15),
        ]);
        let prov_lock = build_member_lock(&[("multi-v2", "2.0.0", &sri_v2)]);
        let mut union = lpm_lockfile::Lockfile::new();
        union.absorb_importer("packages/app", app_lock).unwrap();
        union.absorb_importer("packages/prov", prov_lock).unwrap();
        assert!(
            union.packages.is_empty() && !union.workspace_packages.is_empty(),
            "test fixture must be a workspace union lockfile"
        );
        union
            .write_all(&root.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let workspace = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        let plan = preflight_deploy_patches(
            &workspace,
            &app_dir,
            std::slice::from_ref(&prov_dir),
            &HashSet::new(),
            super::super::DependencyMode::Production,
            false,
            None,
        )
        .expect("workspace union lockfile must rewrite overlapping identical ranges to exact pins");

        let by_selector: HashMap<&str, Option<&str>> = plan
            .patches
            .iter()
            .map(|p| (p.selector.as_str(), p.original_integrity.as_deref()))
            .collect();
        assert_eq!(
            by_selector.get("multi-lib@1.0.0"),
            Some(&Some(sri_v1.as_str())),
            "union lockfile must populate exact originalIntegrity for 1.0.0: {by_selector:?}"
        );
        assert_eq!(
            by_selector.get("multi-lib@1.5.0"),
            Some(&Some(sri_v15.as_str())),
            "union lockfile must populate exact originalIntegrity for 1.5.0: {by_selector:?}"
        );
        assert_eq!(
            by_selector.get("multi-lib@2.0.0"),
            Some(&Some(sri_v2.as_str())),
            "union lockfile must populate exact originalIntegrity for 2.0.0: {by_selector:?}"
        );
    }

    #[test]
    fn prune_speculative_patches_errors_on_corrupt_output_lockfile_without_deleting_patches() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path();
        std::fs::create_dir_all(out.join("patches")).unwrap();
        std::fs::write(out.join("patches/keep.patch"), "diff\n").unwrap();
        std::fs::write(
            out.join("package.json"),
            r#"{
                "name": "app",
                "version": "1.0.0",
                "lpm": {
                    "patchedDependencies": {
                        "leaf@1.0.0": { "path": "patches/keep.patch" }
                    }
                }
            }"#,
        )
        .unwrap();
        std::fs::write(
            out.join(lpm_lockfile::LOCKFILE_NAME),
            "not valid toml [[[\n",
        )
        .unwrap();

        let plan = DeployPatchPlan {
            patches: vec![PlannedDeployPatch {
                selector: "leaf@1.0.0".to_string(),
                owner_label: "workspace root".to_string(),
                owner_dir: out.to_path_buf(),
                source_rel_path: "patches/keep.patch".to_string(),
                dest_rel_path: "patches/keep.patch".to_string(),
                bytes: b"diff\n".to_vec(),
                sha256: "abc".to_string(),
                original_integrity: None,
            }],
            deployed_packages: None,
            stripped_only_dep_names: HashSet::new(),
            source_lockfile: None,
            speculative_selectors: HashSet::from(["leaf@1.0.0".to_string()]),
            non_root_conflict_candidates: Vec::new(),
        };

        let err =
            prune_unused_speculative_root_patches_after_deploy_install(out, &plan, &HashSet::new())
                .expect_err(
                    "corrupt output lockfile must fail instead of silently pruning patches",
                );
        assert!(matches!(err, LpmError::Lockfile(_)), "{err:?}");
        assert!(
            out.join("patches/keep.patch").is_file(),
            "patch file must not be deleted when output lockfile is unreadable"
        );
    }
}
