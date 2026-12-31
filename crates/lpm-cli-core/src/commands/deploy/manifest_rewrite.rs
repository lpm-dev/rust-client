use lpm_common::LpmError;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use super::copy::{CopyStats, MemberSelection, select_member_source, write_member_source};
use super::paths::normalize_relative_path;
use super::secret_scan::DeploySecretScan;
use super::{DEPLOY_WORKSPACE_DIR, DependencyMode, ManifestSelectionStats};

/// The dependency sections in `package.json` that may contain `workspace:*`
/// references. Iterated by deploy manifest rewrite helpers to make the deploy
/// output self-contained.
const REWRITE_DEP_SECTIONS: &[&str] = &[
    "dependencies",
    "devDependencies",
    "peerDependencies",
    "optionalDependencies",
];

#[cfg(test)]
/// Rewrite `workspace:*` references in the deploy output's `package.json`
/// to concrete versions, using the **source workspace** as the version
/// source. The deploy output dir has no parent workspace, so without this
/// rewrite the install pipeline at the output dir would fail to resolve
/// `workspace:*` deps.
///
/// Iterates `dependencies`, `devDependencies`, `peerDependencies`, and
/// `optionalDependencies`. Even though LPM's install pipeline only resolves
/// `dependencies` (covered by deploy tests), the deploy
/// output should be a clean, lookup-able package.json — so we rewrite all
/// four sections defensively.
///
/// **Read-only on the source side**: this function never modifies any file
/// outside `output_dir`. The source workspace manifests are untouched.
///
/// Returns the total number of `workspace:*` references rewritten across
/// all sections.
pub(in crate::commands::deploy) fn rewrite_workspace_protocol_in_deploy_manifest(
    output_dir: &Path,
    source_cwd: &Path,
) -> Result<usize, LpmError> {
    // Discover the source workspace from the original cwd. The deploy
    // output dir is intentionally outside the workspace tree (enforced
    // at target resolution), so we can't discover from there.
    let workspace = lpm_workspace::discover_workspace(source_cwd)
        .map_err(|e| LpmError::Workspace(format!("workspace discovery failed: {e}")))?
        .ok_or_else(|| {
            LpmError::Workspace(
                "deploy: source must be inside a workspace (no workspace found)".into(),
            )
        })?;

    let manifest_path = output_dir.join("package.json");
    let content =
        lpm_common::read_text_file_capped(&manifest_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            .map_err(|e| {
            LpmError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to read deploy manifest at {manifest_path:?}: {e}"),
            ))
        })?;

    let mut doc: serde_json::Value =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&content))?;

    let mut total_rewritten = 0;

    for section in REWRITE_DEP_SECTIONS {
        let Some(section_obj) = doc.get_mut(*section).and_then(|v| v.as_object_mut()) else {
            continue;
        };

        // Snapshot the section as a HashMap for the resolver. The resolver
        // mutates the HashMap in place; we then write the rewritten values
        // back into the original Map preserving key order.
        let mut temp_deps: HashMap<String, String> = section_obj
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
            .collect();

        let resolved = lpm_workspace::resolve_workspace_protocol(&mut temp_deps, &workspace)
            .map_err(|e| LpmError::Workspace(format!("deploy: workspace protocol error: {e}")))?;

        // Apply each rewrite back into the section_obj, preserving the
        // original key order.
        for (name, _original_protocol, _resolved_version) in &resolved {
            if let Some(new_value) = temp_deps.get(name) {
                section_obj.insert(name.clone(), serde_json::Value::String(new_value.clone()));
            }
        }

        total_rewritten += resolved.len();
    }

    // Only write the manifest back if at least one rewrite happened.
    // Otherwise leave the source-copied bytes as-is (preserves any quirks
    // in the source formatting).
    //
    // A fresh file at the path, never a write through it: the source
    // workspace stays as it is even if the output's `package.json` were a
    // link to it, which `write_member_source`'s copies never make.
    if total_rewritten > 0 {
        let updated = serde_json::to_string_pretty(&doc)
            .map_err(|e| LpmError::Internal(format!("failed to serialize deploy manifest: {e}")))?;
        let _ = std::fs::remove_file(&manifest_path);
        std::fs::write(&manifest_path, format!("{updated}\n")).map_err(|e| {
            LpmError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to write deploy manifest: {e}"),
            ))
        })?;
    }

    Ok(total_rewritten)
}

#[cfg(test)]
/// Strip `devDependencies` from the deploy output's `package.json`.
///
/// Deploy produces a **production closure**. After `lpm install`
/// resolves both `dependencies` and `devDependencies` (matching pnpm / npm
/// semantics), so if we left `devDependencies` in the copied manifest the
/// install pipeline inside the output dir would drag dev-only packages
/// (vitest, tsup, eslint, etc.) into the deploy closure. That would bloat
/// Docker images and re-open the class of bugs this command exists to
/// prevent.
///
/// The function is a no-op when the section is absent, a no-op when the
/// section exists but is empty, and otherwise removes the key entirely.
/// Returns the number of devDependency entries that were stripped so the
/// caller can surface it in the deploy summary.
///
/// The manifest is written as a fresh file at its path, never through it,
/// as [`rewrite_workspace_protocol_in_deploy_manifest`] writes it.
pub(in crate::commands::deploy) fn strip_dev_dependencies_from_deploy_manifest(
    output_dir: &Path,
) -> Result<usize, LpmError> {
    let manifest_path = output_dir.join("package.json");
    let content =
        lpm_common::read_text_file_capped(&manifest_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            .map_err(|e| {
            LpmError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to read deploy manifest at {manifest_path:?}: {e}"),
            ))
        })?;

    let mut doc: serde_json::Value =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&content))?;

    let stripped_count = doc
        .get("devDependencies")
        .and_then(|v| v.as_object())
        .map_or(0, |o| o.len());

    if stripped_count == 0 {
        // Key missing or empty object: nothing to do, nothing to write.
        // Leaving the bytes alone preserves source formatting and avoids an
        // unnecessary write.
        return Ok(0);
    }

    if let Some(obj) = doc.as_object_mut() {
        obj.remove("devDependencies");
    }

    let updated = serde_json::to_string_pretty(&doc)
        .map_err(|e| LpmError::Internal(format!("failed to serialize deploy manifest: {e}")))?;

    // A fresh file at the path, as above.
    let _ = std::fs::remove_file(&manifest_path);
    std::fs::write(&manifest_path, format!("{updated}\n")).map_err(|e| {
        LpmError::Io(std::io::Error::new(
            e.kind(),
            format!("failed to write deploy manifest: {e}"),
        ))
    })?;

    Ok(stripped_count)
}

pub(in crate::commands::deploy) fn read_manifest_value(
    manifest_path: &Path,
) -> Result<serde_json::Value, LpmError> {
    let content =
        lpm_common::read_text_file_capped(manifest_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            .map_err(|e| {
                LpmError::Io(std::io::Error::new(
                    e.kind(),
                    format!("deploy: failed to read manifest at {manifest_path:?}: {e}"),
                ))
            })?;
    Ok(serde_json::from_str(lpm_common::strip_utf8_bom_str(
        &content,
    ))?)
}

fn write_manifest_value(manifest_path: &Path, doc: &serde_json::Value) -> Result<(), LpmError> {
    let updated = serde_json::to_string_pretty(doc)
        .map_err(|e| LpmError::Internal(format!("deploy: failed to serialize manifest: {e}")))?;
    let _ = std::fs::remove_file(manifest_path);
    std::fs::write(manifest_path, format!("{updated}\n")).map_err(|e| {
        LpmError::Io(std::io::Error::new(
            e.kind(),
            format!("deploy: failed to write manifest: {e}"),
        ))
    })
}

fn section_len(doc: &serde_json::Value, section: &str) -> usize {
    doc.get(section)
        .and_then(|value| value.as_object())
        .map_or(0, |object| object.len())
}

fn remove_manifest_section(doc: &mut serde_json::Value, section: &str) -> usize {
    let count = section_len(doc, section);
    if count > 0
        && let Some(object) = doc.as_object_mut()
    {
        object.remove(section);
    }
    count
}

#[cfg(test)]
pub(in crate::commands::deploy) fn apply_dependency_selection_to_manifest_path(
    manifest_path: &Path,
    mode: DependencyMode,
    no_optional: bool,
) -> Result<ManifestSelectionStats, LpmError> {
    apply_dependency_selection_to_manifest_path_in_workspace(manifest_path, mode, no_optional, None)
}

fn apply_dependency_selection_to_manifest_path_in_workspace(
    manifest_path: &Path,
    mode: DependencyMode,
    no_optional: bool,
    self_check: Option<(
        &HashMap<PathBuf, WorkspaceNode>,
        &lpm_workspace::WorkspaceTargetIndex<'_>,
        &Path,
        WorkspaceNode,
    )>,
) -> Result<ManifestSelectionStats, LpmError> {
    let mut doc = read_manifest_value(manifest_path)?;
    let mut stats = ManifestSelectionStats::default();

    let optional_names: Vec<String> = doc
        .get("optionalDependencies")
        .and_then(|value| value.as_object())
        .map(|deps| deps.keys().cloned().collect())
        .unwrap_or_default();
    for (section, count) in [
        ("dependencies", &mut stats.production_dependencies_stripped),
        ("devDependencies", &mut stats.dev_dependencies_stripped),
    ] {
        if let Some(deps) = doc.get_mut(section).and_then(|value| value.as_object_mut()) {
            for name in &optional_names {
                *count += usize::from(deps.remove(name).is_some());
            }
        }
    }

    match mode {
        DependencyMode::Production => {
            stats.dev_dependencies_stripped += remove_manifest_section(&mut doc, "devDependencies");
        }
        DependencyMode::Development => {
            stats.production_dependencies_stripped +=
                remove_manifest_section(&mut doc, "dependencies");
            stats.optional_dependencies_stripped =
                remove_manifest_section(&mut doc, "optionalDependencies");
        }
    }

    if no_optional && matches!(mode, DependencyMode::Production) {
        stats.optional_dependencies_stripped =
            remove_manifest_section(&mut doc, "optionalDependencies");
    }

    let owner_name = doc
        .get("name")
        .and_then(|value| value.as_str())
        .map(str::to_owned);
    if let Some((canonical_nodes, target_index, source_dir, source_node)) = self_check {
        let owner_label = owner_name
            .clone()
            .unwrap_or_else(|| source_dir.display().to_string());
        for section in ["dependencies", "optionalDependencies", "peerDependencies"] {
            if let Some(deps) = doc.get(section).and_then(|value| value.as_object()) {
                for (dep_name, value) in deps {
                    let Some(spec) = value.as_str() else {
                        continue;
                    };
                    if !spec.trim().starts_with("workspace:") {
                        continue;
                    }
                    let target = resolve_deploy_workspace_target(
                        canonical_nodes,
                        target_index,
                        source_dir,
                        dep_name,
                        spec,
                    );
                    let target_node = match target {
                        lpm_workspace::WorkspaceDependencyTarget::Member(idx) => {
                            Some(WorkspaceNode::Member(idx))
                        }
                        lpm_workspace::WorkspaceDependencyTarget::Root => Some(WorkspaceNode::Root),
                        _ => None,
                    };
                    if target_node == Some(source_node) {
                        return Err(LpmError::Workspace(format!(
                            "workspace member `{owner_label}` depends on itself via {section}.{dep_name} = `{spec}`"
                        )));
                    }
                }
            }
        }
        if let Some(deps) = doc
            .get_mut("devDependencies")
            .and_then(|value| value.as_object_mut())
        {
            let self_dev_keys: Vec<String> = deps
                .iter()
                .filter_map(|(dep_name, value)| {
                    let spec = value.as_str()?;
                    if !spec.trim().starts_with("workspace:") {
                        return None;
                    }
                    let target = resolve_deploy_workspace_target(
                        canonical_nodes,
                        target_index,
                        source_dir,
                        dep_name,
                        spec,
                    );
                    let target_node = match target {
                        lpm_workspace::WorkspaceDependencyTarget::Member(idx) => {
                            Some(WorkspaceNode::Member(idx))
                        }
                        lpm_workspace::WorkspaceDependencyTarget::Root => Some(WorkspaceNode::Root),
                        _ => None,
                    };
                    (target_node == Some(source_node)).then(|| dep_name.clone())
                })
                .collect();
            for dep_name in self_dev_keys {
                if deps.remove(&dep_name).is_some() {
                    stats.dev_dependencies_stripped += 1;
                }
            }
        }
    } else if let Some(name) = owner_name {
        for section in ["dependencies", "optionalDependencies", "peerDependencies"] {
            if let Some(spec) = doc
                .get(section)
                .and_then(|deps| deps.get(&name))
                .and_then(|value| value.as_str())
                && spec.starts_with("workspace:")
            {
                return Err(LpmError::Workspace(format!(
                    "workspace member `{name}` depends on itself via {section}.{name} = `{spec}`"
                )));
            }
        }
        if let Some(deps) = doc
            .get_mut("devDependencies")
            .and_then(|value| value.as_object_mut())
            && deps
                .get(&name)
                .and_then(|value| value.as_str())
                .is_some_and(|spec| spec.starts_with("workspace:"))
        {
            deps.remove(&name);
            stats.dev_dependencies_stripped += 1;
        }
    }

    let publish_config_projected =
        crate::commands::manifest_projection::apply_publish_config_projection(&mut doc, "deploy")?;

    if publish_config_projected
        || stats.dev_dependencies_stripped > 0
        || stats.production_dependencies_stripped > 0
        || stats.optional_dependencies_stripped > 0
    {
        write_manifest_value(manifest_path, &doc)?;
    }

    Ok(stats)
}

#[cfg(test)]
pub(in crate::commands::deploy) fn apply_dependency_selection_to_deploy_manifest(
    output_dir: &Path,
    mode: DependencyMode,
    no_optional: bool,
) -> Result<ManifestSelectionStats, LpmError> {
    apply_dependency_selection_to_manifest_path(&output_dir.join("package.json"), mode, no_optional)
}

pub(in crate::commands::deploy) fn apply_dependency_selection_to_deploy_manifest_in_closure(
    output_dir: &Path,
    closure: &WorkspaceClosure,
    mode: DependencyMode,
    no_optional: bool,
) -> Result<ManifestSelectionStats, LpmError> {
    let target_index = lpm_workspace::WorkspaceTargetIndex::new(&closure.workspace);
    let (_, root_source_dir, _) = workspace_node_info(&closure.workspace, closure.root_node);
    apply_dependency_selection_to_manifest_path_in_workspace(
        &output_dir.join("package.json"),
        mode,
        no_optional,
        Some((
            &closure.canonical_nodes,
            &target_index,
            root_source_dir,
            closure.root_node,
        )),
    )
}

pub(in crate::commands::deploy) fn preserve_deploy_resolution_mode_in_manifest(
    output_dir: &Path,
    resolution_mode: lpm_resolver::ResolutionMode,
) -> Result<(), LpmError> {
    let manifest_path = output_dir.join("package.json");
    let mut doc = read_manifest_value(&manifest_path)?;
    let Some(root) = doc.as_object_mut() else {
        return Ok(());
    };
    let existing_mode = root
        .get("lpm")
        .and_then(|lpm| lpm.get(crate::resolution_mode_config::RESOLUTION_MODE_JSON_KEY))
        .and_then(serde_json::Value::as_str);
    if resolution_mode == lpm_resolver::ResolutionMode::Highest {
        if existing_mode.is_none() || existing_mode == Some(resolution_mode.as_str()) {
            return Ok(());
        }
    } else if existing_mode == Some(resolution_mode.as_str()) {
        return Ok(());
    }
    let lpm_entry = root
        .entry("lpm".to_string())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    let Some(lpm_obj) = lpm_entry.as_object_mut() else {
        return Ok(());
    };
    lpm_obj.insert(
        crate::resolution_mode_config::RESOLUTION_MODE_JSON_KEY.to_string(),
        serde_json::Value::String(resolution_mode.as_str().to_string()),
    );
    write_manifest_value(&manifest_path, &doc)
}

/// Preserve workspace-root `lpm.autoInstallPeers` into a deployed standalone
/// `package.json` when the member manifest does not explicitly set it, so
/// `lpm deploy`'s pruned lockfile and standalone install match workspace
/// peer-resolution policy.
pub(in crate::commands::deploy) fn preserve_deploy_auto_install_peers_in_manifest(
    output_dir: &Path,
    workspace_auto_install_peers: Option<bool>,
) -> Result<(), LpmError> {
    let Some(inherited) = workspace_auto_install_peers else {
        return Ok(());
    };
    let manifest_path = output_dir.join("package.json");
    let mut doc = read_manifest_value(&manifest_path)?;
    let Some(root) = doc.as_object_mut() else {
        return Ok(());
    };
    let existing = root
        .get("lpm")
        .and_then(|lpm| lpm.get("autoInstallPeers"))
        .and_then(serde_json::Value::as_bool);
    if existing.is_some() {
        return Ok(());
    }
    let lpm_entry = root
        .entry("lpm".to_string())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    let Some(lpm_obj) = lpm_entry.as_object_mut() else {
        return Ok(());
    };
    lpm_obj.insert(
        "autoInstallPeers".to_string(),
        serde_json::Value::Bool(inherited),
    );
    write_manifest_value(&manifest_path, &doc)
}

fn workspace_dependencies_for_package(
    pkg: &lpm_workspace::PackageJson,
    mode: DependencyMode,
    no_optional: bool,
    catalogs: &HashMap<String, HashMap<String, String>>,
) -> Result<Vec<(&'static str, String, String)>, LpmError> {
    let mut entries: Vec<(&'static str, String, String)> = Vec::new();
    match mode {
        DependencyMode::Production => {
            let mut deps = pkg.dependencies.clone();
            for name in pkg.optional_dependencies.keys() {
                deps.remove(name);
            }
            lpm_workspace::resolve_catalog_protocol(&mut deps, catalogs)
                .map_err(|error| LpmError::Workspace(error.to_string()))?;
            for (name, spec) in deps {
                if spec.trim().starts_with("workspace:") {
                    entries.push(("dependencies", name, spec));
                }
            }
            if !no_optional {
                let mut optional = pkg.optional_dependencies.clone();
                lpm_workspace::resolve_catalog_protocol(&mut optional, catalogs)
                    .map_err(|error| LpmError::Workspace(error.to_string()))?;
                for (name, spec) in optional {
                    if spec.trim().starts_with("workspace:") {
                        entries.push(("optionalDependencies", name, spec));
                    }
                }
            }
        }
        DependencyMode::Development => {
            let mut dev = pkg.dev_dependencies.clone();
            for name in pkg.optional_dependencies.keys() {
                dev.remove(name);
            }
            lpm_workspace::resolve_catalog_protocol(&mut dev, catalogs)
                .map_err(|error| LpmError::Workspace(error.to_string()))?;
            for (name, spec) in dev {
                if spec.trim().starts_with("workspace:") {
                    entries.push(("devDependencies", name, spec));
                }
            }
        }
    }
    let mut peers = pkg.peer_dependencies.clone();
    lpm_workspace::resolve_catalog_protocol(&mut peers, catalogs)
        .map_err(|error| LpmError::Workspace(error.to_string()))?;
    for (name, spec) in peers {
        if spec.trim().starts_with("workspace:") {
            entries.push(("peerDependencies", name, spec));
        }
    }
    Ok(entries)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(in crate::commands::deploy) enum WorkspaceNode {
    Root,
    Member(usize),
}

fn canonical_member_key(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| super::paths::lexical_normalize(path))
}

pub(in crate::commands::deploy) fn build_canonical_workspace_nodes(
    workspace: &lpm_workspace::Workspace,
) -> HashMap<PathBuf, WorkspaceNode> {
    let mut map = HashMap::with_capacity(workspace.members.len() + 1);
    map.insert(canonical_member_key(&workspace.root), WorkspaceNode::Root);
    for (idx, member) in workspace.members.iter().enumerate() {
        map.insert(
            canonical_member_key(&member.path),
            WorkspaceNode::Member(idx),
        );
    }
    map
}

/// Strictly resolve a `workspace:` dependency spec for deploy: relative
/// `workspace:` paths must match an exact workspace member root (or workspace
/// root), never a subdirectory nested inside a member.
pub(in crate::commands::deploy) fn resolve_deploy_workspace_target(
    canonical_nodes: &HashMap<PathBuf, WorkspaceNode>,
    target_index: &lpm_workspace::WorkspaceTargetIndex<'_>,
    from_dir: &Path,
    dep_key: &str,
    spec: &str,
) -> lpm_workspace::WorkspaceDependencyTarget {
    let trimmed = spec.trim();
    if let Some(rel) = lpm_workspace::workspace_relative_path(trimmed) {
        let target_path = if Path::new(rel).is_absolute() {
            PathBuf::from(rel)
        } else {
            from_dir.join(rel)
        };
        let target_key = canonical_member_key(&target_path);
        return match canonical_nodes.get(&target_key).copied() {
            Some(WorkspaceNode::Member(idx)) => {
                lpm_workspace::WorkspaceDependencyTarget::Member(idx)
            }
            Some(WorkspaceNode::Root) => lpm_workspace::WorkspaceDependencyTarget::Root,
            None => lpm_workspace::WorkspaceDependencyTarget::Missing,
        };
    }
    target_index.resolve(from_dir, dep_key, trimmed)
}

fn workspace_node_info(
    workspace: &lpm_workspace::Workspace,
    node: WorkspaceNode,
) -> (&lpm_workspace::PackageJson, &Path, String) {
    match node {
        WorkspaceNode::Root => {
            let label = workspace
                .root_package
                .name
                .clone()
                .unwrap_or_else(|| workspace.root.display().to_string());
            (&workspace.root_package, workspace.root.as_path(), label)
        }
        WorkspaceNode::Member(idx) => {
            let member = &workspace.members[idx];
            let label = member
                .package
                .name
                .clone()
                .unwrap_or_else(|| member.path.display().to_string());
            (&member.package, member.path.as_path(), label)
        }
    }
}

fn format_ambiguous_workspace_target_error(
    owner_label: &str,
    dependency: &str,
    spec: &str,
    target_name: &str,
    paths: &[PathBuf],
) -> LpmError {
    let folders = paths
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    LpmError::Workspace(format!(
        "deploy: {owner_label:?} dependency {dependency:?} (`{spec}`) is ambiguous — multiple workspace members share name {target_name:?}: {folders}. Use a relative `workspace:` path or give each member a unique name."
    ))
}

/// The workspace packages a deploy copies besides the member, each with its
/// destination and the files it copies from it, chosen before anything is
/// written.
pub(in crate::commands::deploy) struct WorkspaceClosure {
    workspace: lpm_workspace::Workspace,
    canonical_nodes: HashMap<PathBuf, WorkspaceNode>,
    root_node: WorkspaceNode,
    providers: Vec<(WorkspaceNode, PathBuf, MemberSelection)>,
    destination_by_node: HashMap<WorkspaceNode, PathBuf>,
}

impl WorkspaceClosure {
    pub(in crate::commands::deploy) fn workspace(&self) -> &lpm_workspace::Workspace {
        &self.workspace
    }

    pub(in crate::commands::deploy) fn provider_source_dirs(&self) -> Vec<PathBuf> {
        self.providers
            .iter()
            .map(|(_, _, selection)| selection.src_dir().to_path_buf())
            .collect()
    }

    pub(in crate::commands::deploy) fn warnings(&self) -> Vec<String> {
        self.providers
            .iter()
            .flat_map(|(_, _, selection)| selection.warnings().iter().cloned())
            .collect()
    }
}

/// The [`WorkspaceClosure`] `root_member_dir` needs in a deploy to
/// `output_dir`, writing nothing.
pub(in crate::commands::deploy) fn plan_workspace_dependency_closure(
    output_dir: &Path,
    source_cwd: &Path,
    root_member_dir: &Path,
    mode: DependencyMode,
    no_optional: bool,
    mut secrets: Option<&mut DeploySecretScan>,
) -> Result<WorkspaceClosure, LpmError> {
    let workspace = lpm_workspace::discover_workspace(source_cwd)
        .map_err(|e| LpmError::Workspace(format!("workspace discovery failed: {e}")))?
        .ok_or_else(|| {
            LpmError::Workspace(
                "deploy: source must be inside a workspace (no workspace found)".into(),
            )
        })?;

    let canonical_nodes = build_canonical_workspace_nodes(&workspace);
    let root_member_key = canonical_member_key(root_member_dir);
    let root_node = canonical_nodes
        .get(&root_member_key)
        .copied()
        .ok_or_else(|| {
            LpmError::Workspace(format!(
                "deploy: workspace member at {} was not found in workspace {}",
                root_member_dir.display(),
                workspace.root.display()
            ))
        })?;

    let target_index = lpm_workspace::WorkspaceTargetIndex::new(&workspace);
    let mut queue = VecDeque::from([(root_node, mode)]);
    let mut visited = HashSet::new();
    while let Some((node, selection)) = queue.pop_front() {
        if !visited.insert(node) {
            continue;
        }
        let (package, node_dir, node_label) = workspace_node_info(&workspace, node);
        for (section, dependency, spec) in workspace_dependencies_for_package(
            package,
            selection,
            no_optional,
            &workspace.root_package.catalogs,
        )? {
            let target_node = match resolve_deploy_workspace_target(
                &canonical_nodes,
                &target_index,
                node_dir,
                &dependency,
                &spec,
            ) {
                lpm_workspace::WorkspaceDependencyTarget::Member(idx) => WorkspaceNode::Member(idx),
                lpm_workspace::WorkspaceDependencyTarget::Root => WorkspaceNode::Root,
                lpm_workspace::WorkspaceDependencyTarget::Ambiguous { name, paths } => {
                    return Err(format_ambiguous_workspace_target_error(
                        &node_label,
                        &dependency,
                        &spec,
                        &name,
                        &paths,
                    ));
                }
                lpm_workspace::WorkspaceDependencyTarget::Missing
                | lpm_workspace::WorkspaceDependencyTarget::NotLocal => {
                    let target_label = lpm_workspace::parse_workspace_protocol(&dependency, &spec)
                        .map_or(spec.as_str(), |(target, _)| target);
                    return Err(LpmError::Workspace(format!(
                        "deploy: {node_label:?} requires missing workspace provider {target_label:?}"
                    )));
                }
            };
            if target_node == node {
                if section == "devDependencies" {
                    continue;
                }
                return Err(LpmError::Workspace(format!(
                    "workspace member `{node_label}` depends on itself via {section}.{dependency} = `{spec}`"
                )));
            }
            let (provider, _, _) = workspace_node_info(&workspace, target_node);
            if lpm_workspace::workspace_relative_path(&spec).is_none() {
                let target_name = lpm_workspace::parse_workspace_protocol(&dependency, &spec)
                    .map_or(dependency.as_str(), |(target, _)| target);
                lpm_workspace::validate_workspace_protocol_version(
                    target_name,
                    &spec,
                    provider.version.as_deref().unwrap_or("0.0.0"),
                )
                .map_err(|error| LpmError::Workspace(format!("deploy: {error}")))?;
            }
            if !visited.contains(&target_node) {
                queue.push_back((target_node, DependencyMode::Production));
            }
        }
    }

    visited.remove(&root_node);
    let mut selected_nodes: Vec<(PathBuf, WorkspaceNode)> = visited
        .into_iter()
        .map(|node| {
            let (_, dir, _) = workspace_node_info(&workspace, node);
            (canonical_member_key(dir), node)
        })
        .collect();
    selected_nodes.sort_by(|(a, _), (b, _)| a.cmp(b));

    let mut destination_by_node = HashMap::with_capacity(selected_nodes.len() + 1);
    destination_by_node.insert(root_node, output_dir.to_path_buf());
    // Sibling destinations keep a nested provider's copy from landing in an
    // earlier one.
    for (index, (_, node)) in selected_nodes.iter().enumerate() {
        destination_by_node.insert(
            *node,
            output_dir
                .join(DEPLOY_WORKSPACE_DIR)
                .join(format!("provider-{index:06}")),
        );
    }

    let mut providers = Vec::with_capacity(selected_nodes.len());
    for (_, node) in &selected_nodes {
        let (_, source_dir, provider_label) = workspace_node_info(&workspace, *node);
        let destination = destination_by_node.get(node).ok_or_else(|| {
            LpmError::Internal(format!(
                "deploy: missing destination for workspace provider at {}",
                source_dir.display()
            ))
        })?;
        providers.push((
            *node,
            destination.clone(),
            select_member_source(source_dir, Some(&provider_label), secrets.as_deref_mut())?,
        ));
    }
    Ok(WorkspaceClosure {
        workspace,
        canonical_nodes,
        root_node,
        providers,
        destination_by_node,
    })
}

#[cfg(test)]
pub(in crate::commands::deploy) fn copy_workspace_dependency_closure(
    output_dir: &Path,
    source_cwd: &Path,
    root_member_dir: &Path,
    mode: DependencyMode,
    no_optional: bool,
) -> Result<(usize, usize, CopyStats, ManifestSelectionStats), LpmError> {
    let closure = plan_workspace_dependency_closure(
        output_dir,
        source_cwd,
        root_member_dir,
        mode,
        no_optional,
        None,
    )?;
    write_workspace_dependency_closure(&closure, output_dir, no_optional)
}

/// Copies `closure`'s packages under `output_dir` and points the copied
/// manifests' `workspace:` dependencies at them: how many packages, how many
/// rewritten dependencies.
pub(in crate::commands::deploy) fn write_workspace_dependency_closure(
    closure: &WorkspaceClosure,
    output_dir: &Path,
    no_optional: bool,
) -> Result<(usize, usize, CopyStats, ManifestSelectionStats), LpmError> {
    let target_index = lpm_workspace::WorkspaceTargetIndex::new(&closure.workspace);
    let mut copy_stats = CopyStats::default();
    let mut selection_stats = ManifestSelectionStats::default();
    let mut workspace_spec_rewrites = 0;
    for (provider_node, destination, selection) in &closure.providers {
        let stats = write_member_source(selection, destination)?;
        copy_stats.files_copied += stats.files_copied;
        copy_stats.files_skipped += stats.files_skipped;
        copy_stats.bytes_copied += stats.bytes_copied;

        let manifest_path = destination.join("package.json");
        let member_selection = apply_dependency_selection_to_manifest_path_in_workspace(
            &manifest_path,
            DependencyMode::Production,
            no_optional,
            Some((
                &closure.canonical_nodes,
                &target_index,
                selection.src_dir(),
                *provider_node,
            )),
        )?;
        selection_stats.add(&member_selection);
        workspace_spec_rewrites += rewrite_workspace_specs_to_file_paths(
            &manifest_path,
            selection.src_dir(),
            &closure.workspace,
            &closure.canonical_nodes,
            &target_index,
            &closure.destination_by_node,
        )?;
    }

    let (_, root_source_dir, _) = workspace_node_info(&closure.workspace, closure.root_node);
    workspace_spec_rewrites += rewrite_workspace_specs_to_file_paths(
        &output_dir.join("package.json"),
        root_source_dir,
        &closure.workspace,
        &closure.canonical_nodes,
        &target_index,
        &closure.destination_by_node,
    )?;

    Ok((
        closure.providers.len(),
        workspace_spec_rewrites,
        copy_stats,
        selection_stats,
    ))
}

fn rewrite_workspace_specs_to_file_paths(
    manifest_path: &Path,
    source_manifest_dir: &Path,
    workspace: &lpm_workspace::Workspace,
    canonical_nodes: &HashMap<PathBuf, WorkspaceNode>,
    target_index: &lpm_workspace::WorkspaceTargetIndex<'_>,
    destination_by_node: &HashMap<WorkspaceNode, PathBuf>,
) -> Result<usize, LpmError> {
    let mut doc = read_manifest_value(manifest_path)?;
    let manifest_dir = manifest_path.parent().ok_or_else(|| {
        LpmError::Internal(format!(
            "deploy: manifest path {manifest_path:?} has no parent directory"
        ))
    })?;
    let owner_label = doc
        .get("name")
        .and_then(serde_json::Value::as_str)
        .map_or_else(|| source_manifest_dir.display().to_string(), str::to_owned);
    let mut rewritten = 0;
    let mut catalogs_resolved = false;

    for section in REWRITE_DEP_SECTIONS {
        let Some(section_obj) = doc
            .get_mut(*section)
            .and_then(|value| value.as_object_mut())
        else {
            continue;
        };
        let mut catalog_deps: HashMap<String, String> = section_obj
            .iter()
            .filter_map(|(name, value)| {
                value
                    .as_str()
                    .filter(|spec| spec.starts_with("catalog:"))
                    .map(|spec| (name.clone(), spec.to_string()))
            })
            .collect();
        lpm_workspace::resolve_catalog_protocol(
            &mut catalog_deps,
            &workspace.root_package.catalogs,
        )
        .map_err(|error| LpmError::Workspace(error.to_string()))?;
        catalogs_resolved |= !catalog_deps.is_empty();
        for (name, spec) in catalog_deps {
            section_obj.insert(name, serde_json::Value::String(spec));
        }
        let keys: Vec<String> = section_obj.keys().cloned().collect();
        for name in keys {
            let Some(raw_spec) = section_obj.get(&name).and_then(|value| value.as_str()) else {
                continue;
            };
            if !raw_spec.trim().starts_with("workspace:") {
                continue;
            }
            let target_node = match resolve_deploy_workspace_target(
                canonical_nodes,
                target_index,
                source_manifest_dir,
                &name,
                raw_spec,
            ) {
                lpm_workspace::WorkspaceDependencyTarget::Member(idx) => WorkspaceNode::Member(idx),
                lpm_workspace::WorkspaceDependencyTarget::Root => WorkspaceNode::Root,
                lpm_workspace::WorkspaceDependencyTarget::Ambiguous {
                    name: target_name,
                    paths,
                } => {
                    return Err(format_ambiguous_workspace_target_error(
                        &owner_label,
                        &name,
                        raw_spec,
                        &target_name,
                        &paths,
                    ));
                }
                lpm_workspace::WorkspaceDependencyTarget::Missing
                | lpm_workspace::WorkspaceDependencyTarget::NotLocal => continue,
            };
            let Some(destination) = destination_by_node.get(&target_node) else {
                continue;
            };
            let relative = pathdiff::diff_paths(destination, manifest_dir).ok_or_else(|| {
                LpmError::Deploy(format!(
                    "failed to compute relative file path from {manifest_dir:?} to {destination:?}"
                ))
            })?;
            let relative = normalize_relative_path(&relative);
            let relative = if relative.is_empty() { "." } else { &relative };
            section_obj.insert(name, serde_json::Value::String(format!("file:{relative}")));
            rewritten += 1;
        }
    }

    if rewritten > 0 || catalogs_resolved {
        write_manifest_value(manifest_path, &doc)?;
    }

    Ok(rewritten)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrite_workspace_specs_rewrites_aliased_workspace_protocol_to_file_path() {
        let temp = tempfile::tempdir().unwrap();
        let ws_root = temp.path().join("ws");
        let src_app_dir = ws_root.join("packages/app");
        let src_ui_dir = ws_root.join("packages/ui");
        std::fs::create_dir_all(&src_app_dir).unwrap();
        std::fs::create_dir_all(&src_ui_dir).unwrap();
        std::fs::write(
            ws_root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            src_app_dir.join("package.json"),
            r#"{"name":"app","version":"1.0.0","dependencies":{"ui-alias":"workspace:@acme/ui@^1.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            src_ui_dir.join("package.json"),
            r#"{"name":"@acme/ui","version":"1.2.0"}"#,
        )
        .unwrap();
        let workspace = lpm_workspace::discover_workspace(&ws_root)
            .unwrap()
            .unwrap();
        let target_index = lpm_workspace::WorkspaceTargetIndex::new(&workspace);

        let app_dir = temp.path().join("deploy/app");
        let ui_dir = temp.path().join("deploy/providers/ui");
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::create_dir_all(&ui_dir).unwrap();
        let manifest_path = app_dir.join("package.json");
        std::fs::write(
            &manifest_path,
            r#"{"name":"app","version":"1.0.0","dependencies":{"ui-alias":"workspace:@acme/ui@^1.0.0"}}"#,
        )
        .unwrap();

        let ui_idx = workspace
            .members
            .iter()
            .position(|m| canonical_member_key(&m.path) == canonical_member_key(&src_ui_dir))
            .unwrap();
        let destinations = HashMap::from([(WorkspaceNode::Member(ui_idx), ui_dir)]);
        let canonical_nodes = build_canonical_workspace_nodes(&workspace);
        let rewritten = rewrite_workspace_specs_to_file_paths(
            &manifest_path,
            &src_app_dir,
            &workspace,
            &canonical_nodes,
            &target_index,
            &destinations,
        )
        .expect("aliased workspace spec rewrites");
        assert_eq!(rewritten, 1);

        let updated: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
        assert_eq!(
            updated["dependencies"]["ui-alias"].as_str(),
            Some("file:../providers/ui")
        );
    }
}
