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

pub(in crate::commands::deploy) fn apply_dependency_selection_to_manifest_path(
    manifest_path: &Path,
    mode: DependencyMode,
    no_optional: bool,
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

    if let Some(name) = doc
        .get("name")
        .and_then(|value| value.as_str())
        .map(str::to_owned)
    {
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

pub(in crate::commands::deploy) fn apply_dependency_selection_to_deploy_manifest(
    output_dir: &Path,
    mode: DependencyMode,
    no_optional: bool,
) -> Result<ManifestSelectionStats, LpmError> {
    apply_dependency_selection_to_manifest_path(&output_dir.join("package.json"), mode, no_optional)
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
) -> Result<Vec<(String, String)>, LpmError> {
    let mut dependencies = match mode {
        DependencyMode::Production => pkg.dependencies.clone(),
        DependencyMode::Development => pkg
            .dev_dependencies
            .iter()
            .filter(|(name, _)| Some(name.as_str()) != pkg.name.as_deref())
            .map(|(name, spec)| (name.clone(), spec.clone()))
            .collect(),
    };
    for (name, spec) in &pkg.optional_dependencies {
        if !no_optional && matches!(mode, DependencyMode::Production) {
            dependencies.insert(name.clone(), spec.clone());
        } else {
            dependencies.remove(name);
        }
    }
    // Peers can require sources outside the selected installation roots.
    // Resolve each section separately so an ordinary dependency does not hide
    // a workspace peer declaration under the same name.
    lpm_workspace::resolve_catalog_protocol(&mut dependencies, catalogs)
        .map_err(|error| LpmError::Workspace(error.to_string()))?;
    let mut peers = pkg.peer_dependencies.clone();
    lpm_workspace::resolve_catalog_protocol(&mut peers, catalogs)
        .map_err(|error| LpmError::Workspace(error.to_string()))?;
    Ok(dependencies
        .into_iter()
        .chain(peers)
        .filter(|(_, spec)| spec.starts_with("workspace:"))
        .collect())
}

/// The workspace packages a deploy copies besides the member, each with its
/// destination and the files it copies from it, chosen before anything is
/// written.
pub(in crate::commands::deploy) struct WorkspaceClosure {
    providers: Vec<(PathBuf, MemberSelection)>,
    destination_by_name: HashMap<String, PathBuf>,
    catalogs: HashMap<String, HashMap<String, String>>,
}

impl WorkspaceClosure {
    pub(in crate::commands::deploy) fn provider_source_dirs(&self) -> Vec<PathBuf> {
        self.providers
            .iter()
            .map(|(_, selection)| selection.src_dir().to_path_buf())
            .collect()
    }

    pub(in crate::commands::deploy) fn warnings(&self) -> Vec<String> {
        self.providers
            .iter()
            .flat_map(|(_, selection)| selection.warnings().iter().cloned())
            .collect()
    }
}

/// The [`WorkspaceClosure`] `root_member_name` needs in a deploy to
/// `output_dir`, writing nothing.
pub(in crate::commands::deploy) fn plan_workspace_dependency_closure(
    output_dir: &Path,
    source_cwd: &Path,
    root_member_name: &str,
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

    let mut members_by_name: HashMap<&str, (&lpm_workspace::PackageJson, &Path)> = workspace
        .members
        .iter()
        .filter_map(|member| {
            Some((
                member.package.name.as_deref()?,
                (&member.package, member.path.as_path()),
            ))
        })
        .collect();
    if let Some(name) = workspace.root_package.name.as_deref() {
        members_by_name.insert(name, (&workspace.root_package, workspace.root.as_path()));
    }

    let mut queue = VecDeque::from([(root_member_name, mode)]);
    let mut visited = HashSet::new();
    while let Some((name, selection)) = queue.pop_front() {
        if !visited.insert(name) {
            continue;
        }
        let (package, _) = members_by_name.get(name).ok_or_else(|| {
            LpmError::Workspace(format!("deploy: workspace provider {name:?} was not found"))
        })?;
        for (dependency, spec) in workspace_dependencies_for_package(
            package,
            selection,
            no_optional,
            &workspace.root_package.catalogs,
        )? {
            let target_name = lpm_workspace::parse_workspace_protocol(&dependency, &spec)
                .map_or(dependency.as_str(), |(target, _)| target);
            let (provider, _) = members_by_name.get(target_name).ok_or_else(|| {
                LpmError::Workspace(format!(
                    "deploy: {name:?} requires missing workspace provider {target_name:?}"
                ))
            })?;
            lpm_workspace::validate_workspace_protocol_version(
                target_name,
                &spec,
                provider.version.as_deref().unwrap_or("0.0.0"),
            )
            .map_err(|error| LpmError::Workspace(format!("deploy: {error}")))?;
            if !visited.contains(target_name) {
                let provider_name = provider
                    .name
                    .as_deref()
                    .ok_or_else(|| LpmError::Workspace("workspace provider has no name".into()))?;
                queue.push_back((provider_name, DependencyMode::Production));
            }
        }
    }
    visited.remove(root_member_name);
    let mut selected_names: Vec<&str> = visited.into_iter().collect();
    selected_names.sort_unstable();
    let mut destination_by_name = HashMap::with_capacity(selected_names.len() + 1);
    destination_by_name.insert(root_member_name.to_string(), output_dir.to_path_buf());
    // Sibling destinations keep a nested provider's copy from landing in an
    // earlier one.
    for (index, name) in selected_names.iter().enumerate() {
        destination_by_name.insert(
            (*name).to_string(),
            output_dir
                .join(DEPLOY_WORKSPACE_DIR)
                .join(format!("provider-{index:06}")),
        );
    }

    let mut providers = Vec::with_capacity(selected_names.len());
    for name in &selected_names {
        let (_, source_dir) = members_by_name.get(name).ok_or_else(|| {
            LpmError::Internal(format!("deploy: workspace provider {name:?} disappeared"))
        })?;
        let destination = destination_by_name.get(*name).ok_or_else(|| {
            LpmError::Internal(format!("deploy: missing destination for {name:?}"))
        })?;
        providers.push((
            destination.clone(),
            select_member_source(source_dir, Some(name), secrets.as_deref_mut())?,
        ));
    }
    Ok(WorkspaceClosure {
        providers,
        destination_by_name,
        catalogs: workspace.root_package.catalogs.clone(),
    })
}

#[cfg(test)]
pub(in crate::commands::deploy) fn copy_workspace_dependency_closure(
    output_dir: &Path,
    source_cwd: &Path,
    root_member_name: &str,
    mode: DependencyMode,
    no_optional: bool,
) -> Result<(usize, usize, CopyStats, ManifestSelectionStats), LpmError> {
    let closure = plan_workspace_dependency_closure(
        output_dir,
        source_cwd,
        root_member_name,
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
    let mut copy_stats = CopyStats::default();
    let mut selection_stats = ManifestSelectionStats::default();
    let mut workspace_spec_rewrites = 0;
    for (destination, selection) in &closure.providers {
        let stats = write_member_source(selection, destination)?;
        copy_stats.files_copied += stats.files_copied;
        copy_stats.files_skipped += stats.files_skipped;
        copy_stats.bytes_copied += stats.bytes_copied;

        let manifest_path = destination.join("package.json");
        let member_selection = apply_dependency_selection_to_manifest_path(
            &manifest_path,
            DependencyMode::Production,
            no_optional,
        )?;
        selection_stats.add(&member_selection);
        workspace_spec_rewrites += rewrite_workspace_specs_to_file_paths(
            &manifest_path,
            &closure.destination_by_name,
            &closure.catalogs,
        )?;
    }

    workspace_spec_rewrites += rewrite_workspace_specs_to_file_paths(
        &output_dir.join("package.json"),
        &closure.destination_by_name,
        &closure.catalogs,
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
    destination_by_name: &HashMap<String, PathBuf>,
    catalogs: &HashMap<String, HashMap<String, String>>,
) -> Result<usize, LpmError> {
    let mut doc = read_manifest_value(manifest_path)?;
    let manifest_dir = manifest_path.parent().ok_or_else(|| {
        LpmError::Internal(format!(
            "deploy: manifest path {manifest_path:?} has no parent directory"
        ))
    })?;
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
        lpm_workspace::resolve_catalog_protocol(&mut catalog_deps, catalogs)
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
            let Some((target_name, _)) = lpm_workspace::parse_workspace_protocol(&name, raw_spec)
            else {
                continue;
            };
            let Some(destination) = destination_by_name.get(target_name) else {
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

        let destinations = HashMap::from([("@acme/ui".to_string(), ui_dir)]);
        let rewritten =
            rewrite_workspace_specs_to_file_paths(&manifest_path, &destinations, &HashMap::new())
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
