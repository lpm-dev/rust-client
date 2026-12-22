use lpm_common::LpmError;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use super::DEPLOY_WORKSPACE_DIR;
use super::manifest_rewrite::read_manifest_value;
use crate::commands::migrate::lockfile_failure;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::commands::deploy) struct PrunedDeployLockfile {
    pub(in crate::commands::deploy) package_count: usize,
    pub(in crate::commands::deploy) strict_frozen: bool,
}

pub(in crate::commands::deploy) fn write_pruned_deploy_lockfile_if_possible(
    source_cwd: &Path,
    output_dir: &Path,
) -> Result<Option<PrunedDeployLockfile>, LpmError> {
    let workspace = lpm_workspace::discover_workspace(source_cwd)
        .map_err(|e| LpmError::Workspace(format!("workspace discovery failed: {e}")))?
        .ok_or_else(|| {
            LpmError::Workspace(
                "deploy: source must be inside a workspace (no workspace found)".into(),
            )
        })?;
    let source_lockfile_path = workspace.root.join(lpm_lockfile::LOCKFILE_NAME);
    if !source_lockfile_path.exists() {
        return Ok(None);
    }

    let root_specs = match collect_registry_specs_from_deploy_manifests(output_dir)? {
        Some(specs) => specs,
        None => return Ok(None),
    };
    let source_lockfile = lpm_lockfile::Lockfile::read_for_project(source_cwd)
        .map_err(|e| {
            lockfile_failure(
                format_args!("deploy: failed to read source lockfile {source_lockfile_path:?}"),
                e,
            )
        })?
        .lockfile;

    let exact_schema = source_lockfile.metadata.lockfile_version
        >= lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES;
    let selected_instances = if exact_schema {
        let Some(selected) = select_exact_instances(&source_lockfile, &root_specs) else {
            return Ok(None);
        };
        Some(selected)
    } else {
        None
    };
    let selected_artifacts = if exact_schema {
        None
    } else {
        let Some(selected) = select_legacy_artifacts(&source_lockfile, &root_specs) else {
            return Ok(None);
        };
        Some(selected)
    };

    let mut pruned = lpm_lockfile::Lockfile::new();
    pruned.metadata = source_lockfile.metadata.clone();
    pruned.catalogs = source_lockfile.catalogs.clone();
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
            root_specs.contains_key(local)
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
    let strict_frozen =
        populate_deploy_root_importer(&mut pruned, source_lockfile.importers.get("."), output_dir)?;
    pruned
        .write_all(&output_dir.join(lpm_lockfile::LOCKFILE_NAME))
        .map_err(|e| lockfile_failure("deploy: failed to write pruned lockfile", e))?;

    Ok(Some(PrunedDeployLockfile {
        package_count,
        strict_frozen,
    }))
}

fn populate_deploy_root_importer(
    pruned: &mut lpm_lockfile::Lockfile,
    source_importer: Option<&lpm_lockfile::ImporterSnapshot>,
    output_dir: &Path,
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
            spec.starts_with("file:")
                || spec.starts_with("link:")
                || spec.starts_with("portal:")
                || spec.starts_with("workspace:")
        });

    let mut snapshot = lpm_lockfile::ImporterSnapshot {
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
        resolution_mode: source_importer.and_then(|s| s.resolution_mode.clone()),
        auto_install_peers: source_importer.and_then(|s| s.auto_install_peers),
        patches_fingerprint: source_importer.and_then(|s| s.patches_fingerprint.clone()),
        allow_unused_patches: source_importer.and_then(|s| s.allow_unused_patches),
        peer_dependency_rules_fingerprint: source_importer
            .and_then(|s| s.peer_dependency_rules_fingerprint.clone()),
        package_extensions_fingerprint: source_importer
            .and_then(|s| s.package_extensions_fingerprint.clone()),
        ..Default::default()
    };
    // Clear patches/catalogs on pure standalone deploys where none are declared.
    if pkg
        .lpm
        .as_ref()
        .is_none_or(|l| l.patched_dependencies.is_empty())
    {
        snapshot.patches_fingerprint = None;
        snapshot.allow_unused_patches = None;
    }
    pruned.importers.insert(".".to_string(), snapshot);

    if has_local_dep {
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

/// Fail-closed verification that every remote/registry package locked in the
/// deployed output matches an exact `(name, version, source, integrity)` row
/// from the source workspace lockfile (preventing silent registry drift when
/// local `file:` workspace providers require rewriting local lockfile rows).
pub(in crate::commands::deploy) fn verify_deployed_registry_pins_match_source_lockfile(
    source_cwd: &Path,
    output_dir: &Path,
) -> Result<(), LpmError> {
    let Some(workspace) = lpm_workspace::discover_workspace(source_cwd)
        .map_err(|e| LpmError::Workspace(format!("workspace discovery failed: {e}")))?
    else {
        return Ok(());
    };
    let source_lock_path = workspace.root.join(lpm_lockfile::LOCKFILE_NAME);
    if !source_lock_path.is_file() {
        return Ok(());
    }
    let output_lock_path = output_dir.join(lpm_lockfile::LOCKFILE_NAME);
    if !output_lock_path.is_file() {
        return Ok(());
    }

    let source_lock = lpm_lockfile::Lockfile::read_from_file(&source_lock_path).map_err(|e| {
        lockfile_failure(
            format_args!("deploy: failed to read source lockfile {source_lock_path:?}"),
            e,
        )
    })?;
    let output_lock = lpm_lockfile::Lockfile::read_from_file(&output_lock_path).map_err(|e| {
        lockfile_failure(
            format_args!("deploy: failed to read output lockfile {output_lock_path:?}"),
            e,
        )
    })?;

    let mut allowed_remote: HashSet<(String, String, Option<String>, Option<String>)> =
        HashSet::new();
    for pkg in source_lock
        .packages
        .iter()
        .chain(source_lock.workspace_packages.values())
    {
        if !matches!(
            pkg.source_kind(),
            Some(Ok(
                lpm_lockfile::Source::Directory { .. } | lpm_lockfile::Source::Link { .. }
            ))
        ) {
            allowed_remote.insert((
                pkg.name.clone(),
                pkg.version.clone(),
                pkg.source.clone(),
                pkg.integrity.clone(),
            ));
        }
    }

    for pkg in output_lock
        .packages
        .iter()
        .chain(output_lock.workspace_packages.values())
    {
        if matches!(
            pkg.source_kind(),
            Some(Ok(
                lpm_lockfile::Source::Directory { .. } | lpm_lockfile::Source::Link { .. }
            ))
        ) {
            continue;
        }
        let key = (
            pkg.name.clone(),
            pkg.version.clone(),
            pkg.source.clone(),
            pkg.integrity.clone(),
        );
        if !allowed_remote.contains(&key) {
            return Err(LpmError::Deploy(format!(
                "deploy lockfile verification failed: resolved remote package `{}@{}` does not match any locked version/integrity in {}",
                pkg.name,
                pkg.version,
                source_lock_path.display()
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
                    || spec.starts_with("file:")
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
