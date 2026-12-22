use lpm_common::LpmError;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::DEPLOY_WORKSPACE_DIR;
use super::manifest_rewrite::read_manifest_value;
use crate::commands::migrate::lockfile_failure;

#[derive(Debug, Clone)]
pub(in crate::commands::deploy) struct PrunedDeployLockfile {
    pub(in crate::commands::deploy) package_count: usize,
    pub(in crate::commands::deploy) strict_frozen: bool,
    pub(in crate::commands::deploy) preferred_versions:
        Option<Arc<lpm_resolver::PreferredVersionSet>>,
}

pub(in crate::commands::deploy) fn write_pruned_deploy_lockfile_if_possible(
    member_dir: &Path,
    provider_source_dirs: &[PathBuf],
    output_dir: &Path,
) -> Result<Option<PrunedDeployLockfile>, LpmError> {
    let workspace = lpm_workspace::discover_workspace(member_dir)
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

    let source_lockfile = lpm_lockfile::Lockfile::read_for_project(member_dir)
        .map_err(|e| {
            lockfile_failure(
                format_args!("deploy: failed to read source lockfile {source_lockfile_path:?}"),
                e,
            )
        })?
        .lockfile;
    let mut provider_lockfiles = Vec::with_capacity(provider_source_dirs.len());
    for provider_dir in provider_source_dirs {
        if let Ok(projected) = lpm_lockfile::Lockfile::read_for_project(provider_dir) {
            provider_lockfiles.push(projected.lockfile);
        }
    }
    let preferred_versions = build_preferred_versions(
        std::iter::once(&source_lockfile).chain(provider_lockfiles.iter()),
    );

    let root_specs = match collect_registry_specs_from_deploy_manifests(output_dir)? {
        Some(specs) => specs,
        None => {
            return Ok(
                preferred_versions.map(|preferred_versions| PrunedDeployLockfile {
                    package_count: 0,
                    strict_frozen: false,
                    preferred_versions: Some(preferred_versions),
                }),
            );
        }
    };

    let exact_schema = source_lockfile.metadata.lockfile_version
        >= lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES;
    let selected_instances = if exact_schema {
        let Some(selected) = select_exact_instances(&source_lockfile, &root_specs) else {
            return Ok(
                preferred_versions.map(|preferred_versions| PrunedDeployLockfile {
                    package_count: 0,
                    strict_frozen: false,
                    preferred_versions: Some(preferred_versions),
                }),
            );
        };
        Some(selected)
    } else {
        None
    };
    let selected_artifacts = if exact_schema {
        None
    } else {
        let Some(selected) = select_legacy_artifacts(&source_lockfile, &root_specs) else {
            return Ok(
                preferred_versions.map(|preferred_versions| PrunedDeployLockfile {
                    package_count: 0,
                    strict_frozen: false,
                    preferred_versions: Some(preferred_versions),
                }),
            );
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
        preferred_versions,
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
        resolution_mode: source_importer.and_then(|s| s.resolution_mode.clone()),
        ..Default::default()
    };

    // Standalone installs cannot satisfy `--frozen-lockfile` when the source
    // workspace importer relied on root-only overrides, patches, extensions,
    // peer rules, or non-default `autoInstallPeers`. Fall back to preferred-
    // version pinning + post-install pin verification in those cases.
    let standalone_has_patches = pkg
        .lpm
        .as_ref()
        .is_some_and(|l| !l.patched_dependencies.is_empty());
    let has_workspace_only_resolver_settings = source_importer.is_some_and(|src| {
        src.auto_install_peers == Some(false)
            || src.peer_dependency_rules_fingerprint.is_some()
            || src.package_extensions_fingerprint.is_some()
            || (src.patches_fingerprint.is_some() && !standalone_has_patches)
            || src.lpm_overrides != snapshot.lpm_overrides
            || src.overrides != snapshot.overrides
            || src.resolutions != snapshot.resolutions
            || src.pnpm_overrides != snapshot.pnpm_overrides
    });

    pruned.importers.insert(".".to_string(), snapshot);

    if has_local_dep || has_workspace_only_resolver_settings || standalone_has_patches {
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
        for pkg in &lockfile.packages {
            if is_local_dir_or_link(pkg) || is_local_file_tarball(pkg) {
                continue;
            }
            if let Ok(ver) = lpm_resolver::NpmVersion::parse(&pkg.version) {
                let key = lpm_resolver::CanonicalKey::from_dep_name(&pkg.name);
                let list = map.entry(key).or_default();
                if !list.contains(&ver) {
                    list.push(ver);
                }
            }
        }
    }
    if map.is_empty() {
        return None;
    }
    for versions in map.values_mut() {
        versions.sort_unstable_by(|a, b| b.cmp(a));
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
        for section in ["dependencies", "devDependencies", "optionalDependencies"] {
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
/// from the deployed member and its workspace providers' locked closures
/// (preventing silent registry drift when local `file:` workspace providers
/// require rewriting local lockfile rows).
pub(in crate::commands::deploy) fn verify_deployed_registry_pins_match_source_lockfile(
    member_dir: &Path,
    provider_source_dirs: &[PathBuf],
    output_dir: &Path,
) -> Result<(), LpmError> {
    let Some(workspace) = lpm_workspace::discover_workspace(member_dir)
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
        if deploy_output_declares_dependencies(output_dir)? {
            return Err(LpmError::Deploy(format!(
                "deploy lockfile verification failed: expected output lockfile at {} when source lockfile {} exists",
                output_lock_path.display(),
                source_lock_path.display()
            )));
        }
        return Ok(());
    }

    let member_lock = lpm_lockfile::Lockfile::read_for_project(member_dir)
        .map_err(|e| {
            lockfile_failure(
                format_args!("deploy: failed to read source lockfile {source_lock_path:?}"),
                e,
            )
        })?
        .lockfile;
    let mut allowed_lockfiles = Vec::with_capacity(1 + provider_source_dirs.len());
    allowed_lockfiles.push(member_lock);
    for provider_dir in provider_source_dirs {
        if let Ok(projected) = lpm_lockfile::Lockfile::read_for_project(provider_dir) {
            allowed_lockfiles.push(projected.lockfile);
        }
    }

    let output_lock = lpm_lockfile::Lockfile::read_from_file(&output_lock_path).map_err(|e| {
        lockfile_failure(
            format_args!("deploy: failed to read output lockfile {output_lock_path:?}"),
            e,
        )
    })?;

    let mut allowed_remote: HashSet<(String, String, Option<String>, Option<String>)> =
        HashSet::new();
    let mut allowed_local_tarballs: HashSet<(String, String, Option<String>)> = HashSet::new();
    for source_lock in &allowed_lockfiles {
        for pkg in source_lock
            .packages
            .iter()
            .chain(source_lock.workspace_packages.values())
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
            if !allowed_local_tarballs.contains(&key) {
                return Err(LpmError::Deploy(format!(
                    "deploy lockfile verification failed: resolved local tarball `{}@{}` does not match any locked version/integrity for this member in {}",
                    pkg.name,
                    pkg.version,
                    source_lock_path.display()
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
        if !allowed_remote.contains(&key) {
            return Err(LpmError::Deploy(format!(
                "deploy lockfile verification failed: resolved remote package `{}@{}` does not match any locked version/integrity for this member in {}",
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
