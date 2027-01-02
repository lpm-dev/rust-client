use super::uninstall_ui;
use crate::commands::install::workspace_lockfile;
use crate::install_ui;
use cap_fs_ext::DirExt as _;
use lpm_common::LpmError;
use lpm_registry::RegistryClient;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, PartialEq, Eq)]
struct UninstallResult {
    removed: Vec<String>,
    not_found: Vec<String>,
    kept_in_other_sections: BTreeMap<String, Vec<&'static str>>,
}

struct UninstallBatchResult {
    removed: Vec<String>,
    not_found: Vec<String>,
    kept_in_other_sections: BTreeMap<String, Vec<&'static str>>,
    removed_versions: HashMap<String, String>,
    orphaned: Vec<PackageVersion>,
    cleaned_empty_dirs: usize,
    freed_bytes: u64,
    pending_patch_file_deletions: Vec<(PathBuf, PathBuf)>,
    freshness_snapshots: Vec<PreUninstallFreshness>,
}

#[derive(Debug, Default)]
pub(crate) struct CleanupReport {
    orphaned: Vec<PackageVersion>,
    cleaned_empty_dirs: usize,
    freed_bytes: u64,
    deferred_shared_prune: Option<lpm_linker::v2::DeferredSharedStorePrune>,
    pending_patch_file_deletions: Vec<(PathBuf, PathBuf)>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct PackageVersion {
    name: String,
    version: String,
}

fn remove_from_manifest(doc: &mut Value, packages: &[String]) -> UninstallResult {
    let mut removed = Vec::new();
    let mut not_found = Vec::new();
    let mut kept_in_other_sections: BTreeMap<String, Vec<&'static str>> = BTreeMap::new();

    for name in packages {
        let mut found = false;

        for key in &["dependencies", "devDependencies"] {
            if let Some(deps) = doc.get_mut(*key)
                && let Some(obj) = deps.as_object_mut()
                && obj.shift_remove(name).is_some()
            {
                found = true;
            }
        }

        let mut other_sections = Vec::new();
        for key in &["optionalDependencies", "peerDependencies"] {
            if doc
                .get(*key)
                .and_then(Value::as_object)
                .is_some_and(|obj| obj.contains_key(name))
            {
                other_sections.push(*key);
            }
        }

        if found {
            removed.push(name.clone());
            if !other_sections.is_empty() {
                kept_in_other_sections.insert(name.clone(), other_sections);
            }
        } else if !other_sections.is_empty() {
            kept_in_other_sections.insert(name.clone(), other_sections);
        } else {
            not_found.push(name.clone());
        }
    }

    UninstallResult {
        removed,
        not_found,
        kept_in_other_sections,
    }
}

#[derive(serde::Deserialize)]
struct InstalledPackageManifest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    bin: Option<lpm_workspace::BinConfig>,
}

struct InstalledManifestCache {
    node_modules: PathBuf,
    entries: HashMap<String, Option<InstalledPackageManifest>>,
}

impl InstalledManifestCache {
    fn new(project_dir: &Path) -> Self {
        Self {
            node_modules: project_dir.join("node_modules"),
            entries: HashMap::new(),
        }
    }

    fn get(&mut self, package: &str) -> Option<&InstalledPackageManifest> {
        if !self.entries.contains_key(package) {
            let manifest = read_installed_package_manifest(&self.node_modules, package);
            self.entries.insert(package.to_string(), manifest);
        }
        self.entries.get(package).and_then(Option::as_ref)
    }

    fn version(&mut self, package: &str) -> Option<String> {
        self.get(package)
            .and_then(|manifest| manifest.version.clone())
    }

    fn name(&mut self, package: &str) -> Option<String> {
        self.get(package).and_then(|manifest| manifest.name.clone())
    }
}

fn read_installed_package_manifest(
    node_modules: &Path,
    package: &str,
) -> Option<InstalledPackageManifest> {
    let manifest_path = node_modules.join(package).join("package.json");
    let content =
        lpm_common::read_text_file_capped(&manifest_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            .ok()?;
    serde_json::from_str(lpm_common::strip_utf8_bom_str(&content)).ok()
}

/// Run `uninstall` with `lpm cache prune` held off, and knowing the projects if
/// they link into the global store. Uninstall is the first command that a
/// project may run after it moved.
fn uninstall_known_to_cache_prune<T>(
    roots: &[PathBuf],
    uninstall: impl FnOnce() -> Result<T, LpmError>,
) -> Result<T, LpmError> {
    for root in roots {
        if lpm_cli_install::prune_registration::register_before_use(root)? {
            lpm_cli_install::prune_registration::wait_for_running_prune()?;
        }
    }
    let global: Vec<&Path> = roots
        .iter()
        .map(PathBuf::as_path)
        .filter(|root| lpm_common::modules_yaml::may_link_into_global_store(root))
        .collect();
    if global.is_empty() {
        return uninstall();
    }
    lpm_common::with_shared_lock(lpm_common::LpmRoot::from_env()?.store_lock(), || {
        for root in global {
            lpm_cli_install::prune_registration::register_before_linking(root)?;
        }
        uninstall()
    })
}

pub(crate) fn cleanup_removed_packages(
    project_dir: &Path,
    removed: &[String],
    direct_versions: &HashMap<String, String>,
) -> Result<CleanupReport, LpmError> {
    let lockfile = workspace_lockfile::read_project(project_dir).ok();
    let mut manifest_cache = InstalledManifestCache::new(project_dir);
    let mut report = cleanup_removed_packages_with_state(
        project_dir,
        removed,
        direct_versions,
        None,
        lockfile,
        &mut manifest_cache,
        true,
        true,
    )?;
    if let Some(shared) = report.deferred_shared_prune.take() {
        let shared_bytes = lpm_linker::v2::finalize_shared_workspace_store_prune(
            &shared.workspace_root,
            &[project_dir.to_path_buf()],
            &shared.dropped_keys,
            shared.strict_hoist,
            true,
        )?;
        report.freed_bytes = report.freed_bytes.saturating_add(shared_bytes);
    }
    delete_unreferenced_patch_files(&report.pending_patch_file_deletions, None);
    report.pending_patch_file_deletions.clear();
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn cleanup_removed_packages_with_state(
    project_dir: &Path,
    removed: &[String],
    direct_versions: &HashMap<String, String>,
    updated_manifest: Option<&Value>,
    lockfile: Option<lpm_lockfile::Lockfile>,
    manifest_cache: &mut InstalledManifestCache,
    track_freed_bytes: bool,
    validate_paths: bool,
) -> Result<CleanupReport, LpmError> {
    if validate_paths {
        validate_cleanup_paths(project_dir, removed)?;
    }
    let pruned = prune_lockfile_with_state(
        project_dir,
        removed,
        updated_manifest,
        lockfile,
        manifest_cache,
    )?;
    let node_modules = project_dir.join("node_modules");
    // Without a readable lockfile, we cannot safely prove whether an uninstalled
    // direct dependency is still required transitively by surviving packages
    // inside `node_modules/.lpm/<key>/node_modules`, so skip virtual-store
    // package-key pruning and only drop removed top-level root entries.
    let mut removed_package_versions: Vec<(String, String)> = if pruned.lockfile_loaded {
        pruned
            .removed_packages
            .iter()
            .filter(|package| {
                !pruned
                    .retained_package_versions
                    .contains(&(package.name.clone(), package.version.clone()))
            })
            .map(|package| (package.name.clone(), package.version.clone()))
            .collect()
    } else {
        Vec::new()
    };
    removed_package_versions.sort();
    removed_package_versions.dedup();
    let pending_patch_file_deletions = pruned.pending_patch_file_deletions;
    let orphaned: Vec<PackageVersion> = pruned
        .removed_packages
        .into_iter()
        .filter(|package| {
            direct_versions
                .get(&package.name)
                .is_none_or(|version| version != &package.version)
        })
        .collect();

    invalidate_install_hash_marker(project_dir)?;

    let mut freed_bytes = 0u64;
    for name in &pruned.removed_skill_packages {
        freed_bytes = freed_bytes
            .saturating_add(crate::commands::skills::package::remove(project_dir, name)?);
        if let Ok(package) = lpm_common::PackageName::parse(name) {
            crate::editor_skills::remove_editor_skills(project_dir, &package.short());
        }
    }
    let bin_directory =
        crate::project_fs::open_directory(project_dir, Path::new("node_modules/.bin"))?;
    let bin_dir = node_modules.join(".bin");
    let node_modules_dir =
        crate::project_fs::open_directory(project_dir, Path::new("node_modules"))?;
    let mut scope_dirs: HashMap<&str, Option<cap_std::fs::Dir>> = HashMap::new();
    let mut gone: Vec<&str> = Vec::with_capacity(removed.len() + orphaned.len());
    let mut removed_bin_commands: HashSet<String> = HashSet::new();
    for name in removed {
        if pruned.retained_roots.contains(name) {
            continue;
        }
        if let Some(bin_directory) = bin_directory.as_ref() {
            let (shim_bytes, removed_cmds) = cleanup_bin_shims_for_package(
                bin_directory,
                &bin_dir,
                &node_modules,
                name,
                manifest_cache,
                track_freed_bytes,
            )?;
            freed_bytes = freed_bytes.saturating_add(shim_bytes);
            removed_bin_commands.extend(removed_cmds);
        }
        freed_bytes = freed_bytes.saturating_add(remove_node_modules_entry_cached(
            project_dir,
            node_modules_dir.as_ref(),
            &mut scope_dirs,
            name,
            track_freed_bytes,
        )?);
        gone.push(name);
    }
    for package in &orphaned {
        if pruned.retained_roots.contains(&package.name)
            || manifest_cache
                .get(&package.name)
                .and_then(|manifest| manifest.version.as_deref())
                .is_some_and(|version| version != package.version)
        {
            continue;
        }
        if let Some(bin_directory) = bin_directory.as_ref() {
            let (shim_bytes, removed_cmds) = cleanup_bin_shims_for_package(
                bin_directory,
                &bin_dir,
                &node_modules,
                &package.name,
                manifest_cache,
                track_freed_bytes,
            )?;
            freed_bytes = freed_bytes.saturating_add(shim_bytes);
            removed_bin_commands.extend(removed_cmds);
        }
        freed_bytes = freed_bytes.saturating_add(remove_node_modules_entry_cached(
            project_dir,
            node_modules_dir.as_ref(),
            &mut scope_dirs,
            &package.name,
            track_freed_bytes,
        )?);
        gone.push(&package.name);
    }
    // Close cached directory handles before removing empty scope folders so
    // Windows does not hold a handle open on a directory about to be unlinked.
    drop(scope_dirs);
    drop(node_modules_dir);
    drop(bin_directory);

    let restored_bin_commands = if !removed_bin_commands.is_empty() {
        restore_remaining_direct_bin_shims(
            project_dir,
            &node_modules,
            &bin_dir,
            updated_manifest,
            &removed_bin_commands,
        )?
    } else {
        HashSet::new()
    };

    let mut permanently_removed_shims: Vec<String> = Vec::new();
    for cmd in &removed_bin_commands {
        if restored_bin_commands.contains(cmd) {
            continue;
        }
        permanently_removed_shims.push(cmd.clone());
        #[cfg(windows)]
        permanently_removed_shims.push(format!("{cmd}.cmd"));
    }
    let removed_pkg_version_refs: Vec<(&str, &str)> = removed_package_versions
        .iter()
        .map(|(name, version)| (name.as_str(), version.as_str()))
        .collect();
    let permanently_removed_shim_refs: Vec<&str> = permanently_removed_shims
        .iter()
        .map(String::as_str)
        .collect();
    let (local_store_bytes, deferred_shared_prune) =
        lpm_linker::v2::update_project_store_after_uninstall(
            project_dir,
            &gone,
            &removed_pkg_version_refs,
            &permanently_removed_shim_refs,
            track_freed_bytes,
        )?;
    freed_bytes = freed_bytes.saturating_add(local_store_bytes);

    for name in gone {
        release_sandbox_identity(project_dir, name);
    }

    let cleaned_empty_dirs = cleanup_empty_scope_dirs(&node_modules, removed, &orphaned)?;

    Ok(CleanupReport {
        orphaned,
        cleaned_empty_dirs,
        freed_bytes,
        deferred_shared_prune,
        pending_patch_file_deletions,
    })
}

/// Removes the sandbox access `package`'s scripts had in the project, as
/// Windows keeps it with the package's AppContainer identity; a failure
/// leaves it to `lpm cache clean`, and is told.
fn release_sandbox_identity(project_dir: &Path, package: &str) {
    if let Err(left_behind) = lpm_sandbox::release_package_identity(project_dir, package) {
        tracing::warn!("{left_behind}");
    }
}

fn invalidate_install_hash_marker(project_dir: &Path) -> Result<(), LpmError> {
    if let Some(directory) = crate::project_fs::open_directory(project_dir, Path::new(".lpm"))? {
        crate::project_fs::remove_entry(&directory, Path::new("install-hash"))?;
    }
    Ok(())
}

fn validate_cleanup_paths(project_dir: &Path, names: &[String]) -> Result<(), LpmError> {
    crate::project_fs::open_directory(project_dir, Path::new("node_modules/.bin"))?;
    for name in names {
        validate_uninstall_name(name)?;
        if let Some(scope) = npm_scope_name(name) {
            crate::project_fs::open_directory(project_dir, &Path::new("node_modules").join(scope))?;
        }
    }
    Ok(())
}

fn validate_uninstall_name(name: &str) -> Result<(), LpmError> {
    lpm_lockfile::Lockfile::validate_package_name_and_version(name, "0.0.0")
        .map_err(|error| LpmError::InvalidPackageName(error.to_string()))
}

fn cleanup_bin_shims_for_package(
    bin_directory: &cap_std::fs::Dir,
    bin_dir: &Path,
    node_modules: &Path,
    name: &str,
    manifest_cache: &mut InstalledManifestCache,
    track_freed_bytes: bool,
) -> Result<(u64, Vec<String>), LpmError> {
    let Some(manifest) = manifest_cache.get(name) else {
        return Ok((0, Vec::new()));
    };
    let Some(bin_config) = manifest.bin.as_ref() else {
        return Ok((0, Vec::new()));
    };

    let package_name = manifest.name.as_deref().unwrap_or(name);
    let package_dir = node_modules.join(name);
    let mut freed_bytes = 0u64;
    let mut removed_commands = Vec::new();
    for (cmd_name, script_path) in bin_config.entries(package_name) {
        let Some(shim_path) = safe_bin_shim_path(bin_dir, &cmd_name) else {
            continue;
        };
        let expected_target = package_dir.join(script_path);
        #[allow(unused_mut)]
        let (mut removed_any, bytes) = remove_owned_bin_shim(
            bin_directory,
            &shim_path,
            &expected_target,
            track_freed_bytes,
        )?;
        freed_bytes = freed_bytes.saturating_add(bytes);

        #[cfg(windows)]
        {
            let cmd_path = shim_path.with_extension("cmd");
            let (removed_cmd, cmd_bytes) = remove_owned_cmd_shim(
                bin_directory,
                &cmd_path,
                &expected_target,
                track_freed_bytes,
            )?;
            removed_any |= removed_cmd;
            freed_bytes = freed_bytes.saturating_add(cmd_bytes);
        }

        if removed_any {
            removed_commands.push(cmd_name);
        }
    }

    Ok((freed_bytes, removed_commands))
}

fn restore_remaining_direct_bin_shims(
    project_dir: &Path,
    node_modules: &Path,
    bin_dir: &Path,
    updated_manifest: Option<&Value>,
    removed_commands: &HashSet<String>,
) -> Result<HashSet<String>, LpmError> {
    let loaded_manifest;
    let manifest = match updated_manifest {
        Some(doc) => doc,
        None => {
            let content = match lpm_common::read_text_file_capped(
                &project_dir.join("package.json"),
                lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            ) {
                Ok(content) => content,
                Err(_) => return Ok(HashSet::new()),
            };
            let Ok(doc) = serde_json::from_str::<Value>(lpm_common::strip_utf8_bom_str(&content))
            else {
                return Ok(HashSet::new());
            };
            loaded_manifest = doc;
            &loaded_manifest
        }
    };

    let mut direct_deps: Vec<String> = Vec::new();
    for section in ["dependencies", "devDependencies", "optionalDependencies"] {
        if let Some(obj) = manifest.get(section).and_then(Value::as_object) {
            direct_deps.extend(obj.keys().cloned());
        }
    }
    direct_deps.sort();
    direct_deps.dedup();

    let mut provider_specs: Vec<(String, PathBuf, Vec<String>)> = Vec::new();
    for dep_name in direct_deps {
        let pkg_dir = node_modules.join(&dep_name);
        let manifest_path = pkg_dir.join("package.json");
        let Ok(content) =
            lpm_common::read_file_capped(&manifest_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
        else {
            continue;
        };
        if !lpm_workspace::manifest_bytes_may_contain_bin(&content) {
            continue;
        }
        let Ok((_, entries)) =
            lpm_workspace::parse_bin_entries_for_dir(&pkg_dir, &content, &dep_name)
        else {
            continue;
        };
        let mut provides_removed = false;
        let mut except = Vec::new();
        for (cmd, _) in entries {
            if removed_commands.contains(&cmd) {
                provides_removed = true;
            } else {
                except.push(cmd);
            }
        }
        if provides_removed {
            provider_specs.push((dep_name, pkg_dir, except));
        }
    }

    if provider_specs.is_empty() {
        return Ok(HashSet::new());
    }

    let except_slices: Vec<Vec<&str>> = provider_specs
        .iter()
        .map(|(_, _, except)| except.iter().map(String::as_str).collect())
        .collect();
    let providers: Vec<lpm_linker::v2::LifecycleBinProvider<'_>> = provider_specs
        .iter()
        .zip(except_slices.iter())
        .map(
            |((name, dir, _), except)| lpm_linker::v2::LifecycleBinProvider {
                name: name.as_str(),
                directory: dir.as_path(),
                except: except.as_slice(),
            },
        )
        .collect();

    let created = lpm_linker::v2::create_lifecycle_bin_links(bin_dir, &providers)?;
    Ok(created.into_iter().map(|bin| bin.name).collect())
}

fn safe_bin_shim_path(bin_dir: &Path, cmd_name: &str) -> Option<PathBuf> {
    if cmd_name.is_empty()
        || cmd_name == "."
        || cmd_name == ".."
        || cmd_name.contains('/')
        || cmd_name.contains('\\')
    {
        return None;
    }
    Some(bin_dir.join(cmd_name))
}

#[cfg(unix)]
fn parse_posix_single_quoted_token(input: &str) -> Option<(String, &str)> {
    let mut rest = input.strip_prefix('\'')?;
    let mut decoded = String::new();
    loop {
        let quote_pos = rest.find('\'')?;
        decoded.push_str(&rest[..quote_pos]);
        rest = &rest[quote_pos + 1..];
        if let Some(after_escape) = rest.strip_prefix("\\''") {
            decoded.push('\'');
            rest = after_escape;
        } else {
            return Some((decoded, rest));
        }
    }
}

#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
enum ParsedUnixWrapperInvocation {
    Direct,
    Shebang {
        interpreter: String,
        arg: Option<String>,
    },
}

#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
struct ParsedUnixBinWrapper {
    target: PathBuf,
    invocation: ParsedUnixWrapperInvocation,
}

/// Parse the target script path and invocation only when `content` matches one
/// of LPM's exact generated Unix `#!/bin/sh` bin wrapper templates, so custom
/// user-owned shell scripts in `node_modules/.bin` are never deleted.
#[cfg(unix)]
fn parse_generated_unix_bin_wrapper(content: &str, bin_dir: &Path) -> Option<ParsedUnixBinWrapper> {
    const SYMLINK_BASEDIR_LINES: &[&str] = &[
        "p=\"$0\"",
        "while [ -L \"$p\" ]; do",
        "  d=$(CDPATH= cd -- \"$(dirname -- \"$p\")\" && pwd)",
        "  t=$(readlink -- \"$p\") || break",
        "  case \"$t\" in /*) p=\"$t\" ;; *) p=\"$d/$t\" ;; esac",
        "done",
        "basedir=$(CDPATH= cd -- \"$(dirname -- \"$p\")\" && pwd)",
    ];

    let body = content.strip_suffix('\n')?;
    let lines: Vec<&str> = body.split('\n').collect();
    if lines.first().copied() != Some("#!/bin/sh") {
        return None;
    }

    let (expects_relative_target, allows_direct, exec_idx) =
        if lines.get(1).copied() == Some("basedir=$(dirname \"$0\")") {
            (true, false, 2usize)
        } else if lines.get(1..1 + SYMLINK_BASEDIR_LINES.len()) == Some(SYMLINK_BASEDIR_LINES) {
            let mut idx = 1 + SYMLINK_BASEDIR_LINES.len();
            let has_node_path = if let Some(node_path_line) = lines.get(idx).copied() {
                let valid_relative_node_path =
                    if node_path_line == "NODE_PATH=\"$basedir/..${NODE_PATH:+:$NODE_PATH}\"" {
                        true
                    } else if let Some(after) = node_path_line.strip_prefix(
                        "NODE_PATH=\"$basedir/..${NODE_PATH:+:$NODE_PATH}:$basedir/\"",
                    ) {
                        parse_posix_single_quoted_token(after).is_some_and(|(rel, rest)| {
                            rest.is_empty() && !rel.is_empty() && !rel.starts_with('/')
                        })
                    } else if let Some(after) = node_path_line
                        .strip_prefix("NODE_PATH=\"$basedir/..${NODE_PATH:+:$NODE_PATH}:\"")
                    {
                        parse_posix_single_quoted_token(after)
                            .is_some_and(|(abs, rest)| rest.is_empty() && abs.starts_with('/'))
                    } else {
                        false
                    };
                if valid_relative_node_path {
                    if lines.get(idx + 1).copied() != Some("export NODE_PATH") {
                        return None;
                    }
                    idx += 2;
                    true
                } else {
                    false
                }
            } else {
                false
            };
            (true, has_node_path, idx)
        } else {
            let mut idx = 1usize;
            let has_node_path = if let Some(after_prefix) = lines
                .get(idx)
                .copied()
                .and_then(|line| line.strip_prefix("NODE_PATH="))
            {
                let (node_path, tail) = parse_posix_single_quoted_token(after_prefix)?;
                let valid_tail = if tail == "${NODE_PATH:+:$NODE_PATH}" {
                    true
                } else if let Some(after_hidden) = tail.strip_prefix("${NODE_PATH:+:$NODE_PATH}:") {
                    parse_posix_single_quoted_token(after_hidden)
                        .is_some_and(|(abs, rest)| rest.is_empty() && abs.starts_with('/'))
                } else {
                    false
                };
                if !node_path.starts_with('/')
                    || !valid_tail
                    || lines.get(idx + 1).copied() != Some("export NODE_PATH")
                {
                    return None;
                }
                idx += 2;
                true
            } else {
                false
            };
            (false, has_node_path, idx)
        };

    if exec_idx + 1 != lines.len() {
        return None;
    }

    let mut rest = lines[exec_idx]
        .strip_prefix("exec ")?
        .strip_suffix(" \"$@\"")?;
    let mut prefix_tokens: Vec<String> = Vec::with_capacity(2);
    let target = loop {
        if let Some(after_basedir) = rest.strip_prefix("\"$basedir\"/") {
            if !expects_relative_target {
                return None;
            }
            let (rel, after) = parse_posix_single_quoted_token(after_basedir)?;
            if !after.is_empty() || rel.is_empty() || rel.starts_with('/') {
                return None;
            }
            break bin_dir.join(rel);
        }
        let (token, after) = parse_posix_single_quoted_token(rest)?;
        if after.is_empty() {
            if expects_relative_target || !token.starts_with('/') {
                return None;
            }
            break PathBuf::from(token);
        }
        if prefix_tokens.len() == 2 {
            return None;
        }
        prefix_tokens.push(token);
        rest = after.strip_prefix(' ')?;
    };

    let mut tokens = prefix_tokens.into_iter();
    let invocation = match (tokens.next(), tokens.next()) {
        (None, None) => {
            if !allows_direct {
                return None;
            }
            ParsedUnixWrapperInvocation::Direct
        }
        (Some(interpreter), None) => {
            if interpreter.is_empty() || interpreter.chars().any(char::is_whitespace) {
                return None;
            }
            ParsedUnixWrapperInvocation::Shebang {
                interpreter,
                arg: None,
            }
        }
        (Some(interpreter), Some(arg)) => {
            if interpreter.is_empty()
                || interpreter.chars().any(char::is_whitespace)
                || arg.is_empty()
                || arg.trim() != arg
                || arg.contains(['\r', '\n'])
            {
                return None;
            }
            ParsedUnixWrapperInvocation::Shebang {
                interpreter,
                arg: Some(arg),
            }
        }
        (None, Some(_)) => return None,
    };

    Some(ParsedUnixBinWrapper { target, invocation })
}

#[cfg(unix)]
fn read_target_unix_shebang(target: &Path) -> std::io::Result<Option<(String, Option<String>)>> {
    use std::io::Read as _;

    let mut file = std::fs::File::open(target)?;
    let mut buf = [0_u8; 512];
    let read = file.read(&mut buf)?;
    let bytes = &buf[..read];
    if !bytes.starts_with(b"#!") {
        return Ok(None);
    }
    let line_end = bytes.iter().position(|byte| *byte == b'\n').unwrap_or(read);
    let Ok(raw_shebang) = std::str::from_utf8(&bytes[2..line_end]) else {
        return Ok(None);
    };
    let shebang = raw_shebang.trim_end_matches('\r').trim();
    let mut parts = shebang.splitn(2, char::is_whitespace);
    let Some(interpreter) = parts.next().filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let arg = parts
        .next()
        .map(str::trim)
        .filter(|arg| !arg.is_empty())
        .map(str::to_string);
    Ok(Some((interpreter.to_string(), arg)))
}

#[cfg(unix)]
fn wrapper_invocation_matches_target(
    invocation: &ParsedUnixWrapperInvocation,
    target: &Path,
) -> bool {
    let ParsedUnixWrapperInvocation::Shebang { interpreter, arg } = invocation else {
        return true;
    };
    let metadata = match std::fs::metadata(target) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return interpreter.starts_with('/') && interpreter.len() > 1;
        }
        Err(_) => return false,
    };
    if !metadata.is_file() {
        return false;
    }
    match read_target_unix_shebang(target) {
        Ok(Some((target_interpreter, target_arg))) => {
            interpreter == &target_interpreter && arg == &target_arg
        }
        Ok(None) | Err(_) => false,
    }
}

fn remove_owned_bin_shim(
    directory: &cap_std::fs::Dir,
    shim_path: &Path,
    expected_target: &Path,
    track_freed_bytes: bool,
) -> Result<(bool, u64), LpmError> {
    let Ok(metadata) = shim_path.symlink_metadata() else {
        return Ok((false, 0));
    };
    let Some(expected_canonical) =
        crate::project_fs::canonicalize_with_missing_tail(expected_target)
    else {
        return Ok((false, 0));
    };

    if metadata.file_type().is_symlink() {
        let Ok(actual_target) = std::fs::read_link(shim_path) else {
            return Ok((false, 0));
        };
        let actual_abs = if actual_target.is_absolute() {
            actual_target
        } else {
            shim_path
                .parent()
                .unwrap_or_else(|| Path::new(""))
                .join(actual_target)
        };
        let Some(actual_canonical) = crate::project_fs::canonicalize_with_missing_tail(&actual_abs)
        else {
            return Ok((false, 0));
        };
        if actual_canonical != expected_canonical {
            return Ok((false, 0));
        }

        let freed_bytes = if track_freed_bytes { metadata.len() } else { 0 };
        directory.remove_file_or_symlink(shim_path.file_name().unwrap_or_default())?;
        return Ok((true, freed_bytes));
    }

    #[cfg(unix)]
    if metadata.is_file() {
        let Ok(content) =
            lpm_common::read_text_file_capped(shim_path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
        else {
            return Ok((false, 0));
        };
        let bin_dir = shim_path.parent().unwrap_or_else(|| Path::new(""));
        let Some(wrapper) = parse_generated_unix_bin_wrapper(&content, bin_dir) else {
            return Ok((false, 0));
        };
        let Some(actual_canonical) =
            crate::project_fs::canonicalize_with_missing_tail(&wrapper.target)
        else {
            return Ok((false, 0));
        };
        if actual_canonical != expected_canonical {
            return Ok((false, 0));
        }
        if !wrapper_invocation_matches_target(&wrapper.invocation, &actual_canonical) {
            return Ok((false, 0));
        }
        let freed_bytes = if track_freed_bytes { metadata.len() } else { 0 };
        directory.remove_file(shim_path.file_name().unwrap_or_default())?;
        return Ok((true, freed_bytes));
    }

    Ok((false, 0))
}

#[cfg(windows)]
fn remove_owned_cmd_shim(
    directory: &cap_std::fs::Dir,
    shim_path: &Path,
    expected_target: &Path,
    track_freed_bytes: bool,
) -> Result<(bool, u64), LpmError> {
    let Ok(metadata) = shim_path.symlink_metadata() else {
        return Ok((false, 0));
    };
    if !metadata.is_file() {
        return Ok((false, 0));
    }
    let Some(expected_canonical) =
        crate::project_fs::canonicalize_with_missing_tail(expected_target)
    else {
        return Ok((false, 0));
    };
    let Ok(content) =
        lpm_common::read_text_file_capped(shim_path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
    else {
        return Ok((false, 0));
    };
    let Some(actual_target) = generated_cmd_shim_target(&content) else {
        return Ok((false, 0));
    };
    // Shims name their target relative to their own directory.
    let actual_target = match actual_target.strip_prefix("%dp0%") {
        Some(relative) => shim_path
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .join(relative),
        None => PathBuf::from(actual_target),
    };
    let Some(actual_canonical) = crate::project_fs::canonicalize_with_missing_tail(&actual_target)
    else {
        return Ok((false, 0));
    };
    if actual_canonical != expected_canonical {
        return Ok((false, 0));
    }
    let freed_bytes = if track_freed_bytes { metadata.len() } else { 0 };
    directory.remove_file(shim_path.file_name().unwrap_or_default())?;
    Ok((true, freed_bytes))
}

/// The target an LPM-written `.cmd` shim runs: one that sets `%dp0%` in
/// [`lpm_common::symlink::WINDOWS_CMD_SHIM_PREAMBLE`] and names it from
/// there, or one from an earlier release, which spelled it out.
#[cfg(windows)]
fn generated_cmd_shim_target(content: &str) -> Option<&str> {
    match content.strip_prefix(lpm_common::symlink::WINDOWS_CMD_SHIM_PREAMBLE) {
        // Builds before this shape ran Node in an `IF EXIST` block after the
        // same preamble; one installed by them is still LPM's to remove.
        Some(body) => lpm_common::symlink::windows_node_cmd_shim_target(body)
            .or_else(|| lpm_common::symlink::windows_block_cmd_shim_target(body, "%dp0%node.exe")),
        None => lpm_common::symlink::windows_block_cmd_shim_target(content, "%~dp0\\node.exe"),
    }
}

fn remove_node_modules_entry_cached<'a>(
    project_dir: &Path,
    node_modules_dir: Option<&cap_std::fs::Dir>,
    scope_dirs: &mut HashMap<&'a str, Option<cap_std::fs::Dir>>,
    name: &'a str,
    track_freed_bytes: bool,
) -> Result<u64, LpmError> {
    validate_uninstall_name(name)?;
    let Some(node_modules_dir) = node_modules_dir else {
        return Ok(0);
    };
    let directory = if let Some(scope) = npm_scope_name(name) {
        if !scope_dirs.contains_key(scope) {
            let opened = crate::project_fs::open_directory(
                project_dir,
                &Path::new("node_modules").join(scope),
            )?;
            scope_dirs.insert(scope, opened);
        }
        match scope_dirs.get(scope).and_then(Option::as_ref) {
            Some(directory) => directory,
            None => return Ok(0),
        }
    } else {
        node_modules_dir
    };
    let entry_name = Path::new(name).file_name().map_or(Path::new(""), Path::new);
    Ok(crate::project_fs::remove_entry_counting_bytes(
        directory,
        entry_name,
        track_freed_bytes,
    )?)
}

fn cleanup_empty_scope_dirs(
    node_modules: &Path,
    removed: &[String],
    orphaned: &[PackageVersion],
) -> Result<usize, LpmError> {
    let mut scopes: Vec<&str> = removed
        .iter()
        .filter_map(|name| npm_scope_name(name))
        .chain(
            orphaned
                .iter()
                .filter_map(|package| npm_scope_name(&package.name)),
        )
        .collect();
    scopes.sort_unstable();
    scopes.dedup();

    let mut cleaned = 0usize;
    for scope in scopes {
        let relative = Path::new("node_modules").join(scope);
        let Some(directory) = crate::project_fs::open_directory(
            node_modules.parent().unwrap_or(node_modules),
            &relative,
        )?
        else {
            continue;
        };
        let mut entries = directory.entries()?;
        if entries.next().is_none() {
            drop(entries);
            directory.remove_open_dir()?;
            cleaned += 1;
        }
    }

    Ok(cleaned)
}

fn npm_scope_name(name: &str) -> Option<&str> {
    if !name.starts_with('@') {
        return None;
    }
    name.split_once('/').map(|(scope, _)| scope)
}

fn collect_manifest_dependency_specs(doc: &Value) -> HashMap<String, String> {
    let mut specs = HashMap::new();

    for section in ["dependencies", "devDependencies", "optionalDependencies"] {
        let Some(obj) = doc.get(section).and_then(Value::as_object) else {
            continue;
        };
        for (name, spec) in obj {
            if let Some(spec) = spec.as_str() {
                specs.insert(name.clone(), spec.to_string());
            }
        }
    }

    specs
}

fn collect_manifest_section(doc: &Value, section: &str) -> BTreeMap<String, String> {
    doc.get(section)
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(name, spec)| spec.as_str().map(|spec| (name.clone(), spec.to_string())))
        .collect()
}

fn catalog_name_from_spec(spec: &str) -> Option<&str> {
    let suffix = spec.trim().strip_prefix("catalog:")?;
    let name = suffix.trim();
    Some(if name.is_empty() { "default" } else { name })
}

fn record_catalog_ref_from_override(
    retained: &mut HashSet<(String, String)>,
    key: &str,
    val: &str,
) {
    if let Some(catalog) = catalog_name_from_spec(val)
        && let Ok(target) = lpm_resolver::override_selector_target_name(key)
    {
        retained.insert((catalog.to_string(), target));
    } else if let Some(alias) = lpm_resolver::ranges::parse_npm_alias(val)
        && let Some(catalog) = catalog_name_from_spec(&alias.range)
    {
        retained.insert((catalog.to_string(), alias.target));
    }
}

fn record_catalog_refs_from_package_extensions(
    retained: &mut HashSet<(String, String)>,
    ext_root: Option<&Value>,
) {
    let Some(ext_map) = ext_root.and_then(Value::as_object) else {
        return;
    };
    for ext_val in ext_map.values() {
        for section in ["dependencies", "optionalDependencies", "peerDependencies"] {
            let Some(deps) = ext_val.get(section).and_then(Value::as_object) else {
                continue;
            };
            for (pkg, spec) in deps {
                if let Some(spec_str) = spec.as_str() {
                    if let Some(catalog) = catalog_name_from_spec(spec_str) {
                        retained.insert((catalog.to_string(), pkg.clone()));
                    } else if let Some(alias) = lpm_resolver::ranges::parse_npm_alias(spec_str)
                        && let Some(catalog) = catalog_name_from_spec(&alias.range)
                    {
                        retained.insert((catalog.to_string(), alias.target));
                    }
                }
            }
        }
    }
}

fn collect_override_and_extension_catalog_refs_from_manifest(
    retained: &mut HashSet<(String, String)>,
    manifest: &Value,
) {
    for override_map in [
        manifest.get("overrides"),
        manifest.get("resolutions"),
        manifest.get("lpm").and_then(|l| l.get("overrides")),
        manifest.get("pnpm").and_then(|p| p.get("overrides")),
    ] {
        let Some(map) = override_map.and_then(Value::as_object) else {
            continue;
        };
        for (key, val) in map {
            if let Some(val_str) = val.as_str() {
                record_catalog_ref_from_override(retained, key, val_str);
            }
        }
    }
    record_catalog_refs_from_package_extensions(
        retained,
        manifest.get("lpm").and_then(|l| l.get("packageExtensions")),
    );
    record_catalog_refs_from_package_extensions(
        retained,
        manifest
            .get("pnpm")
            .and_then(|p| p.get("packageExtensions")),
    );
}

fn collect_override_and_extension_catalog_refs_from_workspace_root(
    retained: &mut HashSet<(String, String)>,
    root_pkg: &lpm_workspace::PackageJson,
) {
    for (key, val) in root_pkg
        .overrides
        .iter()
        .chain(root_pkg.resolutions.iter())
        .chain(
            root_pkg
                .lpm
                .as_ref()
                .into_iter()
                .flat_map(|lpm| lpm.overrides.iter()),
        )
        .chain(root_pkg.pnpm_overrides_map().iter())
    {
        record_catalog_ref_from_override(retained, key, val);
    }
    record_catalog_refs_from_package_extensions(retained, root_pkg.pnpm_package_extensions_value());
    if let Some(lpm) = root_pkg.lpm.as_ref() {
        record_catalog_refs_from_package_extensions(retained, lpm.package_extensions.as_ref());
        record_catalog_refs_from_package_extensions(
            retained,
            lpm.workspace_yaml_package_extensions.as_ref(),
        );
    }
}

fn collect_retained_catalog_references(
    importer: &lpm_lockfile::ImporterSnapshot,
    manifest: &Value,
    project_dir: Option<&Path>,
) -> HashSet<(String, String)> {
    let mut retained = HashSet::new();
    for (pkg, spec) in importer
        .dependencies
        .iter()
        .chain(importer.dev_dependencies.iter())
        .chain(importer.optional_dependencies.iter())
        .chain(importer.peer_dependencies.iter())
    {
        if let Some(catalog) = catalog_name_from_spec(spec) {
            retained.insert((catalog.to_string(), pkg.clone()));
        } else if let Some(alias) = lpm_resolver::ranges::parse_npm_alias(spec)
            && let Some(catalog) = catalog_name_from_spec(&alias.range)
        {
            retained.insert((catalog.to_string(), alias.target));
        }
    }
    collect_override_and_extension_catalog_refs_from_manifest(&mut retained, manifest);

    if let Some(dir) = project_dir {
        if let Ok(Some(ws)) = lpm_workspace::discover_workspace(dir) {
            collect_override_and_extension_catalog_refs_from_workspace_root(
                &mut retained,
                &ws.root_package,
            );
        } else if dir.join("pnpm-workspace.yaml").symlink_metadata().is_ok() {
            let mut standalone_pkg = lpm_workspace::PackageJson::default();
            if lpm_workspace::merge_standalone_pnpm_workspace_package_extensions(
                dir,
                &mut standalone_pkg,
            )
            .is_ok()
            {
                collect_override_and_extension_catalog_refs_from_workspace_root(
                    &mut retained,
                    &standalone_pkg,
                );
            }
        }
    }
    retained
}

fn prune_catalog_snapshots(
    catalogs: &mut lpm_lockfile::CatalogSnapshots,
    retained: &HashSet<(String, String)>,
) {
    catalogs.retain(|catalog_name, entries| {
        entries.retain(|pkg_name, _| retained.contains(&(catalog_name.clone(), pkg_name.clone())));
        !entries.is_empty()
    });
}

fn reconcile_importer_dependencies(
    lockfile: &mut lpm_lockfile::Lockfile,
    manifest: &Value,
    project_dir: Option<&Path>,
) {
    let lockfile_has_catalogs = !lockfile.catalogs.is_empty();
    let retained = {
        let Some(importer) = lockfile.importers.get_mut(".") else {
            return;
        };
        importer.dependencies = collect_manifest_section(manifest, "dependencies");
        importer.dev_dependencies = collect_manifest_section(manifest, "devDependencies");
        importer.optional_dependencies = collect_manifest_section(manifest, "optionalDependencies");
        importer.peer_dependencies = collect_manifest_section(manifest, "peerDependencies");
        if importer.catalog_resolutions.is_empty() && !lockfile_has_catalogs {
            return;
        }
        let retained = collect_retained_catalog_references(importer, manifest, project_dir);
        prune_catalog_snapshots(&mut importer.catalog_resolutions, &retained);
        retained
    };
    prune_catalog_snapshots(&mut lockfile.catalogs, &retained);
}

fn version_satisfies_peer_spec(name: &str, version: &str, peer_spec: &str) -> bool {
    let Ok(parsed_version) = lpm_resolver::NpmVersion::parse(version) else {
        return version == peer_spec;
    };
    let range_str = match lpm_resolver::Specifier::parse(peer_spec).ok() {
        Some(lpm_resolver::Specifier::SemverRange(range)) => range,
        Some(lpm_resolver::Specifier::NpmAlias { target, range }) if target == name => range,
        _ => return false,
    };
    lpm_resolver::NpmRange::parse(&range_str).is_ok_and(|range| range.satisfies(&parsed_version))
}

fn requested_range_for_locked_lookup(requested_spec: &str) -> Option<String> {
    match lpm_resolver::Specifier::parse(requested_spec).ok()? {
        lpm_resolver::Specifier::SemverRange(range) => Some(range),
        lpm_resolver::Specifier::NpmAlias { range, .. } => Some(range),
        _ => None,
    }
}

fn select_locked_package_for_requested_spec<'a>(
    candidates: &[&'a lpm_lockfile::LockedPackage],
    requested_spec: &str,
) -> Option<&'a lpm_lockfile::LockedPackage> {
    let requested_range = requested_range_for_locked_lookup(requested_spec)
        .and_then(|range| lpm_resolver::NpmRange::parse(&range).ok());
    let mut first_match: Option<&lpm_lockfile::LockedPackage> = None;
    let mut best_satisfying: Option<(lpm_resolver::NpmVersion, &lpm_lockfile::LockedPackage)> =
        None;
    let mut best_any: Option<(lpm_resolver::NpmVersion, &lpm_lockfile::LockedPackage)> = None;

    for &candidate in candidates {
        if first_match.is_none() {
            first_match = Some(candidate);
        }

        let Ok(version) = lpm_resolver::NpmVersion::parse(&candidate.version) else {
            continue;
        };

        let better_any = best_any.as_ref().is_none_or(|(best, _)| version > *best);
        if better_any {
            best_any = Some((version.clone(), candidate));
        }

        if let Some(range) = requested_range.as_ref()
            && range.satisfies(&version)
        {
            let better_satisfying = best_satisfying
                .as_ref()
                .is_none_or(|(best, _)| version > *best);
            if better_satisfying {
                best_satisfying = Some((version, candidate));
            }
        }
    }

    best_satisfying
        .map(|(_, candidate)| candidate)
        .or_else(|| best_any.map(|(_, candidate)| candidate))
        .or(first_match)
}

fn split_locked_dependency(entry: &str) -> Option<(&str, &str)> {
    let at = entry.rfind('@')?;
    (at > 0).then(|| (&entry[..at], &entry[at + 1..]))
}

fn locked_package_versions_from_lockfile(
    lockfile: Option<&lpm_lockfile::Lockfile>,
    packages: &[String],
    manifest_cache: &mut InstalledManifestCache,
) -> HashMap<String, String> {
    let mut versions = HashMap::with_capacity(packages.len());
    if let Some(lockfile) = lockfile {
        for name in packages {
            if let Some(root) = lockfile.root_resolutions.get(name) {
                versions.insert(name.clone(), root.version.clone());
                continue;
            }
            if let Some(version) = manifest_cache.version(name) {
                versions.insert(name.clone(), version);
                continue;
            }
            let canonical = lockfile.root_aliases.get(name).unwrap_or(name);
            let mut candidates = lockfile
                .packages
                .iter()
                .filter(|package| package.name == *canonical);
            if let Some(package) = candidates.next()
                && candidates.all(|candidate| candidate.version == package.version)
            {
                versions.insert(name.clone(), package.version.clone());
            }
        }
    }

    for name in packages {
        if versions.contains_key(name) {
            continue;
        }
        if let Some(version) = manifest_cache.version(name) {
            versions.insert(name.clone(), version);
        }
    }

    versions
}

#[cfg(test)]
fn node_modules_package_field(project_dir: &Path, package: &str, field: &str) -> Option<String> {
    let manifest_path = project_dir
        .join("node_modules")
        .join(package)
        .join("package.json");
    let content =
        lpm_common::read_text_file_capped(&manifest_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            .ok()?;
    let manifest: Value = serde_json::from_str(lpm_common::strip_utf8_bom_str(&content)).ok()?;
    manifest
        .get(field)
        .and_then(Value::as_str)
        .map(str::to_string)
}

#[derive(Debug, Default)]
struct LockfilePruneReport {
    lockfile_loaded: bool,
    removed_packages: Vec<PackageVersion>,
    retained_package_versions: HashSet<(String, String)>,
    retained_roots: HashSet<String>,
    removed_skill_packages: HashSet<String>,
    pending_patch_file_deletions: Vec<(PathBuf, PathBuf)>,
}

#[cfg(test)]
fn prune_lockfile_to_current_manifest(
    project_dir: &Path,
    removed: &[String],
) -> Result<LockfilePruneReport, LpmError> {
    let lockfile = workspace_lockfile::read_project(project_dir).ok();
    let mut manifest_cache = InstalledManifestCache::new(project_dir);
    prune_lockfile_with_state(project_dir, removed, None, lockfile, &mut manifest_cache)
}

fn prune_lockfile_with_state(
    project_dir: &Path,
    removed: &[String],
    updated_manifest: Option<&Value>,
    lockfile: Option<lpm_lockfile::Lockfile>,
    manifest_cache: &mut InstalledManifestCache,
) -> Result<LockfilePruneReport, LpmError> {
    let loaded_manifest;
    let manifest = match updated_manifest {
        Some(manifest) => manifest,
        None => {
            let manifest_path = project_dir.join("package.json");
            let manifest_content = lpm_common::read_text_file_capped(
                &manifest_path,
                lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            )?;
            loaded_manifest =
                serde_json::from_str(lpm_common::strip_utf8_bom_str(&manifest_content))
                    .map_err(|e| LpmError::PackageJson(e.to_string()))?;
            &loaded_manifest
        }
    };
    let mut direct_specs = collect_manifest_dependency_specs(manifest);
    // A workspace peer the install copies is a root of the graph too.
    let parsed_package =
        <lpm_workspace::PackageJson as serde::Deserialize>::deserialize(manifest).ok();
    if let Some(package) = parsed_package.as_ref() {
        for name in super::install::copied_workspace_peer_names(project_dir, package) {
            if let Some(spec) = package.peer_dependencies.get(&name) {
                direct_specs.entry(name).or_insert_with(|| spec.clone());
            }
        }
    }
    let mut retained_roots = direct_specs.keys().cloned().collect::<HashSet<_>>();

    let retained_skill_packages = direct_specs
        .iter()
        .map(|(name, spec)| {
            lpm_resolver::ranges::parse_npm_alias(spec)
                .map(|alias| alias.target)
                .or_else(|| {
                    spec.starts_with("catalog:")
                        .then(|| {
                            lockfile
                                .as_ref()
                                .and_then(|lockfile| lockfile.root_aliases.get(name))
                                .cloned()
                                .or_else(|| manifest_cache.name(name))
                        })
                        .flatten()
                })
                .unwrap_or_else(|| name.clone())
        })
        .collect::<HashSet<_>>();
    let removed_skill_packages = removed
        .iter()
        .map(|name| {
            lockfile
                .as_ref()
                .and_then(|lockfile| lockfile.root_aliases.get(name))
                .cloned()
                .or_else(|| manifest_cache.name(name))
                .unwrap_or_else(|| name.clone())
        })
        .filter(|name| name.starts_with("@lpm.dev/") && !retained_skill_packages.contains(name))
        .collect::<HashSet<_>>();
    let Some(mut lockfile) = lockfile else {
        warn_retained_patches_without_lockfile(project_dir, removed);
        return Ok(LockfilePruneReport {
            retained_roots,
            removed_skill_packages,
            ..LockfilePruneReport::default()
        });
    };
    reconcile_importer_dependencies(&mut lockfile, manifest, Some(project_dir));

    let exact_schema =
        lockfile.metadata.lockfile_version >= lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES;
    let mut auto_install_peers: Option<bool> = None;
    let existing_ambient: HashSet<String> =
        lockfile.ambient_peer_installs.iter().cloned().collect();
    let mut root_required_peer_specs: HashMap<String, String> = HashMap::new();
    let mut newly_ambient_root_peers: Vec<String> = Vec::new();
    if let Some(peers) = manifest.get("peerDependencies").and_then(Value::as_object) {
        let peer_meta = manifest
            .get("peerDependenciesMeta")
            .and_then(Value::as_object);
        for (name, value) in peers {
            let Some(spec) = value.as_str() else {
                continue;
            };
            let is_optional = peer_meta
                .and_then(|meta| meta.get(name))
                .and_then(|entry| entry.get("optional"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if is_optional || direct_specs.contains_key(name) {
                continue;
            }
            if existing_ambient.contains(name) {
                root_required_peer_specs.insert(name.clone(), spec.to_string());
                continue;
            }
            let allow_auto_install = *auto_install_peers.get_or_insert_with(|| {
                parsed_package.as_ref().map_or_else(
                    || {
                        lpm_cli_config::GlobalConfig::load()
                            .get_bool("auto-install-peers")
                            .unwrap_or(true)
                    },
                    |package| super::install::auto_install_peers_enabled(project_dir, package),
                )
            });
            if !allow_auto_install {
                continue;
            }
            let effective_spec = if let Some(catalog_name) = catalog_name_from_spec(spec) {
                lockfile
                    .importers
                    .get(".")
                    .and_then(|imp| imp.catalog_resolutions.get(catalog_name))
                    .and_then(|entries| entries.get(name))
                    .or_else(|| {
                        lockfile
                            .catalogs
                            .get(catalog_name)
                            .and_then(|entries| entries.get(name))
                    })
                    .map_or(spec, |entry| entry.specifier.as_str())
            } else {
                spec
            };
            let locked_version_satisfies = if exact_schema {
                lockfile.importers.contains_key(".")
                    && !lockfile.root_aliases.contains_key(name)
                    && lockfile.root_resolutions.get(name).is_some_and(|root| {
                        root.package == *name
                            && root.instance_id.is_some()
                            && version_satisfies_peer_spec(name, &root.version, effective_spec)
                    })
            } else {
                lockfile.packages.iter().any(|pkg| {
                    pkg.name == *name
                        && version_satisfies_peer_spec(name, &pkg.version, effective_spec)
                })
            };
            if locked_version_satisfies {
                root_required_peer_specs.insert(name.clone(), spec.to_string());
                newly_ambient_root_peers.push(name.clone());
            }
        }
    }
    if !newly_ambient_root_peers.is_empty() {
        lockfile
            .ambient_peer_installs
            .extend(newly_ambient_root_peers);
        lockfile.ambient_peer_installs.sort();
        lockfile.ambient_peer_installs.dedup();
    }

    if direct_specs.is_empty() && root_required_peer_specs.is_empty() {
        let removed_packages: Vec<PackageVersion> = lockfile
            .packages
            .iter()
            .map(|pkg| PackageVersion {
                name: pkg.name.clone(),
                version: pkg.version.clone(),
            })
            .collect();
        lockfile.packages.clear();
        lockfile.root_aliases.clear();
        lockfile.root_resolutions.clear();
        lockfile.ambient_peer_installs.clear();
        lockfile.removed_peers.clear();
        let mut pending_patch_file_deletions = Vec::new();
        if let Some((
            pre_patches,
            remaining_patches,
            allow_unused_patches,
            removed_keys,
            pending_deletions,
        )) = prune_stale_patched_dependencies(
            project_dir,
            removed,
            &removed_packages,
            &lockfile.packages,
            true,
        )? {
            reconcile_lockfile_patches(
                project_dir,
                &mut lockfile,
                &remaining_patches,
                allow_unused_patches,
            );
            sync_workspace_sibling_importer_patches(
                project_dir,
                &removed_keys,
                &pre_patches,
                &remaining_patches,
                allow_unused_patches,
            )?;
            pending_patch_file_deletions = pending_deletions;
        }
        workspace_lockfile::write(project_dir, lockfile)
            .map_err(|e| LpmError::Lockfile(e.to_string()))?;
        return Ok(LockfilePruneReport {
            lockfile_loaded: true,
            removed_packages,
            retained_package_versions: HashSet::new(),
            retained_roots,
            removed_skill_packages,
            pending_patch_file_deletions,
        });
    }

    let reachable_instances = if exact_schema {
        let linked_members = std::cell::OnceCell::new();
        let is_linked_member = |local: &str| {
            linked_members
                .get_or_init(|| {
                    <lpm_workspace::PackageJson as serde::Deserialize>::deserialize(manifest)
                        .map(|package| {
                            super::install::workspace_linked_dependency_names(project_dir, &package)
                        })
                        .unwrap_or_default()
                })
                .contains(local)
        };
        Some(
            exact_reachable_instances(
                &lockfile,
                &direct_specs,
                &root_required_peer_specs,
                &collect_manifest_section(manifest, "optionalDependencies"),
                is_linked_member,
            )
            .ok_or_else(|| {
                LpmError::Lockfile(
                    "current lockfile is missing an exact dependency target; run lpm install"
                        .to_string(),
                )
            })?,
        )
    } else {
        None
    };
    let legacy_keep_mask = if exact_schema {
        None
    } else {
        Some(legacy_reachable_mask(
            &lockfile,
            &direct_specs,
            &root_required_peer_specs,
        ))
    };

    let mut removed_packages = Vec::new();
    let mut keep_index = 0usize;
    lockfile.packages.retain(|package| {
        let index = keep_index;
        keep_index += 1;
        let keep = if let Some(reachable) = reachable_instances.as_ref() {
            package
                .instance_id
                .is_some_and(|instance_id| reachable.contains(&instance_id))
        } else {
            legacy_keep_mask
                .as_ref()
                .is_some_and(|mask| mask.get(index).copied().unwrap_or(false))
        };
        if !keep {
            removed_packages.push(PackageVersion {
                name: package.name.clone(),
                version: package.version.clone(),
            });
        }
        keep
    });
    if let Some(reachable) = reachable_instances.as_ref() {
        // Drop optional peer links pointing at ambient-only providers that no
        // longer have any required consumer after pruning.
        for package in &mut lockfile.packages {
            let mut removed_locals: HashSet<String> = HashSet::new();
            package.peer_targets.retain(|local, target_id| {
                let keep = reachable.contains(target_id);
                if !keep {
                    removed_locals.insert(local.clone());
                }
                keep
            });
            if !removed_locals.is_empty() {
                package
                    .peer_edges
                    .retain(|edge| !removed_locals.contains(&edge.local_name));
                package.peers.retain(|spec| {
                    spec.rsplit_once('@')
                        .is_none_or(|(name, _)| !removed_locals.contains(name))
                });
            }
        }
    }
    lockfile
        .root_aliases
        .retain(|local, _| direct_specs.contains_key(local));
    let kept_names = lockfile
        .packages
        .iter()
        .map(|package| package.name.as_str())
        .collect::<HashSet<_>>();
    let mut required_peer_targets: HashSet<&str> = root_required_peer_specs
        .keys()
        .map(String::as_str)
        .collect();
    for package in &lockfile.packages {
        if !package.peer_edges.is_empty() {
            for edge in &package.peer_edges {
                if !edge.optional {
                    required_peer_targets.insert(edge.target_name.as_str());
                }
            }
        } else {
            for spec in &package.peers {
                if let Some((name, _)) = spec.rsplit_once('@') {
                    required_peer_targets.insert(name);
                }
            }
        }
    }
    lockfile.ambient_peer_installs.retain(|name| {
        kept_names.contains(name.as_str())
            && required_peer_targets.contains(name.as_str())
            && lockfile.root_resolutions.get(name).is_none_or(|root| {
                root.instance_id.is_none_or(|id| {
                    reachable_instances
                        .as_ref()
                        .is_none_or(|reachable| reachable.contains(&id))
                })
            })
    });
    retained_roots.extend(lockfile.ambient_peer_installs.iter().cloned());
    lockfile.root_resolutions.retain(|local, root| {
        retained_roots.contains(local)
            && root.instance_id.is_none_or(|instance_id| {
                reachable_instances
                    .as_ref()
                    .is_none_or(|reachable| reachable.contains(&instance_id))
            })
    });
    if !lockfile.removed_peers.is_empty() {
        let kept_instances: HashSet<_> = lockfile
            .packages
            .iter()
            .filter_map(|package| package.instance_id)
            .collect();
        lockfile
            .removed_peers
            .retain(|instance_id, _| kept_instances.contains(instance_id));
    }

    let retained_package_versions: HashSet<(String, String)> = lockfile
        .packages
        .iter()
        .map(|package| (package.name.clone(), package.version.clone()))
        .collect();
    let mut pending_patch_file_deletions = Vec::new();
    if let Some((
        pre_patches,
        remaining_patches,
        allow_unused_patches,
        removed_keys,
        pending_deletions,
    )) = prune_stale_patched_dependencies(
        project_dir,
        removed,
        &removed_packages,
        &lockfile.packages,
        true,
    )? {
        reconcile_lockfile_patches(
            project_dir,
            &mut lockfile,
            &remaining_patches,
            allow_unused_patches,
        );
        sync_workspace_sibling_importer_patches(
            project_dir,
            &removed_keys,
            &pre_patches,
            &remaining_patches,
            allow_unused_patches,
        )?;
        pending_patch_file_deletions = pending_deletions;
    }

    workspace_lockfile::write(project_dir, lockfile)
        .map_err(|e| LpmError::Lockfile(e.to_string()))?;

    Ok(LockfilePruneReport {
        lockfile_loaded: true,
        removed_packages,
        retained_package_versions,
        retained_roots,
        removed_skill_packages,
        pending_patch_file_deletions,
    })
}

/// The package instances the current manifest's dependencies reach, or
/// `None` when a dependency has no exact root. A dependency the install
/// links to a workspace project's folder (`is_linked_member`) has none.
fn exact_reachable_instances(
    lockfile: &lpm_lockfile::Lockfile,
    direct_specs: &HashMap<String, String>,
    root_required_peer_specs: &HashMap<String, String>,
    optional_specs: &BTreeMap<String, String>,
    is_linked_member: impl Fn(&str) -> bool,
) -> Option<HashSet<lpm_common::PackageInstanceId>> {
    let package_index = lockfile
        .packages
        .iter()
        .filter_map(|package| package.instance_id.map(|id| (id, package)))
        .collect::<HashMap<_, _>>();
    let mut queue = std::collections::VecDeque::with_capacity(lockfile.packages.len());
    for local in direct_specs.keys() {
        match lockfile.root_resolutions.get(local) {
            Some(root) => queue.push_back(root.instance_id?),
            None if optional_specs.contains_key(local) || is_linked_member(local) => {}
            None => return None,
        }
    }
    for local in root_required_peer_specs.keys() {
        if let Some(root) = lockfile.root_resolutions.get(local)
            && let Some(instance_id) = root.instance_id
        {
            queue.push_back(instance_id);
        }
    }

    let ambient_only_instances: HashSet<lpm_common::PackageInstanceId> = lockfile
        .ambient_peer_installs
        .iter()
        .filter(|name| {
            !direct_specs.contains_key(*name) && !root_required_peer_specs.contains_key(*name)
        })
        .filter_map(|name| lockfile.root_resolutions.get(name)?.instance_id)
        .collect();

    let mut reachable = HashSet::with_capacity(lockfile.packages.len());
    while let Some(instance_id) = queue.pop_front() {
        if !reachable.insert(instance_id) {
            continue;
        }
        let package = package_index.get(&instance_id)?;
        queue.extend(package.dependency_targets.values().copied());
        let optional_peer_locals: HashSet<&str> = package
            .peer_edges
            .iter()
            .filter(|edge| edge.optional)
            .map(|edge| edge.local_name.as_str())
            .collect();
        for (local, &target_id) in &package.peer_targets {
            if optional_peer_locals.contains(local.as_str())
                && ambient_only_instances.contains(&target_id)
            {
                continue;
            }
            queue.push_back(target_id);
        }
    }
    Some(reachable)
}

fn legacy_reachable_mask(
    lockfile: &lpm_lockfile::Lockfile,
    direct_specs: &HashMap<String, String>,
    root_required_peer_specs: &HashMap<String, String>,
) -> Vec<bool> {
    let package_count = lockfile.packages.len();
    let mut package_index: HashMap<(&str, &str), &lpm_lockfile::LockedPackage> =
        HashMap::with_capacity(package_count);
    let mut by_name: HashMap<&str, Vec<&lpm_lockfile::LockedPackage>> =
        HashMap::with_capacity(package_count);
    for package in &lockfile.packages {
        package_index.insert((package.name.as_str(), package.version.as_str()), package);
        by_name
            .entry(package.name.as_str())
            .or_default()
            .push(package);
    }

    let mut queue: std::collections::VecDeque<(&str, &str)> =
        std::collections::VecDeque::with_capacity(
            direct_specs.len() + root_required_peer_specs.len(),
        );
    for (local, requested_spec) in direct_specs.iter().chain(root_required_peer_specs.iter()) {
        let target = lockfile
            .root_aliases
            .get(local)
            .map_or(local.as_str(), String::as_str);
        if let Some(candidates) = by_name.get(target)
            && let Some(candidate) =
                select_locked_package_for_requested_spec(candidates, requested_spec)
        {
            queue.push_back((candidate.name.as_str(), candidate.version.as_str()));
        }
    }

    let mut reachable: HashSet<(&str, &str)> = HashSet::with_capacity(package_count);
    while let Some(next) = queue.pop_front() {
        if !reachable.insert(next) {
            continue;
        }
        let Some(package) = package_index.get(&next) else {
            continue;
        };
        for dependency in package.dependencies.iter().chain(&package.peers) {
            let Some((local_name, version)) = split_locked_dependency(dependency) else {
                continue;
            };
            let target = package
                .alias_dependencies
                .iter()
                .find(|pair| pair[0] == local_name)
                .map_or(local_name, |pair| pair[1].as_str());
            let key = (target, version);
            if package_index.contains_key(&key) {
                queue.push_back(key);
            }
        }
    }

    lockfile
        .packages
        .iter()
        .map(|package| reachable.contains(&(package.name.as_str(), package.version.as_str())))
        .collect()
}

/// per-manifest uninstall helper.
///
/// Reads `pkg_json_path`, removes the requested package entries from
/// `dependencies`/`devDependencies`, and writes the manifest back atomically.
/// Does NOT touch the lockfile or `node_modules` — those are the caller's
/// job and happen per target at the manifest's own parent directory.
fn uninstall_from_manifest(
    pkg_json_path: &Path,
    packages: &[String],
    _json_output: bool,
) -> Result<(UninstallResult, Option<Value>), LpmError> {
    let content = match lpm_common::read_text_file_capped(
        pkg_json_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(content) => content,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => {
            return Err(LpmError::NotFound(format!(
                "no package.json at {}",
                pkg_json_path.display()
            )));
        }
        Err(error) => return Err(error.into()),
    };
    let mut doc: Value = serde_json::from_str(lpm_common::strip_utf8_bom_str(&content))
        .map_err(|e| LpmError::PackageJson(e.to_string()))?;

    let result = remove_from_manifest(&mut doc, packages);
    if result.removed.is_empty() {
        return Ok((result, None));
    }

    let updated = lpm_common::json_edit::format_json_like_original(&content, &doc)
        .map_err(|e| LpmError::PackageJson(e.to_string()))?;
    lpm_common::write_file_atomic(pkg_json_path, updated).map_err(|err| {
        LpmError::Io(std::io::Error::new(
            err.kind(),
            format!("{err} at path {}", pkg_json_path.display()),
        ))
    })?;
    Ok((result, Some(doc)))
}

fn manifest_allows_unused_patches(project_dir: &Path, doc: &Value) -> bool {
    if let Some(flag) = doc
        .get("lpm")
        .and_then(|lpm| lpm.get("allowUnusedPatches"))
        .and_then(Value::as_bool)
    {
        return flag;
    }
    if let Ok(Some(ws_root)) = lpm_workspace::find_workspace_root(project_dir)
        && !lpm_workspace::is_same_directory(&ws_root, project_dir)
        && let Ok(root_content) = lpm_common::read_text_file_capped(
            &ws_root.join("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        && let Ok(root_doc) =
            serde_json::from_str::<Value>(lpm_common::strip_utf8_bom_str(&root_content))
        && let Some(flag) = root_doc
            .get("lpm")
            .and_then(|lpm| lpm.get("allowUnusedPatches"))
            .and_then(Value::as_bool)
    {
        return flag;
    }
    false
}

type RemainingPatchState = (
    HashMap<String, lpm_workspace::PatchedDependencyEntry>,
    HashMap<String, lpm_workspace::PatchedDependencyEntry>,
    bool,
    Vec<String>,
    Vec<(PathBuf, PathBuf)>,
);

fn manifest_referenced_patch_paths(dir: &Path) -> Vec<(PathBuf, Option<PathBuf>)> {
    let mut paths = Vec::new();
    let mut push_raw = |raw_path: &str| {
        if let Ok(rel) = lpm_cli_install::patch_fs::validate_manifest_patch_path(raw_path) {
            let full = dir.join(rel);
            let canon = std::fs::canonicalize(&full).ok();
            paths.push((full, canon));
        }
    };
    let manifest_path = dir.join("package.json");
    if let Ok(content) =
        lpm_common::read_text_file_capped(&manifest_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
        && let Ok(doc) = serde_json::from_str::<Value>(lpm_common::strip_utf8_bom_str(&content))
    {
        if let Some(patches) = doc
            .get("lpm")
            .and_then(|lpm| lpm.get("patchedDependencies"))
            .and_then(Value::as_object)
        {
            for entry in patches.values() {
                if let Some(raw_path) = entry.get("path").and_then(Value::as_str) {
                    push_raw(raw_path);
                }
            }
        }
        if let Some(pnpm_patches) = doc
            .get("pnpm")
            .and_then(|pnpm| pnpm.get("patchedDependencies"))
            .and_then(Value::as_object)
        {
            for raw_path in pnpm_patches.values().filter_map(Value::as_str) {
                push_raw(raw_path);
            }
        }
    }
    if let Ok(yaml_settings) = lpm_workspace::read_pnpm_workspace_patch_settings(dir) {
        for raw_path in yaml_settings.patched_dependencies.values() {
            push_raw(raw_path);
        }
    }
    paths
}

fn delete_unreferenced_patch_files(
    pending: &[(PathBuf, PathBuf)],
    known_workspace: Option<&lpm_workspace::Workspace>,
) {
    if pending.is_empty() {
        return;
    }
    let known_scope_dirs: Option<Vec<PathBuf>> = known_workspace.map(|workspace| {
        let mut dirs = Vec::with_capacity(workspace.members.len() + 1);
        dirs.push(workspace.root.clone());
        for member in &workspace.members {
            dirs.push(member.path.clone());
        }
        dirs.sort();
        dirs.dedup();
        dirs
    });
    let mut workspace_dirs_cache: HashMap<PathBuf, Vec<PathBuf>> = HashMap::new();
    let mut referenced_cache: HashMap<PathBuf, Vec<(PathBuf, Option<PathBuf>)>> = HashMap::new();

    for (owner_dir, rel) in pending {
        let mut components = rel.components();
        let is_inside_patches = matches!(
            (components.next(), components.next()),
            (Some(std::path::Component::Normal(root)), Some(_)) if root == "patches"
        );
        if !is_inside_patches {
            continue;
        }
        let target_full = owner_dir.join(rel);
        let target_canon = std::fs::canonicalize(&target_full).ok();

        let scope_dirs = workspace_dirs_cache
            .entry(owner_dir.clone())
            .or_insert_with(|| {
                let mut dirs = vec![owner_dir.clone()];
                if let Some(known) = &known_scope_dirs {
                    dirs.extend(known.iter().cloned());
                } else if let Ok(Some(workspace)) = lpm_workspace::discover_workspace(owner_dir) {
                    dirs.push(workspace.root);
                    for member in workspace.members {
                        dirs.push(member.path);
                    }
                }
                dirs.sort();
                dirs.dedup();
                dirs
            });

        let still_referenced = scope_dirs.iter().any(|dir| {
            let refs = referenced_cache
                .entry(dir.clone())
                .or_insert_with(|| manifest_referenced_patch_paths(dir));
            refs.iter().any(|(other_full, other_canon)| {
                other_full == &target_full
                    || target_canon
                        .as_ref()
                        .zip(other_canon.as_ref())
                        .is_some_and(|(a, b)| a == b)
            })
        });

        if !still_referenced
            && let Ok(project_root) = lpm_cli_install::patch_fs::SafeRoot::open(owner_dir)
        {
            let _ = project_root.remove_regular_file(rel);
        }
    }
}

fn collect_workspace_member_used_root_patch_keys(
    project_dir: &Path,
    root_patches: &serde_json::Map<String, Value>,
) -> HashSet<String> {
    let mut used_root_keys = HashSet::new();
    let Ok(Some(workspace)) = lpm_workspace::discover_workspace(project_dir) else {
        return used_root_keys;
    };
    if !lpm_workspace::is_same_directory(&workspace.root, project_dir)
        || workspace.members.is_empty()
    {
        return used_root_keys;
    }

    let root_parsed: Vec<(String, lpm_cli_install::patch_engine::ParsedPatchKey)> = root_patches
        .keys()
        .filter_map(|key| {
            lpm_cli_install::patch_engine::parse_persisted_patch_key(key)
                .ok()
                .map(|parsed| (key.clone(), parsed))
        })
        .collect();
    if root_parsed.is_empty() {
        return used_root_keys;
    }

    for member in &workspace.members {
        if lpm_workspace::is_same_directory(&member.path, &workspace.root) {
            continue;
        }
        let member_pkg = lpm_workspace::read_package_json(&member.path.join("package.json")).ok();
        let member_own_patches: HashSet<String> = member_pkg
            .as_ref()
            .and_then(|pkg| pkg.lpm.as_ref())
            .map(|lpm| lpm.patched_dependencies.keys().cloned().collect())
            .unwrap_or_default();

        // Build effective patch entries for this member mirroring workspace
        // install precedence: member overrides identical selector keys from
        // the workspace root, and `PatchIndex::resolve` picks Exact > Range >
        // Unversioned.
        let mut effective_entries: Vec<(
            String,
            lpm_cli_install::patch_engine::ParsedPatchKey,
            bool,
        )> = Vec::new();
        for key in &member_own_patches {
            if let Ok(parsed) = lpm_cli_install::patch_engine::parse_persisted_patch_key(key) {
                effective_entries.push((key.clone(), parsed, false));
            }
        }
        for (key, parsed) in &root_parsed {
            if !member_own_patches.contains(key) {
                effective_entries.push((key.clone(), parsed.clone(), true));
            }
        }
        let patch_index = lpm_cli_install::patch_engine::PatchIndex::build(&effective_entries);

        // Read the member's live lockfile projection via `workspace_lockfile::read_project`
        // so any member already uninstalled earlier in the same multi-target batch
        // reflects its updated projection rather than stale disk state.
        if let Ok(projected) = workspace_lockfile::read_project(&member.path) {
            for pkg in &projected.packages {
                if let Ok(Some((winner_key, _, &is_from_root))) =
                    patch_index.resolve(&pkg.name, &pkg.version)
                    && is_from_root
                {
                    used_root_keys.insert(winner_key.to_string());
                }
            }
            continue;
        }

        // Unprojected-member fallback: inspect the member's live manifest on disk
        // and only treat a root selector as overridden when the member declares
        // the exact same selector key in its own `lpm.patchedDependencies`.
        if let Some(pkg) = member_pkg.as_ref() {
            let mut dep_names: HashSet<String> = HashSet::new();
            for (name, spec) in pkg
                .dependencies
                .iter()
                .chain(pkg.dev_dependencies.iter())
                .chain(pkg.optional_dependencies.iter())
                .chain(pkg.peer_dependencies.iter())
            {
                if let Some(alias) = lpm_resolver::ranges::parse_npm_alias(spec.trim()) {
                    dep_names.insert(alias.target);
                } else {
                    dep_names.insert(name.clone());
                }
            }
            for (key, parsed) in &root_parsed {
                if dep_names.contains(parsed.name()) && !member_own_patches.contains(key) {
                    used_root_keys.insert(key.clone());
                }
            }
        }
    }

    used_root_keys
}

fn prune_stale_patched_dependencies(
    project_dir: &Path,
    removed: &[String],
    removed_packages: &[PackageVersion],
    remaining_packages: &[lpm_lockfile::LockedPackage],
    had_lockfile: bool,
) -> Result<Option<RemainingPatchState>, LpmError> {
    let pkg_json_path = project_dir.join("package.json");
    let content = match lpm_common::read_text_file_capped(
        &pkg_json_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(content) => content,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut doc: Value = serde_json::from_str(lpm_common::strip_utf8_bom_str(&content))
        .map_err(|e| LpmError::PackageJson(e.to_string()))?;

    let allow_unused_patches = manifest_allows_unused_patches(project_dir, &doc);
    let Some(patched_obj) = doc
        .get("lpm")
        .and_then(|lpm| lpm.get("patchedDependencies"))
        .and_then(Value::as_object)
    else {
        return Ok(None);
    };
    if patched_obj.is_empty() {
        return Ok(None);
    }
    let pre_patches: HashMap<String, lpm_workspace::PatchedDependencyEntry> = doc
        .get("lpm")
        .and_then(|lpm| lpm.get("patchedDependencies"))
        .and_then(|value| serde_json::from_value(value.clone()).ok())
        .unwrap_or_default();

    let mut keys_to_remove = Vec::new();
    if !allow_unused_patches {
        let member_used_root_keys =
            collect_workspace_member_used_root_patch_keys(project_dir, patched_obj);
        let removed_names: HashSet<&str> = removed.iter().map(String::as_str).collect();
        for key in patched_obj.keys() {
            let Ok(parsed) = lpm_cli_install::patch_engine::parse_persisted_patch_key(key) else {
                continue;
            };
            let matches_remaining = remaining_packages
                .iter()
                .any(|pkg| parsed.matches(&pkg.name, &pkg.version));
            if had_lockfile && matches_remaining {
                continue;
            }
            if member_used_root_keys.contains(key.as_str()) {
                continue;
            }
            let matches_removed = if had_lockfile {
                removed_packages
                    .iter()
                    .any(|pkg| parsed.matches(&pkg.name, &pkg.version))
                    || removed_names.contains(parsed.name())
            } else {
                removed_names.contains(parsed.name())
            };
            if matches_removed {
                keys_to_remove.push(key.clone());
            }
        }
    }

    if !keys_to_remove.is_empty() {
        let mut removed_patch_paths: Vec<PathBuf> = Vec::new();
        let mut remaining_patch_paths: Vec<PathBuf> = Vec::new();
        if let Some(lpm_obj) = doc.get_mut("lpm").and_then(Value::as_object_mut) {
            if let Some(patches_map) = lpm_obj
                .get_mut("patchedDependencies")
                .and_then(Value::as_object_mut)
            {
                for key in &keys_to_remove {
                    if let Some(removed_entry) = patches_map.shift_remove(key)
                        && let Some(raw_path) = removed_entry.get("path").and_then(Value::as_str)
                        && let Ok(rel) =
                            lpm_cli_install::patch_fs::validate_manifest_patch_path(raw_path)
                    {
                        removed_patch_paths.push(rel);
                    }
                }
                for entry in patches_map.values() {
                    if let Some(raw_path) = entry.get("path").and_then(Value::as_str)
                        && let Ok(rel) =
                            lpm_cli_install::patch_fs::validate_manifest_patch_path(raw_path)
                    {
                        remaining_patch_paths.push(rel);
                    }
                }
                if patches_map.is_empty() {
                    lpm_obj.shift_remove("patchedDependencies");
                }
            }
            if lpm_obj.is_empty()
                && let Some(root_obj) = doc.as_object_mut()
            {
                root_obj.shift_remove("lpm");
            }
        }
        let updated = lpm_common::json_edit::format_json_like_original(&content, &doc)
            .map_err(|e| LpmError::PackageJson(e.to_string()))?;
        lpm_common::write_file_atomic(&pkg_json_path, updated).map_err(|err| {
            LpmError::Io(std::io::Error::new(
                err.kind(),
                format!("{err} at path {}", pkg_json_path.display()),
            ))
        })?;
        let mut pending_deletions = Vec::new();
        for rel in removed_patch_paths {
            let still_referenced_locally = remaining_patch_paths.iter().any(|other| {
                other == &rel
                    || project_dir
                        .join(other)
                        .canonicalize()
                        .ok()
                        .zip(project_dir.join(&rel).canonicalize().ok())
                        .is_some_and(|(a, b)| a == b)
            });
            if !still_referenced_locally {
                pending_deletions.push((project_dir.to_path_buf(), rel));
            }
        }
        let remaining_patches_empty = doc
            .get("lpm")
            .and_then(|lpm| lpm.get("patchedDependencies"))
            .and_then(Value::as_object)
            .is_none_or(serde_json::Map::is_empty);
        if remaining_patches_empty {
            let _ = lpm_cli_install::patch_state::delete_state(project_dir);
        } else if let Some(mut state) = lpm_cli_install::patch_state::read_state(project_dir) {
            let removed_keys: HashSet<&str> = keys_to_remove.iter().map(String::as_str).collect();
            state
                .applied
                .retain(|hit| !removed_keys.contains(hit.raw_key.as_str()));
            if state.applied.is_empty() {
                let _ = lpm_cli_install::patch_state::delete_state(project_dir);
            } else {
                let _ = lpm_cli_install::patch_state::write_state(project_dir, &state);
            }
        }
        let list = keys_to_remove
            .iter()
            .map(|k| lpm_common::sanitize_terminal_inline(k))
            .collect::<Vec<_>>()
            .join(", ");
        tracing::info!("removed unused patch registration(s) from package.json: {list}");
        let remaining_patches: HashMap<String, lpm_workspace::PatchedDependencyEntry> = doc
            .get("lpm")
            .and_then(|lpm| lpm.get("patchedDependencies"))
            .and_then(|value| serde_json::from_value(value.clone()).ok())
            .unwrap_or_default();
        return Ok(Some((
            pre_patches,
            remaining_patches,
            allow_unused_patches,
            keys_to_remove,
            pending_deletions,
        )));
    }

    let remaining_patches: HashMap<String, lpm_workspace::PatchedDependencyEntry> = doc
        .get("lpm")
        .and_then(|lpm| lpm.get("patchedDependencies"))
        .and_then(|value| serde_json::from_value(value.clone()).ok())
        .unwrap_or_default();

    Ok(Some((
        pre_patches,
        remaining_patches,
        allow_unused_patches,
        Vec::new(),
        Vec::new(),
    )))
}

fn warn_retained_patches_without_lockfile(project_dir: &Path, removed: &[String]) {
    if removed.is_empty() {
        return;
    }
    let pkg_json_path = project_dir.join("package.json");
    let Ok(content) =
        lpm_common::read_text_file_capped(&pkg_json_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    else {
        return;
    };
    let Ok(doc) = serde_json::from_str::<Value>(lpm_common::strip_utf8_bom_str(&content)) else {
        return;
    };
    let Some(patched_obj) = doc
        .get("lpm")
        .and_then(|lpm| lpm.get("patchedDependencies"))
        .and_then(Value::as_object)
    else {
        return;
    };
    let removed_names: HashSet<&str> = removed.iter().map(String::as_str).collect();
    let matching: Vec<String> = patched_obj
        .keys()
        .filter(|key| {
            lpm_cli_install::patch_engine::parse_persisted_patch_key(key)
                .ok()
                .is_some_and(|parsed| removed_names.contains(parsed.name()))
        })
        .cloned()
        .collect();
    if !matching.is_empty() {
        let list = matching
            .iter()
            .map(|k| lpm_common::sanitize_terminal_inline(k))
            .collect::<Vec<_>>()
            .join(", ");
        crate::output::warn(&format!(
            "kept lpm.patchedDependencies entry ({list}) because lpm.lock is unavailable to verify whether another dependency still requires it"
        ));
    }
}

fn reconcile_lockfile_patches(
    project_dir: &Path,
    lockfile: &mut lpm_lockfile::Lockfile,
    remaining_patches: &HashMap<String, lpm_workspace::PatchedDependencyEntry>,
    allow_unused_patches: bool,
) {
    let mut effective_patches: HashMap<String, lpm_workspace::PatchedDependencyEntry> =
        if let Ok(Some(workspace)) = lpm_workspace::discover_workspace(project_dir)
            && !lpm_workspace::is_same_directory(&workspace.root, project_dir)
            && let Ok(root_pkg) =
                lpm_workspace::read_package_json(&workspace.root.join("package.json"))
            && let Some(lpm) = root_pkg.lpm
        {
            lpm.patched_dependencies
        } else {
            HashMap::new()
        };
    for (key, entry) in remaining_patches {
        effective_patches.insert(key.clone(), entry.clone());
    }
    lockfile
        .patches
        .retain(|key, _| effective_patches.contains_key(key));
    if let Some(importer) = lockfile.importers.get_mut(".") {
        importer.patches_fingerprint = (!effective_patches.is_empty())
            .then(|| lpm_cli_install::patch_state::compute_fingerprint(&effective_patches));
        importer.allow_unused_patches =
            (allow_unused_patches && !effective_patches.is_empty()).then_some(true);
    }
}

/// When workspace-root uninstall prunes root-owned `lpm.patchedDependencies`
/// selectors, remove those deleted selectors from every sibling workspace
/// member's lockfile projection (unless that member declares the same selector
/// locally) and recompute each affected member's `patches_fingerprint` when
/// its prior fingerprint matched pre-uninstall effective patches so `lpm ci`
/// stays valid without masking unrelated pending member edits.
fn sync_workspace_sibling_importer_patches(
    project_dir: &Path,
    removed_root_keys: &[String],
    pre_root_patches: &HashMap<String, lpm_workspace::PatchedDependencyEntry>,
    remaining_root_patches: &HashMap<String, lpm_workspace::PatchedDependencyEntry>,
    root_allow_unused: bool,
) -> Result<(), LpmError> {
    if removed_root_keys.is_empty() {
        return Ok(());
    }
    let Ok(Some(workspace)) = lpm_workspace::discover_workspace(project_dir) else {
        return Ok(());
    };
    if !lpm_workspace::is_same_directory(&workspace.root, project_dir)
        || workspace.members.is_empty()
    {
        return Ok(());
    }

    for member in &workspace.members {
        if lpm_workspace::is_same_directory(&member.path, &workspace.root) {
            continue;
        }
        let Ok(mut member_lockfile) = workspace_lockfile::read_project(&member.path) else {
            continue;
        };
        let member_pkg_path = member.path.join("package.json");
        let Ok(member_content) = lpm_common::read_text_file_capped(
            &member_pkg_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        ) else {
            continue;
        };
        let Ok(member_doc) =
            serde_json::from_str::<Value>(lpm_common::strip_utf8_bom_str(&member_content))
        else {
            continue;
        };
        let member_own_patches: HashMap<String, lpm_workspace::PatchedDependencyEntry> =
            match member_doc
                .get("lpm")
                .and_then(|lpm| lpm.get("patchedDependencies"))
            {
                Some(value) => match serde_json::from_value(value.clone()) {
                    Ok(parsed) => parsed,
                    Err(_) => continue,
                },
                None => HashMap::new(),
            };

        let mut pre_effective_patches = pre_root_patches.clone();
        for (key, entry) in &member_own_patches {
            pre_effective_patches.insert(key.clone(), entry.clone());
        }
        let expected_pre_fingerprint = (!pre_effective_patches.is_empty())
            .then(|| lpm_cli_install::patch_state::compute_fingerprint(&pre_effective_patches));

        let mut effective_patches = remaining_root_patches.clone();
        for (key, entry) in &member_own_patches {
            effective_patches.insert(key.clone(), entry.clone());
        }

        let mut changed = false;
        for removed_key in removed_root_keys {
            if !member_own_patches.contains_key(removed_key)
                && member_lockfile.patches.remove(removed_key).is_some()
            {
                changed = true;
            }
        }
        let member_allow_unused = member_doc
            .get("lpm")
            .and_then(|lpm| lpm.get("allowUnusedPatches"))
            .and_then(Value::as_bool)
            .unwrap_or(root_allow_unused);
        let next_fingerprint = (!effective_patches.is_empty())
            .then(|| lpm_cli_install::patch_state::compute_fingerprint(&effective_patches));
        let next_allow_unused =
            (member_allow_unused && !effective_patches.is_empty()).then_some(true);
        if let Some(importer) = member_lockfile.importers.get_mut(".") {
            // Only advance the member's recorded fingerprint when its prior
            // fingerprint matched the pre-uninstall effective patch set; if the
            // member already had unrelated pending manifest edits, keep the
            // fingerprint stale so the next mutable install reconciles them.
            if importer.patches_fingerprint == expected_pre_fingerprint
                && importer.patches_fingerprint != next_fingerprint
            {
                importer.patches_fingerprint = next_fingerprint;
                changed = true;
            }
            if importer.allow_unused_patches != next_allow_unused {
                importer.allow_unused_patches = next_allow_unused;
                changed = true;
            }
        }
        if changed {
            workspace_lockfile::write(&member.path, member_lockfile)
                .map_err(|e| LpmError::Lockfile(e.to_string()))?;
        }
    }

    Ok(())
}

/// Legacy single-project uninstall — thin wrapper around
/// [`uninstall_from_manifest`] + [`cleanup_removed_packages_with_state`]. Production
/// callers go through [`run`] which uses the per-target helpers directly.
/// Kept as a stable internal helper that the existing pre-existing test
/// suite exercises end-to-end.
#[allow(dead_code)] // used by tests; production callers use the per-target helpers
fn uninstall_from_project(
    project_dir: &Path,
    packages: &[String],
    json_output: bool,
) -> Result<UninstallResult, LpmError> {
    let pkg_json_path = project_dir.join("package.json");
    let (result, updated_doc) = uninstall_from_manifest(&pkg_json_path, packages, json_output)?;
    if !result.removed.is_empty() {
        let lockfile = workspace_lockfile::read_project(project_dir).ok();
        let mut manifest_cache = InstalledManifestCache::new(project_dir);
        let direct_versions = locked_package_versions_from_lockfile(
            lockfile.as_ref(),
            &result.removed,
            &mut manifest_cache,
        );
        let mut cleanup = cleanup_removed_packages_with_state(
            project_dir,
            &result.removed,
            &direct_versions,
            updated_doc.as_ref(),
            lockfile,
            &mut manifest_cache,
            !json_output,
            true,
        )?;
        if let Some(shared) = cleanup.deferred_shared_prune.take() {
            let _ = lpm_linker::v2::finalize_shared_workspace_store_prune(
                &shared.workspace_root,
                &[project_dir.to_path_buf()],
                &shared.dropped_keys,
                shared.strict_hoist,
                !json_output,
            )?;
        }
        delete_unreferenced_patch_files(&cleanup.pending_patch_file_deletions, None);
    }
    Ok(result)
}

struct PreUninstallFreshness {
    member_dir: PathBuf,
    manifest_path: PathBuf,
    lockfile_path: PathBuf,
    original_install_hash: String,
    pre_pkg_content: String,
    pre_lock_content: String,
}

struct ParsedLockfileEntry {
    raw: String,
    parsed: Option<lpm_lockfile::Lockfile>,
    canonical_lock_dir: Option<PathBuf>,
}

#[derive(Default)]
struct ParsedLockfileCache {
    entries: HashMap<PathBuf, ParsedLockfileEntry>,
    #[cfg(test)]
    parse_count: usize,
}

impl ParsedLockfileCache {
    fn read_lockfile_content_for_install_hash(
        &mut self,
        project_dir: &Path,
        lockfile_path: &Path,
    ) -> Option<String> {
        if !self.entries.contains_key(lockfile_path) {
            let raw = lpm_common::read_text_file_capped(
                lockfile_path,
                lpm_lockfile::TOML_LOCKFILE_SIZE_CAP_BYTES,
            )
            .ok()?;
            let lockfile_dir = lockfile_path.parent()?;
            let parsed = lpm_lockfile::Lockfile::from_toml(&raw)
                .ok()
                .filter(lpm_lockfile::Lockfile::has_workspace_projections);
            let canonical_lock_dir = parsed
                .as_ref()
                .and_then(|_| std::fs::canonicalize(lockfile_dir).ok());
            #[cfg(test)]
            {
                self.parse_count += 1;
            }
            self.entries.insert(
                lockfile_path.to_path_buf(),
                ParsedLockfileEntry {
                    raw,
                    parsed,
                    canonical_lock_dir,
                },
            );
        }
        let entry = self.entries.get(lockfile_path)?;
        let lockfile_dir = lockfile_path.parent()?;
        if let Some(lockfile) = entry.parsed.as_ref() {
            let importer = if lpm_workspace::is_same_directory(project_dir, lockfile_dir) {
                ".".to_string()
            } else {
                let canon_proj = std::fs::canonicalize(project_dir).ok()?;
                let canon_root = entry.canonical_lock_dir.as_deref()?;
                canon_proj
                    .strip_prefix(canon_root)
                    .ok()?
                    .to_string_lossy()
                    .replace('\\', "/")
            };
            if let Ok(projected) = lockfile.project_importer(&importer)
                && let Ok(toml) = projected.to_toml()
            {
                return Some(toml);
            }
        }
        Some(entry.raw.clone())
    }

    fn invalidate(&mut self, lockfile_path: &Path) {
        self.entries.remove(lockfile_path);
    }
}

fn capture_pre_uninstall_manifest_state(
    member_dir: &Path,
    manifest_path: &Path,
) -> Option<(String, String, PathBuf)> {
    let original_install_hash = lpm_common::read_text_file_capped(
        &member_dir.join(".lpm").join("install-hash"),
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    )
    .ok()?;
    let pre_pkg_content =
        lpm_common::read_text_file_capped(manifest_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            .ok()?;
    let lockfile_path = workspace_lockfile::active_lockfile_path(member_dir);
    Some((original_install_hash, pre_pkg_content, lockfile_path))
}

fn finish_pre_uninstall_freshness(
    member_dir: &Path,
    manifest_path: &Path,
    pre_state: Option<(String, String, PathBuf)>,
    lockfile_cache: &mut ParsedLockfileCache,
) -> Option<PreUninstallFreshness> {
    let (original_install_hash, pre_pkg_content, lockfile_path) = pre_state?;
    let pre_lock_content =
        lockfile_cache.read_lockfile_content_for_install_hash(member_dir, &lockfile_path)?;
    Some(PreUninstallFreshness {
        member_dir: member_dir.to_path_buf(),
        manifest_path: manifest_path.to_path_buf(),
        lockfile_path,
        original_install_hash,
        pre_pkg_content,
        pre_lock_content,
    })
}

fn try_refresh_untouched_workspace_dir_after_uninstall(
    dir: &Path,
    lockfile_cache: &mut ParsedLockfileCache,
) {
    let manifest_path = dir.join("package.json");
    let Some(pre_state) = capture_pre_uninstall_manifest_state(dir, &manifest_path) else {
        return;
    };
    let Some(snapshot) =
        finish_pre_uninstall_freshness(dir, &manifest_path, Some(pre_state), lockfile_cache)
    else {
        return;
    };
    let _ = lpm_cli_install::install_state::refresh_install_hash_from_snapshot_after_uninstall(
        &snapshot.member_dir,
        &snapshot.original_install_hash,
        &snapshot.lockfile_path,
        &snapshot.pre_pkg_content,
        &snapshot.pre_lock_content,
        &snapshot.pre_pkg_content,
        &snapshot.pre_lock_content,
    );
}

fn try_refresh_install_hash_after_uninstall(
    snapshot: &PreUninstallFreshness,
    lockfile_cache: &mut ParsedLockfileCache,
) {
    let Ok(post_pkg_content) = lpm_common::read_text_file_capped(
        &snapshot.manifest_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) else {
        return;
    };
    let Some(post_lock_content) = lockfile_cache
        .read_lockfile_content_for_install_hash(&snapshot.member_dir, &snapshot.lockfile_path)
    else {
        return;
    };
    let _ = lpm_cli_install::install_state::refresh_install_hash_from_snapshot_after_uninstall(
        &snapshot.member_dir,
        &snapshot.original_install_hash,
        &snapshot.lockfile_path,
        &snapshot.pre_pkg_content,
        &snapshot.pre_lock_content,
        &post_pkg_content,
        &post_lock_content,
    );
}

fn uninstall_selected_targets(
    member_manifests: &[PathBuf],
    packages: &[String],
    json_output: bool,
) -> Result<UninstallBatchResult, LpmError> {
    let mut removed = Vec::new();
    let mut not_found = Vec::new();
    let mut kept_in_other_sections: BTreeMap<String, Vec<&'static str>> = BTreeMap::new();
    let mut removed_versions = HashMap::new();
    let mut orphaned = Vec::new();
    let mut cleaned_empty_dirs = 0usize;
    let mut freed_bytes = 0u64;
    let mut pending_patch_file_deletions = Vec::new();
    let mut deferred_shared_prunes: HashMap<PathBuf, (Vec<PathBuf>, Vec<String>, bool)> =
        HashMap::new();
    let mut freshness_snapshots: Vec<PreUninstallFreshness> = Vec::new();

    // Process workspace members before the workspace root so that when the
    // workspace root evaluates root-owned `lpm.patchedDependencies`, every
    // member in this multi-target batch has already updated its manifest and
    // lockfile projection.
    let mut ordered_manifests: Vec<&PathBuf> = member_manifests.iter().collect();
    if ordered_manifests.len() > 1
        && let Some(first) = ordered_manifests.first()
        && let Ok(Some(ws_root)) = lpm_workspace::find_workspace_root(
            crate::commands::install_targets::install_root_for(first),
        )
    {
        ordered_manifests.sort_by_key(|manifest| {
            let dir = crate::commands::install_targets::install_root_for(manifest);
            usize::from(lpm_workspace::is_same_directory(dir, &ws_root))
        });
    }

    let mut pre_lockfile_cache = ParsedLockfileCache::default();
    for manifest_path in ordered_manifests {
        let member_dir = crate::commands::install_targets::install_root_for(manifest_path);
        let pre_manifest_state = capture_pre_uninstall_manifest_state(member_dir, manifest_path);
        let (per_member, updated_doc) =
            uninstall_from_manifest(manifest_path, packages, json_output)?;

        if !per_member.removed.is_empty() {
            let pre_freshness = finish_pre_uninstall_freshness(
                member_dir,
                manifest_path,
                pre_manifest_state,
                &mut pre_lockfile_cache,
            );
            let lockfile = workspace_lockfile::read_project(member_dir).ok();
            let mut manifest_cache = InstalledManifestCache::new(member_dir);
            let per_member_versions = locked_package_versions_from_lockfile(
                lockfile.as_ref(),
                &per_member.removed,
                &mut manifest_cache,
            );
            removed_versions.extend(per_member_versions.clone());
            let cleanup = cleanup_removed_packages_with_state(
                member_dir,
                &per_member.removed,
                &per_member_versions,
                updated_doc.as_ref(),
                lockfile,
                &mut manifest_cache,
                !json_output,
                false,
            )?;
            orphaned.extend(cleanup.orphaned);
            cleaned_empty_dirs += cleanup.cleaned_empty_dirs;
            freed_bytes = freed_bytes.saturating_add(cleanup.freed_bytes);
            pending_patch_file_deletions.extend(cleanup.pending_patch_file_deletions);
            if let Some(shared) = cleanup.deferred_shared_prune {
                let entry = deferred_shared_prunes
                    .entry(shared.workspace_root)
                    .or_default();
                entry.0.push(member_dir.to_path_buf());
                entry.1.extend(shared.dropped_keys);
                entry.2 |= shared.strict_hoist;
            }
            pre_lockfile_cache.invalidate(&workspace_lockfile::active_lockfile_path(member_dir));
            if let Some(snapshot) = pre_freshness {
                pre_lockfile_cache.invalidate(&snapshot.lockfile_path);
                freshness_snapshots.push(snapshot);
            }
        }

        removed.extend(per_member.removed);
        not_found.extend(per_member.not_found);
        for (name, sections) in per_member.kept_in_other_sections {
            let entry = kept_in_other_sections.entry(name).or_default();
            for section in sections {
                if !entry.contains(&section) {
                    entry.push(section);
                }
            }
        }
    }

    for (workspace_root, (extra_importers, dropped_keys, strict_hoist)) in deferred_shared_prunes {
        let shared_bytes = lpm_linker::v2::finalize_shared_workspace_store_prune(
            &workspace_root,
            &extra_importers,
            &dropped_keys,
            strict_hoist,
            !json_output,
        )?;
        freed_bytes = freed_bytes.saturating_add(shared_bytes);
    }

    let removed_set: HashSet<&str> = removed.iter().map(String::as_str).collect();
    not_found.retain(|name| {
        !removed_set.contains(name.as_str()) && !kept_in_other_sections.contains_key(name)
    });

    removed.sort();
    removed.dedup();
    not_found.sort();
    not_found.dedup();
    orphaned.sort();
    orphaned.dedup();

    Ok(UninstallBatchResult {
        removed,
        not_found,
        kept_in_other_sections,
        removed_versions,
        orphaned,
        cleaned_empty_dirs,
        freed_bytes,
        pending_patch_file_deletions,
        freshness_snapshots,
    })
}

#[derive(Clone)]
struct SwiftUninstallProject {
    manifest_path: PathBuf,
    resolve_dir: PathBuf,
    wrapper: bool,
}

struct PartitionedUninstallTargets {
    js_manifests: Vec<PathBuf>,
    js_roots: Vec<PathBuf>,
    swift_projects: Vec<SwiftUninstallProject>,
    reported_manifests: Vec<PathBuf>,
}

fn manifest_contains_swift_identity_literal(content: &str, identities: &[(usize, String)]) -> bool {
    let bytes = content.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if bytes[i] == b'"' {
            let start = i + 1;
            i += 1;
            let mut escaped = false;
            while i < bytes.len() {
                if escaped {
                    escaped = false;
                    i += 1;
                } else if bytes[i] == b'\\' {
                    escaped = true;
                    i += 1;
                } else if bytes[i] == b'"' {
                    let literal = &content[start..i];
                    if identities
                        .iter()
                        .any(|(_, se0292_id)| literal == se0292_id.as_str())
                    {
                        return true;
                    }
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        i += 1;
    }
    false
}

fn dir_swift_manifests_mention_any_identity(dir: &Path, identities: &[(usize, String)]) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let is_manifest = name_str == "Package.swift"
            || (name_str.starts_with("Package@swift-") && name_str.ends_with(".swift"));
        if !is_manifest {
            continue;
        }
        if let Ok(content) = crate::swift_manifest::read_managed_text(&entry.path(), name_str)
            && manifest_contains_swift_identity_literal(&content, identities)
        {
            return true;
        }
    }
    false
}

fn package_json_declares_all_packages(manifest_path: &Path, packages: &[String]) -> bool {
    let Ok(content) =
        lpm_common::read_text_file_capped(manifest_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    else {
        return false;
    };
    let Ok(doc) =
        serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&content))
    else {
        return false;
    };
    let sections = ["dependencies", "devDependencies"];
    packages.iter().all(|pkg| {
        sections.iter().any(|section| {
            doc.get(section)
                .and_then(serde_json::Value::as_object)
                .is_some_and(|map| map.contains_key(pkg))
        })
    })
}

fn partition_uninstall_targets(
    member_manifests: &[PathBuf],
    packages: &[String],
) -> Result<PartitionedUninstallTargets, LpmError> {
    let swift_identities = swift_uninstall_identities(packages);
    let has_swift_request = !swift_identities.is_empty();
    let mut cached_tools: Option<lpm_registry::SwiftToolsVersion> = None;
    let mut js_manifests = Vec::new();
    let mut js_roots = Vec::new();
    let mut swift_projects = Vec::new();
    let mut reported_manifests = Vec::new();

    for manifest in member_manifests {
        let root = crate::commands::install_targets::install_root_for(manifest).to_path_buf();
        let has_js = manifest.is_file();
        let mut swift_project: Option<SwiftUninstallProject> = None;

        if has_swift_request {
            if crate::swift_manifest::project::has_swift_manifest_in_dir(&root) {
                // In mixed JS+Swift repos, only probe the Swift toolchain when at least
                // one Swift manifest actually references a requested identity so uninstalling
                // a JS `@lpm.dev/` package never requires `swift` to be installed.
                let should_probe_swift =
                    !has_js || dir_swift_manifests_mention_any_identity(&root, &swift_identities);
                if should_probe_swift {
                    let active_manifest =
                        crate::swift_manifest::project::select_active_manifest_in_dir_with_tools(
                            &root,
                            || {
                                if let Some(version) = cached_tools {
                                    return Ok(version);
                                }
                                let version =
                                    crate::swift_manifest::project::swift_tools_version(false)?;
                                cached_tools = Some(version);
                                Ok(version)
                            },
                        )?;
                    if let Some(manifest_path) = active_manifest {
                        swift_project = Some(SwiftUninstallProject {
                            manifest_path,
                            resolve_dir: root.clone(),
                            wrapper: false,
                        });
                    }
                }
            } else {
                let direct_wrapper = root
                    .join(crate::swift_manifest::LPM_DEPS_REL_PATH)
                    .join("Package.swift");
                let wrapper_manifest = if direct_wrapper.is_file() {
                    Some(direct_wrapper)
                } else {
                    let xcodeproj = match crate::xcode_project::find_xcodeproj_in_directory(&root) {
                        Ok(found) => found,
                        Err(error) => {
                            let requested_lpm: Vec<String> = swift_identities
                                .iter()
                                .map(|(idx, _)| packages[*idx].clone())
                                .collect();
                            if !has_js
                                || !package_json_declares_all_packages(manifest, &requested_lpm)
                            {
                                return Err(error);
                            }
                            None
                        }
                    };
                    xcodeproj
                        .map(|xcodeproj| {
                            xcodeproj
                                .parent()
                                .unwrap_or(&root)
                                .join(crate::swift_manifest::LPM_DEPS_REL_PATH)
                                .join("Package.swift")
                        })
                        .filter(|path| path.is_file())
                };
                if let Some(wrapper_manifest) = wrapper_manifest {
                    swift_project = Some(SwiftUninstallProject {
                        resolve_dir: wrapper_manifest.parent().unwrap_or(&root).to_path_buf(),
                        manifest_path: wrapper_manifest,
                        wrapper: true,
                    });
                }
            }
        }

        let is_swift_dir = swift_project.is_some()
            || (has_swift_request
                && !has_js
                && crate::swift_manifest::project::has_swift_project_in_dir_best_effort(&root));

        if has_js || !is_swift_dir {
            // Preserve the hard missing-package.json error for ordinary JS projects.
            js_manifests.push(manifest.clone());
            js_roots.push(root.clone());
            reported_manifests.push(manifest.clone());
        }
        if let Some(project) = swift_project {
            if !has_js {
                reported_manifests.push(project.manifest_path.clone());
            }
            swift_projects.push(project);
        }
    }

    Ok(PartitionedUninstallTargets {
        js_manifests,
        js_roots,
        swift_projects,
        reported_manifests,
    })
}

fn swift_uninstall_identities(packages: &[String]) -> Vec<(usize, String)> {
    packages
        .iter()
        .enumerate()
        .filter_map(|(index, package)| {
            package
                .starts_with("@lpm.dev/")
                .then(|| lpm_common::PackageName::parse(package).ok())
                .flatten()
                .map(|name| (index, crate::swift_manifest::lpm_to_se0292_id(&name)))
        })
        .collect()
}

fn uninstall_swift_packages(
    projects: &[SwiftUninstallProject],
    packages: &[String],
) -> Result<Vec<String>, LpmError> {
    let identities = swift_uninstall_identities(packages);
    if identities.is_empty() {
        return Ok(Vec::new());
    }
    let identity_values = identities
        .iter()
        .map(|(_, identity)| identity.clone())
        .collect::<Vec<_>>();
    let mut removed_indexes = HashSet::new();
    for project in projects {
        let removals = if project.wrapper {
            crate::swift_manifest::remove_wrapper_dependencies(
                &project.manifest_path,
                &identity_values,
            )?
        } else {
            crate::swift_manifest::remove_registry_dependencies(
                &project.manifest_path,
                &identity_values,
            )?
        };
        if removals.iter().any(|removal| removal.removed) {
            crate::swift_manifest::run_swift_resolve(&project.resolve_dir)?;
        }
        for ((package_index, _), removal) in identities.iter().zip(removals) {
            if removal.removed {
                removed_indexes.insert(*package_index);
            }
        }
    }
    let mut removed = removed_indexes
        .into_iter()
        .map(|index| packages[index].clone())
        .collect::<Vec<_>>();
    removed.sort();
    Ok(removed)
}

#[allow(clippy::too_many_arguments)]
pub async fn run(
    _client: &RegistryClient,
    cwd: &Path,
    packages: &[String],
    filters: &[String],
    filter_prod: &[String],
    changed_files_ignore_pattern: &[String],
    test_pattern: &[String],
    workspace_root_flag: bool,
    fail_if_no_match: bool,
    yes: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    debug_assert!(!packages.is_empty(), "clap requires at least one package");
    for package in packages {
        validate_uninstall_name(package)?;
    }

    // route through the shared target resolver, which
    // handles all 8 cells of the install/uninstall decision matrix
    // (standalone, workspace member dir, -w, --filter, etc.).
    let targets = crate::commands::install_targets::resolve_install_targets_for_action(
        cwd,
        filters,
        filter_prod,
        changed_files_ignore_pattern,
        test_pattern,
        workspace_root_flag,
        true, // has_packages
        crate::commands::install_targets::InstallTargetAction::Remove,
    )?;

    // Empty result from --filter (mirrors D3 / workspace install semantics).
    //
    // audit follow-through: surface the D2 substring → glob migration
    // hint when any filter looks like a bare name that would have
    // substring-matched pre-Same behavior as `lpm install --filter`
    // and `lpm run --filter`.
    if targets.member_manifests.is_empty() {
        let hint = crate::commands::filter::format_no_match_hint_for_sets_with_root(
            filters,
            filter_prod,
            targets
                .workspace_root
                .as_deref()
                .and_then(|r| {
                    lpm_workspace::read_package_json(&r.join("package.json"))
                        .ok()?
                        .name
                })
                .as_deref(),
        );

        if fail_if_no_match {
            let base = "no workspace packages matched the filter (--fail-if-no-match)";
            return Err(LpmError::Workspace(match hint {
                Some(h) => format!("{base}\n\n{h}"),
                None => base.to_string(),
            }));
        }
        if json_output {
            print_uninstall_json(
                &[],
                &[],
                &BTreeMap::new(),
                &[],
                &crate::dependency_skills::ReconcileReport::default(),
            )?;
        } else {
            uninstall_ui::warn_no_filter_match();
            if let Some(h) = hint {
                eprintln!();
                for line in h.lines() {
                    eprintln!("  {}", install_ui::dim(line));
                }
                eprintln!();
            }
        }
        return Ok(());
    }

    // Multi-member confirmation prompt — mirror of the install-side
    // `confirm_multi_member_mutation` call. See its docstring for the
    // full contract.
    if targets.multi_member {
        crate::commands::install::confirm_multi_member_mutation(
            crate::commands::install::MemberMutation::Remove,
            packages.len(),
            &targets.member_manifests,
            yes,
            json_output,
        )?;
    }

    let uninstall_start = Instant::now();
    if !json_output {
        uninstall_ui::phase_resolving_graph(packages.len());
    }

    let member_roots = targets
        .member_manifests
        .iter()
        .map(|manifest| crate::commands::install_targets::install_root_for(manifest).to_path_buf())
        .collect::<Vec<_>>();
    let partitioned = {
        let manifests = targets.member_manifests.clone();
        let pkg_list = packages.to_vec();
        tokio::task::spawn_blocking(move || partition_uninstall_targets(&manifests, &pkg_list))
            .await
            .map_err(|error| {
                LpmError::Internal(format!("Swift project discovery task failed: {error}"))
            })??
    };
    let PartitionedUninstallTargets {
        js_manifests,
        js_roots,
        swift_projects,
        reported_manifests,
    } = partitioned;

    for manifest in &js_manifests {
        if !manifest.is_file() {
            return Err(LpmError::NotFound(format!(
                "no package.json at {}",
                manifest.display()
            )));
        }
    }
    let install_hash_paths = js_roots
        .iter()
        .map(|root| root.join(".lpm").join("install-hash"))
        .collect::<Vec<_>>();
    let install_hash_refs = install_hash_paths
        .iter()
        .map(PathBuf::as_path)
        .collect::<Vec<_>>();
    let mut required_paths = js_manifests.clone();
    let mut optional_paths = Vec::with_capacity(swift_projects.len());
    for project in &swift_projects {
        required_paths.push(project.manifest_path.clone());
        if project.wrapper {
            let exports = project
                .manifest_path
                .parent()
                .unwrap_or(&project.resolve_dir)
                .join("Sources/LPMDependencies/Exports.swift");
            if exports.exists() {
                required_paths.push(exports);
            }
        }
        optional_paths.push(project.resolve_dir.join("Package.resolved"));
    }
    required_paths.sort();
    required_paths.dedup();
    optional_paths.sort();
    optional_paths.dedup();
    let required_refs = required_paths
        .iter()
        .map(PathBuf::as_path)
        .collect::<Vec<_>>();
    let result =
        workspace_lockfile::scope_workspace_mutation_if_present(cwd, &member_roots, async {
            for root in &js_roots {
                validate_cleanup_paths(root, packages)?;
                let lockfile = workspace_lockfile::active_lockfile_path(root);
                optional_paths.push(lockfile.with_extension("lockb"));
                optional_paths.push(lockfile);
            }
            optional_paths.sort();
            optional_paths.dedup();
            let optional_refs = optional_paths
                .iter()
                .map(PathBuf::as_path)
                .collect::<Vec<_>>();
            let transaction = crate::manifest_tx::ManifestTransaction::snapshot_install_state(
                &required_refs,
                &optional_refs,
                &install_hash_refs,
            )?;
            let mut result = if js_manifests.is_empty() {
                let mut not_found = packages.to_vec();
                not_found.sort();
                not_found.dedup();
                UninstallBatchResult {
                    removed: Vec::new(),
                    not_found,
                    kept_in_other_sections: BTreeMap::new(),
                    removed_versions: HashMap::new(),
                    orphaned: Vec::new(),
                    cleaned_empty_dirs: 0,
                    freed_bytes: 0,
                    pending_patch_file_deletions: Vec::new(),
                    freshness_snapshots: Vec::new(),
                }
            } else {
                uninstall_known_to_cache_prune(&js_roots, || {
                    uninstall_selected_targets(&js_manifests, packages, json_output)
                })?
            };
            result
                .removed
                .extend(uninstall_swift_packages(&swift_projects, packages)?);
            result.removed.sort();
            result.removed.dedup();
            let removed = result
                .removed
                .iter()
                .map(String::as_str)
                .collect::<HashSet<_>>();
            result
                .not_found
                .retain(|package| !removed.contains(package.as_str()));
            workspace_lockfile::commit_manifest_transaction(transaction);
            Ok(result)
        })
        .await?;
    let UninstallBatchResult {
        removed: all_removed,
        not_found: all_not_found,
        kept_in_other_sections,
        removed_versions,
        orphaned: all_orphaned,
        cleaned_empty_dirs,
        freed_bytes,
        pending_patch_file_deletions,
        freshness_snapshots,
    } = result;
    if !pending_patch_file_deletions.is_empty() || !freshness_snapshots.is_empty() {
        let workspace = lpm_workspace::discover_workspace(cwd).ok().flatten();
        if !pending_patch_file_deletions.is_empty() {
            delete_unreferenced_patch_files(&pending_patch_file_deletions, workspace.as_ref());
        }
        if !freshness_snapshots.is_empty() {
            let mut post_lockfile_cache = ParsedLockfileCache::default();
            let mut refreshed_dirs: HashSet<PathBuf> = HashSet::new();
            for snapshot in &freshness_snapshots {
                try_refresh_install_hash_after_uninstall(snapshot, &mut post_lockfile_cache);
                refreshed_dirs.insert(snapshot.member_dir.clone());
            }
            if let Some(ws) = workspace.as_ref() {
                let sync_noop = ws.root.join(".lpm").join("workspace-sync-noop.json");
                let _ = std::fs::remove_file(sync_noop);
                if !refreshed_dirs
                    .iter()
                    .any(|d| lpm_workspace::is_same_directory(d, &ws.root))
                {
                    try_refresh_untouched_workspace_dir_after_uninstall(
                        &ws.root,
                        &mut post_lockfile_cache,
                    );
                }
                for member in &ws.members {
                    if !refreshed_dirs
                        .iter()
                        .any(|d| lpm_workspace::is_same_directory(d, &member.path))
                    {
                        try_refresh_untouched_workspace_dir_after_uninstall(
                            &member.path,
                            &mut post_lockfile_cache,
                        );
                    }
                }
            }
        }
    }

    if all_removed.is_empty() && !json_output {
        if !kept_in_other_sections.is_empty() {
            let kept_entries: Vec<(String, Vec<&'static str>)> =
                kept_in_other_sections.into_iter().collect();
            uninstall_ui::warn_kept_in_other_sections(&kept_entries);
            if !all_not_found.is_empty() {
                uninstall_ui::warn_not_found(&all_not_found);
            }
        } else {
            uninstall_ui::warn_no_packages_removed();
        }
        return Ok(());
    }

    let dependency_skills = reconcile_dependency_skills(&js_roots, all_removed.is_empty());
    if json_output {
        print_uninstall_json(
            &all_removed,
            &all_not_found,
            &kept_in_other_sections,
            &reported_manifests,
            &dependency_skills,
        )?;
    } else {
        eprintln!();
        for name in &all_removed {
            uninstall_ui::minus_package(name, removed_versions.get(name).map(String::as_str));
        }
        for package in &all_orphaned {
            uninstall_ui::minus_orphaned_package(&package.name, &package.version);
        }
        if !kept_in_other_sections.is_empty() {
            eprintln!();
            let kept_entries: Vec<(String, Vec<&'static str>)> =
                kept_in_other_sections.into_iter().collect();
            uninstall_ui::warn_kept_in_other_sections(&kept_entries);
        }
        if !all_not_found.is_empty() {
            eprintln!();
            uninstall_ui::warn_not_found(&all_not_found);
        }
        if cleaned_empty_dirs > 0 {
            eprintln!();
            uninstall_ui::done_cleaned_empty_dirs(cleaned_empty_dirs);
        }
        uninstall_ui::done_freed_disk(freed_bytes);
        eprintln!();
        uninstall_ui::done_removed(all_removed.len(), uninstall_start.elapsed());
        crate::dependency_skills::print_report(&dependency_skills);
    }

    Ok(())
}

/// Reconciles the dependency-skill links of the project the uninstall
/// changed (its workspace root in a workspace), so the skills of removed
/// packages stop reaching agents now rather than at the next install.
fn reconcile_dependency_skills(
    member_roots: &[PathBuf],
    nothing_removed: bool,
) -> crate::dependency_skills::ReconcileReport {
    match member_roots.first().filter(|_| !nothing_removed) {
        Some(root) => crate::commands::install_host::reconcile_dependency_skills(
            root,
            crate::lpm_skills_config::LpmSkillsPreference::Config,
            crate::commands::install::InstallOmitPolicy::default(),
            false,
        ),
        None => crate::dependency_skills::ReconcileReport::default(),
    }
}

fn print_uninstall_json(
    removed: &[String],
    not_found: &[String],
    kept_in_other_sections: &BTreeMap<String, Vec<&'static str>>,
    manifests: &[PathBuf],
    dependency_skills: &crate::dependency_skills::ReconcileReport,
) -> Result<(), LpmError> {
    let target_set = manifests
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>();
    let mut json = serde_json::json!({"success": true, "removed": removed, "not_found": not_found, "target_set": target_set});
    if !kept_in_other_sections.is_empty() {
        json["kept_in_other_sections"] = serde_json::json!(kept_in_other_sections);
    }
    if !dependency_skills.is_quiet() {
        json["dependency_skills"] = crate::dependency_skills::report_json(dependency_skills);
    }
    if !dependency_skills.warnings.is_empty() {
        json["warnings"] = serde_json::json!(dependency_skills.warnings);
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&json).map_err(LpmError::Json)?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn installed_package_fields_are_read_from_a_package_json_with_a_byte_order_mark() {
        let project = tempfile::tempdir().unwrap();
        let package = project.path().join("node_modules").join("marked");
        std::fs::create_dir_all(&package).unwrap();
        std::fs::write(
            package.join("package.json"),
            "\u{FEFF}{\"name\":\"marked\",\"version\":\"1.2.3\"}",
        )
        .unwrap();
        assert_eq!(
            node_modules_package_field(project.path(), "marked", "version").as_deref(),
            Some("1.2.3")
        );
    }

    #[allow(clippy::too_many_arguments)]
    async fn run(
        client: &RegistryClient,
        cwd: &Path,
        packages: &[String],
        filters: &[String],
        workspace_root_flag: bool,
        fail_if_no_match: bool,
        yes: bool,
        json_output: bool,
    ) -> Result<(), LpmError> {
        super::run(
            client,
            cwd,
            packages,
            filters,
            &[],
            &[],
            &[],
            workspace_root_flag,
            fail_if_no_match,
            yes,
            json_output,
        )
        .await
    }

    fn write_package_json(project_dir: &Path, value: &Value) {
        std::fs::write(
            project_dir.join("package.json"),
            format!("{}\n", serde_json::to_string_pretty(value).unwrap()),
        )
        .unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn remove_owned_cmd_shim_removes_generated_shim_with_noncanonical_target_spelling() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("package").join("bin").join("cli.js");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, "console.log('ok')\n").unwrap();

        let shim = dir.path().join("cli.cmd");
        let target_text = target.to_string_lossy();
        std::fs::write(
            &shim,
            format!(
                "@IF EXIST \"%~dp0\\node.exe\" (\n  \"%~dp0\\node.exe\" \"{target_text}\" %*\n) ELSE (\n  node \"{target_text}\" %*\n)",
            ),
        )
        .unwrap();

        let directory =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();
        let (removed, freed) = remove_owned_cmd_shim(&directory, &shim, &target, true).unwrap();
        assert!(removed);
        assert!(freed > 0);

        assert!(
            shim.symlink_metadata().is_err(),
            "an LPM-generated shim must be removed when its raw target resolves to the expected file"
        );
    }

    /// Shims name their target relative to their own directory, as
    /// `%dp0%..\<package>\…`.
    /// Every shape LPM has written a `.cmd` shim in is read back to its
    /// target: this one's, the `IF EXIST` block builds before it wrote after
    /// the same preamble, and earlier releases' `%~dp0` block.
    #[cfg(windows)]
    #[test]
    fn generated_cmd_shims_of_every_shape_name_their_target() {
        let preamble = lpm_common::symlink::WINDOWS_CMD_SHIM_PREAMBLE;
        let target = r"%dp0%..\tool\bin\tool.js";
        for node_path in [None, Some("%dp0%..")] {
            let current = format!(
                "{preamble}{}",
                lpm_common::symlink::windows_node_cmd_shim_body(target, node_path)
            );
            assert_eq!(generated_cmd_shim_target(&current), Some(target));
        }
        let block = format!(
            "{preamble}@IF EXIST \"%dp0%node.exe\" (\r\n  \"%dp0%node.exe\" \"{target}\" %*\r\n) \
             ELSE (\r\n  node \"{target}\" %*\r\n)\r\n"
        );
        assert_eq!(generated_cmd_shim_target(&block), Some(target));
        let earlier = "@IF EXIST \"%~dp0\\node.exe\" (\r\n  \"%~dp0\\node.exe\" \"C:\\t.js\" %*\r\n) \
                       ELSE (\r\n  node \"C:\\t.js\" %*\r\n)\r\n";
        assert_eq!(generated_cmd_shim_target(earlier), Some(r"C:\t.js"));
        assert_eq!(
            generated_cmd_shim_target(&format!("{preamble}@node x.js %*\r\n")),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn remove_owned_cmd_shim_removes_a_shim_relative_to_its_directory() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("node_modules").join(".bin");
        let target = dir
            .path()
            .join("node_modules")
            .join("package")
            .join("bin")
            .join("cli.js");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, "console.log('ok')\n").unwrap();
        let other = bin.join("other.cmd");
        let shim = bin.join("cli.cmd");
        for path in [&shim, &other] {
            let relative = if path == &shim { "cli.js" } else { "other.js" };
            std::fs::write(
                path,
                format!(
                    "{}{}",
                    lpm_common::symlink::WINDOWS_CMD_SHIM_PREAMBLE,
                    lpm_common::symlink::windows_node_cmd_shim_body(
                        &format!(r"%dp0%..\package\bin\{relative}"),
                        Some("%dp0%..")
                    )
                ),
            )
            .unwrap();
        }

        let directory =
            cap_std::fs::Dir::open_ambient_dir(&bin, cap_std::ambient_authority()).unwrap();
        assert_eq!(
            remove_owned_cmd_shim(&directory, &shim, &target, false).unwrap(),
            (true, 0)
        );
        assert_eq!(
            remove_owned_cmd_shim(&directory, &other, &target, false).unwrap(),
            (false, 0)
        );

        assert!(shim.symlink_metadata().is_err());
        assert!(other.is_file(), "a shim for another file must be preserved");
    }

    #[cfg(windows)]
    #[test]
    fn remove_owned_cmd_shim_preserves_shim_when_invocation_targets_differ() {
        let dir = tempfile::tempdir().unwrap();
        let expected_target = dir.path().join("expected.js");
        let foreign_target = dir.path().join("foreign.js");
        std::fs::write(&expected_target, "console.log('expected')\n").unwrap();
        std::fs::write(&foreign_target, "console.log('foreign')\n").unwrap();

        let shim = dir.path().join("cli.cmd");
        let expected_text = expected_target.to_string_lossy();
        let foreign_text = foreign_target.to_string_lossy();
        std::fs::write(
            &shim,
            format!(
                "@IF EXIST \"%~dp0\\node.exe\" (\n  \"%~dp0\\node.exe\" \"{expected_text}\" %*\n) ELSE (\n  node \"{foreign_text}\" %*\n)",
            ),
        )
        .unwrap();

        let directory =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();
        assert_eq!(
            remove_owned_cmd_shim(&directory, &shim, &expected_target, true).unwrap(),
            (false, 0)
        );

        assert!(
            shim.is_file(),
            "a modified shim with conflicting invocation targets must be preserved"
        );
    }

    #[test]
    fn remove_from_manifest_tracks_removed_and_not_found() {
        let mut manifest = json!({
            "dependencies": {
                "foo": "1.0.0",
                "bar": "2.0.0"
            },
            "devDependencies": {
                "baz": "3.0.0"
            }
        });
        let packages = vec!["foo".to_string(), "baz".to_string(), "missing".to_string()];

        let result = remove_from_manifest(&mut manifest, &packages);

        assert_eq!(
            result,
            UninstallResult {
                removed: vec!["foo".to_string(), "baz".to_string()],
                not_found: vec!["missing".to_string()],
                kept_in_other_sections: BTreeMap::new(),
            }
        );
        assert!(manifest["dependencies"].get("foo").is_none());
        assert!(manifest["devDependencies"].get("baz").is_none());
        assert_eq!(manifest["dependencies"]["bar"], "2.0.0");
    }

    #[test]
    fn uninstall_from_project_preserves_lockfile_and_invalidates_install_hash_when_changed() {
        let dir = tempfile::tempdir().unwrap();
        write_package_json(
            dir.path(),
            &json!({
                "name": "demo",
                "dependencies": {
                    "foo": "1.0.0",
                    "bar": "2.0.0"
                },
                "devDependencies": {
                    "baz": "3.0.0"
                }
            }),
        );
        std::fs::write(dir.path().join(lpm_lockfile::LOCKFILE_NAME), "lock").unwrap();
        std::fs::create_dir_all(dir.path().join(".lpm")).unwrap();
        std::fs::write(dir.path().join(".lpm").join("install-hash"), "hash").unwrap();
        std::fs::create_dir_all(dir.path().join("node_modules").join("foo")).unwrap();
        std::fs::create_dir_all(dir.path().join("node_modules").join("bar")).unwrap();

        let result = uninstall_from_project(dir.path(), &["foo".to_string()], true).unwrap();

        assert_eq!(result.removed, vec!["foo".to_string()]);
        assert!(
            dir.path().join(lpm_lockfile::LOCKFILE_NAME).exists(),
            "lockfile should stay on disk when manifest changes"
        );
        assert!(
            !dir.path().join(".lpm").join("install-hash").exists(),
            "install-hash must be invalidated when manifest changes"
        );
        assert!(
            !dir.path().join("node_modules").join("foo").exists(),
            "removed package directory should be cleaned up"
        );
        assert!(
            dir.path().join("node_modules").join("bar").exists(),
            "unrelated node_modules entries must be preserved"
        );

        let manifest: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("package.json")).unwrap(),
        )
        .unwrap();
        assert!(manifest["dependencies"].get("foo").is_none());
        assert_eq!(manifest["dependencies"]["bar"], "2.0.0");
        assert_eq!(manifest["devDependencies"]["baz"], "3.0.0");
    }

    #[test]
    fn uninstall_from_project_preserves_files_when_package_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        write_package_json(
            dir.path(),
            &json!({
                "name": "demo",
                "dependencies": {
                    "bar": "2.0.0"
                }
            }),
        );
        std::fs::write(dir.path().join(lpm_lockfile::LOCKFILE_NAME), "lock").unwrap();
        std::fs::create_dir_all(dir.path().join(".lpm")).unwrap();
        std::fs::write(dir.path().join(".lpm").join("install-hash"), "hash").unwrap();

        let original_manifest = std::fs::read_to_string(dir.path().join("package.json")).unwrap();
        let result = uninstall_from_project(dir.path(), &["missing".to_string()], true).unwrap();

        assert!(result.removed.is_empty());
        assert_eq!(result.not_found, vec!["missing".to_string()]);
        assert!(
            dir.path().join(lpm_lockfile::LOCKFILE_NAME).exists(),
            "lockfile should remain when nothing was removed"
        );
        assert!(
            dir.path().join(".lpm").join("install-hash").exists(),
            "install-hash should remain when nothing was removed"
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("package.json")).unwrap(),
            original_manifest,
            "package.json should not be rewritten when no dependency matched"
        );
    }

    // ── gap-filling additions ────────────────────────

    #[test]
    fn remove_from_manifest_handles_scoped_package_names() {
        let mut manifest = json!({
            "dependencies": {
                "@lpm.dev/acme.foo": "1.0.0",
                "@scope/bar": "2.0.0",
                "plain": "3.0.0"
            }
        });

        let result = remove_from_manifest(
            &mut manifest,
            &["@lpm.dev/acme.foo".to_string(), "@scope/bar".to_string()],
        );

        assert_eq!(
            result.removed,
            vec!["@lpm.dev/acme.foo".to_string(), "@scope/bar".to_string()]
        );
        assert!(result.not_found.is_empty());
        assert!(manifest["dependencies"].get("@lpm.dev/acme.foo").is_none());
        assert!(manifest["dependencies"].get("@scope/bar").is_none());
        assert_eq!(manifest["dependencies"]["plain"], "3.0.0");
    }

    #[test]
    fn remove_from_manifest_does_not_touch_peer_or_optional_dependencies() {
        // Documents intentional behavior: only `dependencies` and `devDependencies`
        // are managed by uninstall. Peer and optional dependency entries are left
        // alone because removing them blindly would break consumers.
        let mut manifest = json!({
            "dependencies": { "foo": "1.0.0" },
            "peerDependencies": { "foo": ">=1.0.0" },
            "optionalDependencies": { "foo": "1.0.0" }
        });

        let result = remove_from_manifest(&mut manifest, &["foo".to_string()]);

        assert_eq!(result.removed, vec!["foo".to_string()]);
        assert!(manifest["dependencies"].get("foo").is_none());
        assert!(
            manifest["peerDependencies"].get("foo").is_some(),
            "peerDependencies must be left untouched by uninstall"
        );
        assert!(
            manifest["optionalDependencies"].get("foo").is_some(),
            "optionalDependencies must be left untouched by uninstall"
        );
    }

    #[test]
    fn remove_from_manifest_handles_missing_dependency_sections_gracefully() {
        // A manifest with no `dependencies` or `devDependencies` should still
        // succeed (every requested package becomes not_found).
        let mut manifest = json!({ "name": "demo" });

        let result = remove_from_manifest(&mut manifest, &["foo".to_string()]);

        assert!(result.removed.is_empty());
        assert_eq!(result.not_found, vec!["foo".to_string()]);
    }

    #[test]
    fn uninstall_from_project_removes_multiple_packages_at_once() {
        let dir = tempfile::tempdir().unwrap();
        write_package_json(
            dir.path(),
            &json!({
                "name": "demo",
                "dependencies": {
                    "foo": "1.0.0",
                    "bar": "2.0.0",
                    "keep": "3.0.0"
                },
                "devDependencies": {
                    "baz": "4.0.0"
                }
            }),
        );
        std::fs::write(dir.path().join(lpm_lockfile::LOCKFILE_NAME), "lock").unwrap();
        std::fs::create_dir_all(dir.path().join("node_modules").join("foo")).unwrap();
        std::fs::create_dir_all(dir.path().join("node_modules").join("bar")).unwrap();
        std::fs::create_dir_all(dir.path().join("node_modules").join("baz")).unwrap();
        std::fs::create_dir_all(dir.path().join("node_modules").join("keep")).unwrap();
        std::fs::create_dir_all(dir.path().join(".lpm")).unwrap();
        std::fs::write(dir.path().join(".lpm").join("install-hash"), "hash").unwrap();

        let result = uninstall_from_project(
            dir.path(),
            &["foo".to_string(), "bar".to_string(), "baz".to_string()],
            true,
        )
        .unwrap();

        assert_eq!(
            result.removed,
            vec!["foo".to_string(), "bar".to_string(), "baz".to_string()]
        );
        assert!(result.not_found.is_empty());

        let manifest: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("package.json")).unwrap(),
        )
        .unwrap();
        assert!(manifest["dependencies"].get("foo").is_none());
        assert!(manifest["dependencies"].get("bar").is_none());
        assert!(manifest["devDependencies"].get("baz").is_none());
        assert_eq!(manifest["dependencies"]["keep"], "3.0.0");

        assert!(!dir.path().join("node_modules").join("foo").exists());
        assert!(!dir.path().join("node_modules").join("bar").exists());
        assert!(!dir.path().join("node_modules").join("baz").exists());
        assert!(dir.path().join("node_modules").join("keep").exists());
        assert!(dir.path().join(lpm_lockfile::LOCKFILE_NAME).exists());
        assert!(!dir.path().join(".lpm").join("install-hash").exists());
    }

    #[test]
    fn uninstall_from_project_removes_dev_only_dependency() {
        let dir = tempfile::tempdir().unwrap();
        write_package_json(
            dir.path(),
            &json!({
                "name": "demo",
                "dependencies": {
                    "keep": "1.0.0"
                },
                "devDependencies": {
                    "vitest": "2.0.0"
                }
            }),
        );

        let result = uninstall_from_project(dir.path(), &["vitest".to_string()], true).unwrap();

        assert_eq!(result.removed, vec!["vitest".to_string()]);
        let manifest: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("package.json")).unwrap(),
        )
        .unwrap();
        assert!(manifest["devDependencies"].get("vitest").is_none());
        assert_eq!(manifest["dependencies"]["keep"], "1.0.0");
    }

    #[test]
    fn uninstall_from_project_preserves_unrelated_manifest_sections() {
        // Important: the writer uses serde_json::to_string_pretty which can
        // reorder keys. This test asserts that NON-TARGET sections survive
        // the rewrite even if formatting is not byte-identical.
        let dir = tempfile::tempdir().unwrap();
        write_package_json(
            dir.path(),
            &json!({
                "name": "demo",
                "version": "1.0.0",
                "scripts": {
                    "build": "tsup",
                    "test": "vitest"
                },
                "dependencies": {
                    "foo": "1.0.0"
                },
                "peerDependencies": {
                    "react": ">=18"
                },
                "optionalDependencies": {
                    "fsevents": "*"
                },
                "lpm": {
                    "trustedDependencies": ["esbuild"]
                }
            }),
        );

        uninstall_from_project(dir.path(), &["foo".to_string()], true).unwrap();

        let manifest: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("package.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(manifest["name"], "demo");
        assert_eq!(manifest["version"], "1.0.0");
        assert_eq!(manifest["scripts"]["build"], "tsup");
        assert_eq!(manifest["scripts"]["test"], "vitest");
        assert_eq!(manifest["peerDependencies"]["react"], ">=18");
        assert_eq!(manifest["optionalDependencies"]["fsevents"], "*");
        assert_eq!(manifest["lpm"]["trustedDependencies"][0], "esbuild");
        assert!(manifest["dependencies"].get("foo").is_none());
    }

    #[test]
    fn uninstall_from_project_errors_when_package_json_missing() {
        let dir = tempfile::tempdir().unwrap();
        // No package.json written.

        let result = uninstall_from_project(dir.path(), &["foo".to_string()], true);

        assert!(result.is_err(), "missing package.json must be a hard error");
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("package.json"),
            "error message should mention package.json, got: {err}"
        );
    }

    #[test]
    fn uninstall_from_project_errors_when_package_json_is_malformed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), "{not valid json").unwrap();
        let original = std::fs::read_to_string(dir.path().join("package.json")).unwrap();

        let result = uninstall_from_project(dir.path(), &["foo".to_string()], true);

        assert!(
            result.is_err(),
            "malformed package.json must be a hard error, never silent"
        );
        // Critical: do NOT overwrite a malformed manifest with serialized output.
        assert_eq!(
            std::fs::read_to_string(dir.path().join("package.json")).unwrap(),
            original,
            "malformed manifest must be left as-is on parse failure"
        );
    }

    #[test]
    fn lockfile_prune_keeps_only_the_exact_contextual_dependency_instance() {
        let directory = tempfile::tempdir().unwrap();
        let source = "registry+https://registry.npmjs.org";
        let parent_id =
            lpm_common::PackageInstanceId::derive("parent", "1.0.0", source, "root/parent");
        let selected_child_id =
            lpm_common::PackageInstanceId::derive("child", "1.0.0", source, "root/parent/child");
        let unrelated_child_id =
            lpm_common::PackageInstanceId::derive("child", "1.0.0", source, "root/unrelated/child");
        write_package_json(
            directory.path(),
            &json!({"name": "demo", "dependencies": {"parent": "1.0.0"}}),
        );
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(parent_id),
            name: "parent".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
            dependencies: vec!["child@1.0.0".to_string()],
            dependency_targets: BTreeMap::from([("child".to_string(), selected_child_id)]),
            ..Default::default()
        });
        for instance_id in [selected_child_id, unrelated_child_id] {
            lockfile.add_package(lpm_lockfile::LockedPackage {
                instance_id: Some(instance_id),
                name: "child".to_string(),
                version: "1.0.0".to_string(),
                source: Some(source.to_string()),
                ..Default::default()
            });
        }
        lockfile.root_resolutions.insert(
            "parent".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(parent_id),
                package: "parent".to_string(),
                version: "1.0.0".to_string(),
                source: Some(source.to_string()),
            },
        );
        lockfile.root_resolutions.insert(
            "unrelated-child".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(unrelated_child_id),
                package: "child".to_string(),
                version: "1.0.0".to_string(),
                source: Some(source.to_string()),
            },
        );
        lockfile
            .write_all(&directory.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        prune_lockfile_to_current_manifest(directory.path(), &[]).unwrap();

        let pruned = lpm_lockfile::Lockfile::read_for_project(directory.path())
            .unwrap()
            .lockfile;
        assert_eq!(pruned.packages.len(), 2);
        assert!(
            pruned
                .packages
                .iter()
                .any(|package| package.instance_id == Some(selected_child_id))
        );
        assert!(
            !pruned
                .packages
                .iter()
                .any(|package| package.instance_id == Some(unrelated_child_id))
        );
        assert_eq!(
            pruned.root_resolutions["parent"].instance_id,
            Some(parent_id)
        );
    }

    #[cfg(unix)]
    #[test]
    fn uninstall_from_project_removes_symlink_in_node_modules() {
        // The cleanup path treats symlinks specially (must remove via remove_file
        // on unix, not remove_dir, because symlinks are file nodes). This test
        // exercises that path.
        let dir = tempfile::tempdir().unwrap();
        write_package_json(
            dir.path(),
            &json!({
                "name": "demo",
                "dependencies": {
                    "foo": "1.0.0"
                }
            }),
        );

        // Create a real package elsewhere and symlink it into node_modules/foo
        let store_pkg = dir.path().join("store").join("foo");
        std::fs::create_dir_all(&store_pkg).unwrap();
        std::fs::write(store_pkg.join("index.js"), "module.exports={}").unwrap();

        let node_modules = dir.path().join("node_modules");
        std::fs::create_dir_all(&node_modules).unwrap();
        std::os::unix::fs::symlink(&store_pkg, node_modules.join("foo")).unwrap();
        assert!(
            node_modules.join("foo").symlink_metadata().is_ok(),
            "symlink should exist before uninstall"
        );

        uninstall_from_project(dir.path(), &["foo".to_string()], true).unwrap();

        assert!(
            node_modules.join("foo").symlink_metadata().is_err(),
            "symlinked node_modules entry must be removed"
        );
        // The store target must NOT be touched — only the link.
        assert!(
            store_pkg.join("index.js").exists(),
            "symlink target (store package) must not be deleted"
        );
    }

    // ── workspace-aware uninstall behavior ────────────

    #[tokio::test]
    async fn run_uninstall_in_standalone_project_targets_cwd_manifest() {
        crate::commands::install_host::register();
        // Standalone project (no workspace) — dispatch falls through
        // to the legacy single-target path via resolve_install_targets.
        let dir = tempfile::tempdir().unwrap();
        write_package_json(
            dir.path(),
            &json!({
                "name": "demo",
                "dependencies": { "foo": "1.0.0" }
            }),
        );
        let client = lpm_registry::RegistryClient::new();

        let result = run(
            &client,
            dir.path(),
            &["foo".to_string()],
            &[],
            false,
            false,
            false, // yes —  prompt is TTY-only; tests bypass via non-TTY
            true,
        )
        .await;
        assert!(result.is_ok(), "uninstall should succeed: {result:?}");

        let manifest: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("package.json")).unwrap(),
        )
        .unwrap();
        assert!(manifest["dependencies"].get("foo").is_none());
    }

    #[tokio::test]
    async fn run_uninstall_with_w_flag_in_standalone_hard_errors() {
        let dir = tempfile::tempdir().unwrap();
        write_package_json(dir.path(), &json!({"name": "demo"}));
        let client = lpm_registry::RegistryClient::new();

        // -w in a standalone project must surface the resolve_install_targets error
        let result = run(
            &client,
            dir.path(),
            &["foo".to_string()],
            &[],
            true,
            false,
            false, // yes —  prompt is TTY-only; tests bypass via non-TTY
            true,
        )
        .await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("workspace"));
    }

    #[tokio::test]
    async fn run_uninstall_with_filter_in_standalone_hard_errors() {
        let dir = tempfile::tempdir().unwrap();
        write_package_json(dir.path(), &json!({"name": "demo"}));
        let client = lpm_registry::RegistryClient::new();

        let result = run(
            &client,
            dir.path(),
            &["foo".to_string()],
            &["web".to_string()],
            false,
            false,
            false, // yes —  prompt is TTY-only; tests bypass via non-TTY
            true,
        )
        .await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("workspace"));
    }

    /// Helper: build a real on-disk workspace fixture with the given members.
    /// Each member starts with a small dependency set so uninstall has
    /// something to remove.
    #[allow(clippy::type_complexity)] // test fixture builder; tuple shape mirrors caller usage
    fn write_workspace_fixture(root: &std::path::Path, members: &[(&str, &str, &[(&str, &str)])]) {
        crate::commands::install_host::register();
        std::fs::create_dir_all(root).unwrap();
        let workspace_globs: Vec<String> =
            members.iter().map(|(_, p, _)| (*p).to_string()).collect();
        let root_pkg = json!({
            "name": "monorepo",
            "private": true,
            "workspaces": workspace_globs,
        });
        std::fs::write(
            root.join("package.json"),
            serde_json::to_string_pretty(&root_pkg).unwrap(),
        )
        .unwrap();
        for (name, path, deps) in members {
            let dir = root.join(path);
            std::fs::create_dir_all(&dir).unwrap();
            let mut deps_obj = serde_json::Map::new();
            for (k, v) in *deps {
                deps_obj.insert((*k).to_string(), json!(*v));
            }
            let pkg = json!({
                "name": name,
                "version": "0.0.0",
                "dependencies": deps_obj,
            });
            std::fs::write(
                dir.join("package.json"),
                serde_json::to_string_pretty(&pkg).unwrap(),
            )
            .unwrap();
        }
    }

    fn write_workspace_union_lockfile(root: &Path, importers: &[(&str, &str, &str)]) {
        let mut union = lpm_lockfile::Lockfile::new();
        for (importer, package, version) in importers {
            let source = "registry+https://registry.npmjs.org";
            let instance_id = lpm_common::PackageInstanceId::derive(
                package,
                version,
                source,
                &format!("{importer}/{package}"),
            );
            let mut projection = lpm_lockfile::Lockfile::new();
            projection.add_package(lpm_lockfile::LockedPackage {
                instance_id: Some(instance_id),
                name: (*package).to_string(),
                version: (*version).to_string(),
                source: Some(source.to_string()),
                ..lpm_lockfile::LockedPackage::default()
            });
            projection.root_resolutions.insert(
                (*package).to_string(),
                lpm_lockfile::LockedRootResolution {
                    instance_id: Some(instance_id),
                    package: (*package).to_string(),
                    version: (*version).to_string(),
                    source: Some(source.to_string()),
                },
            );
            projection.importers.insert(
                ".".to_string(),
                lpm_lockfile::ImporterSnapshot {
                    dependencies: std::collections::BTreeMap::from([(
                        (*package).to_string(),
                        (*version).to_string(),
                    )]),
                    root_resolutions: projection.root_resolutions.clone(),
                    ..lpm_lockfile::ImporterSnapshot::default()
                },
            );
            union.absorb_importer(importer, projection).unwrap();
        }
        union
            .write_all(&root.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();
    }

    #[tokio::test]
    async fn run_uninstall_with_filter_removes_only_from_targeted_member() {
        let dir = tempfile::tempdir().unwrap();
        write_workspace_fixture(
            dir.path(),
            &[
                ("web", "packages/web", &[("foo", "1.0.0"), ("bar", "2.0.0")]),
                ("admin", "packages/admin", &[("foo", "1.0.0")]),
            ],
        );

        let client = lpm_registry::RegistryClient::new();
        let result = run(
            &client,
            dir.path(),
            &["foo".to_string()],
            &["web".to_string()],
            false,
            false,
            false, // yes —  prompt is TTY-only; tests bypass via non-TTY
            true,
        )
        .await;
        assert!(result.is_ok(), "expected success: {result:?}");

        // web should have foo removed, bar preserved
        let web: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("packages/web/package.json")).unwrap(),
        )
        .unwrap();
        assert!(web["dependencies"].get("foo").is_none());
        assert_eq!(web["dependencies"]["bar"], "2.0.0");

        // admin should be untouched (foo still present)
        let admin: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("packages/admin/package.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(admin["dependencies"]["foo"], "1.0.0");
    }

    #[tokio::test]
    async fn run_uninstall_with_glob_filter_removes_from_each_matching_member() {
        let dir = tempfile::tempdir().unwrap();
        write_workspace_fixture(
            dir.path(),
            &[
                ("ui-button", "packages/ui-button", &[("foo", "1.0.0")]),
                ("ui-card", "packages/ui-card", &[("foo", "1.0.0")]),
                ("auth", "packages/auth", &[("foo", "1.0.0")]),
            ],
        );

        let client = lpm_registry::RegistryClient::new();
        let result = run(
            &client,
            dir.path(),
            &["foo".to_string()],
            &["ui-*".to_string()],
            false,
            false,
            false, // yes —  prompt is TTY-only; tests bypass via non-TTY
            true,
        )
        .await;
        assert!(result.is_ok());

        // Both ui members lost foo
        for member in ["ui-button", "ui-card"] {
            let pkg: Value = serde_json::from_str(
                &std::fs::read_to_string(
                    dir.path().join(format!("packages/{member}/package.json")),
                )
                .unwrap(),
            )
            .unwrap();
            assert!(pkg["dependencies"].get("foo").is_none());
        }
        // auth still has foo (didn't match the filter)
        let auth: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("packages/auth/package.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(auth["dependencies"]["foo"], "1.0.0");
    }

    #[tokio::test]
    async fn run_uninstall_with_w_flag_targets_root_manifest() {
        let dir = tempfile::tempdir().unwrap();
        write_workspace_fixture(
            dir.path(),
            &[("web", "packages/web", &[("local-only", "1.0.0")])],
        );
        // Add a root-level dep to the workspace root manifest
        let root_pkg_path = dir.path().join("package.json");
        let mut root_pkg: Value =
            serde_json::from_str(&std::fs::read_to_string(&root_pkg_path).unwrap()).unwrap();
        root_pkg["dependencies"] = json!({ "shared-tool": "1.0.0" });
        std::fs::write(
            &root_pkg_path,
            serde_json::to_string_pretty(&root_pkg).unwrap(),
        )
        .unwrap();

        let client = lpm_registry::RegistryClient::new();
        let result = run(
            &client,
            dir.path(),
            &["shared-tool".to_string()],
            &[],
            true, // -w
            false,
            false, // yes —  prompt is TTY-only; tests bypass via non-TTY
            true,
        )
        .await;
        assert!(result.is_ok());

        let root_after: Value =
            serde_json::from_str(&std::fs::read_to_string(&root_pkg_path).unwrap()).unwrap();
        assert!(root_after["dependencies"].get("shared-tool").is_none());

        // web member's local-only dep is untouched
        let web: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("packages/web/package.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(web["dependencies"]["local-only"], "1.0.0");
    }

    #[tokio::test]
    async fn run_uninstall_at_workspace_root_with_packages_no_flag_hard_errors() {
        let dir = tempfile::tempdir().unwrap();
        write_workspace_fixture(dir.path(), &[("foo", "packages/foo", &[("bar", "1.0.0")])]);
        let client = lpm_registry::RegistryClient::new();

        // No -w, no --filter, packages provided, cwd at workspace root → ambiguous
        let result = run(
            &client,
            dir.path(),
            &["bar".to_string()],
            &[],
            false,
            false,
            false, // yes —  prompt is TTY-only; tests bypass via non-TTY
            true,
        )
        .await;
        let error = result.unwrap_err();
        assert_eq!(error.error_code(), "ambiguous");
        assert!(
            error
                .to_string()
                .starts_with("ambiguous name: workspace root: `lpm uninstall <pkg>`"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn run_uninstall_in_member_dir_no_flag_targets_current_member() {
        let dir = tempfile::tempdir().unwrap();
        write_workspace_fixture(
            dir.path(),
            &[
                ("foo", "packages/foo", &[("lodash", "4.0.0")]),
                ("bar", "packages/bar", &[("lodash", "4.0.0")]),
            ],
        );
        let foo_dir = dir.path().join("packages/foo");

        let client = lpm_registry::RegistryClient::new();
        let result = run(
            &client,
            &foo_dir,
            &["lodash".to_string()],
            &[],
            false,
            false,
            false, // yes —  prompt is TTY-only; tests bypass via non-TTY
            true,
        )
        .await;
        assert!(result.is_ok(), "expected success: {result:?}");

        // foo lost lodash
        let foo: Value =
            serde_json::from_str(&std::fs::read_to_string(foo_dir.join("package.json")).unwrap())
                .unwrap();
        assert!(foo["dependencies"].get("lodash").is_none());

        // bar still has lodash
        let bar: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("packages/bar/package.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(bar["dependencies"]["lodash"], "4.0.0");
    }

    #[tokio::test]
    async fn run_uninstall_filter_no_match_with_fail_flag_errors() {
        let dir = tempfile::tempdir().unwrap();
        write_workspace_fixture(dir.path(), &[("foo", "packages/foo", &[("bar", "1.0.0")])]);
        let client = lpm_registry::RegistryClient::new();

        let result = run(
            &client,
            dir.path(),
            &["bar".to_string()],
            &["does-not-exist".to_string()],
            false,
            true,  // fail_if_no_match
            false, // yes —  prompt is TTY-only; tests bypass via non-TTY
            true,
        )
        .await;
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("--fail-if-no-match"));
    }

    #[tokio::test]
    async fn run_uninstall_filter_no_match_without_fail_flag_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        write_workspace_fixture(dir.path(), &[("foo", "packages/foo", &[("bar", "1.0.0")])]);
        let client = lpm_registry::RegistryClient::new();

        let result = run(
            &client,
            dir.path(),
            &["bar".to_string()],
            &["does-not-exist".to_string()],
            false,
            false,
            false, // yes —  prompt is TTY-only; tests bypass via non-TTY
            true,
        )
        .await;
        assert!(
            result.is_ok(),
            "no-match without --fail flag should be OK: {result:?}"
        );

        // bar is still in foo's manifest (nothing was removed)
        let foo: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("packages/foo/package.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(foo["dependencies"]["bar"], "1.0.0");
    }

    #[tokio::test]
    async fn run_uninstall_filter_no_match_with_fail_flag_includes_exact_match_hint_for_bare_names()
    {
        // When --fail-if-no-match fires and the filter list contains bare names
        // that would have substring-matched previously, the error message must
        // surface the D2 migration hint.
        let dir = tempfile::tempdir().unwrap();
        write_workspace_fixture(dir.path(), &[("foo", "packages/foo", &[("bar", "1.0.0")])]);
        let client = lpm_registry::RegistryClient::new();

        let result = run(
            &client,
            dir.path(),
            &["bar".to_string()],
            // Bare name filter that matches nothing: exact 'core' substring scenario.
            &["core".to_string()],
            false,
            true,  // fail_if_no_match
            false, // yes —  prompt is TTY-only; tests bypass via non-TTY
            true,
        )
        .await;
        assert!(result.is_err(), "fail_if_no_match must error on no match");

        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("match package names exactly"),
            "error must explain exact filter matching, got: {err}"
        );
        assert!(
            !err.contains("D2"),
            "error must not expose internal design note IDs, got: {err}"
        );
        assert!(
            err.contains("\"*core*\"") || err.contains("\"*/core\""),
            "error must suggest at least one glob form, got: {err}"
        );
    }

    #[tokio::test]
    async fn run_uninstall_filter_no_match_for_glob_filter_does_not_emit_exact_match_hint() {
        let dir = tempfile::tempdir().unwrap();
        write_workspace_fixture(dir.path(), &[("foo", "packages/foo", &[("bar", "1.0.0")])]);
        let client = lpm_registry::RegistryClient::new();

        let result = run(
            &client,
            dir.path(),
            &["bar".to_string()],
            &["nonexistent-*".to_string()], // glob that matches nothing
            false,
            true,
            false, // yes —  prompt is TTY-only; tests bypass via non-TTY
            true,
        )
        .await;
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            !err.contains("match package names exactly"),
            "glob-only filter must NOT trigger the exact-match hint, got: {err}"
        );
    }

    #[tokio::test]
    async fn run_uninstall_updates_targeted_root_projections_and_preserves_untargeted_importers() {
        let dir = tempfile::tempdir().unwrap();
        write_workspace_fixture(
            dir.path(),
            &[
                ("ui-a", "packages/ui-a", &[("foo", "1.0.0")]),
                ("ui-b", "packages/ui-b", &[("foo", "1.0.0")]),
                ("auth", "packages/auth", &[("foo", "1.0.0")]), // unrelated to filter
            ],
        );
        let root_lock = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
        write_workspace_union_lockfile(
            dir.path(),
            &[
                ("packages/ui-a", "foo", "1.0.0"),
                ("packages/ui-b", "foo", "1.0.0"),
                ("packages/auth", "foo", "1.0.0"),
            ],
        );

        let client = lpm_registry::RegistryClient::new();
        let result = run(
            &client,
            dir.path(),
            &["foo".to_string()],
            &["ui-*".to_string()], // matches ui-a and ui-b only
            false,
            false,
            false, // yes —  prompt is TTY-only; tests bypass via non-TTY
            true,
        )
        .await;
        assert!(result.is_ok(), "uninstall should succeed: {result:?}");

        let union = lpm_lockfile::Lockfile::read_fast(&root_lock).unwrap();
        for importer in ["packages/ui-a", "packages/ui-b"] {
            let projection = union.project_importer(importer).unwrap();
            assert!(projection.packages.is_empty());
            assert!(projection.importers["."].dependencies.is_empty());
        }
        let auth = union.project_importer("packages/auth").unwrap();
        assert_eq!(auth.packages.len(), 1);
        assert_eq!(auth.packages[0].name, "foo");
        assert_eq!(auth.importers["."].dependencies["foo"], "1.0.0");
    }

    // ── Install pipeline runs at member dir for filtered installs ───────────

    #[tokio::test]
    async fn run_uninstall_from_member_updates_that_importer_in_the_root_lockfile() {
        let dir = tempfile::tempdir().unwrap();
        write_workspace_fixture(dir.path(), &[("foo", "packages/foo", &[("bar", "1.0.0")])]);

        let foo_dir = dir.path().join("packages").join("foo");
        let foo_lock = foo_dir.join(lpm_lockfile::LOCKFILE_NAME);
        let root_lock = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
        write_workspace_union_lockfile(dir.path(), &[("packages/foo", "bar", "1.0.0")]);

        let client = lpm_registry::RegistryClient::new();
        let result = run(
            &client,
            &foo_dir,
            &["bar".to_string()],
            &[],
            false,
            false,
            false, // yes —  prompt is TTY-only; tests bypass via non-TTY
            true,
        )
        .await;
        assert!(result.is_ok());

        assert!(!foo_lock.exists());
        let union = lpm_lockfile::Lockfile::read_fast(&root_lock).unwrap();
        let projection = union.project_importer("packages/foo").unwrap();
        assert!(projection.packages.is_empty());
        assert!(projection.importers["."].dependencies.is_empty());
    }

    #[test]
    fn legacy_reachable_mask_indexes_aliases_multiple_versions_and_unparsable_versions() {
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.metadata.lockfile_version =
            lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES - 1;
        lockfile
            .root_aliases
            .insert("lodash-alias".to_string(), "lodash".to_string());
        lockfile.packages = vec![
            lpm_lockfile::LockedPackage {
                name: "lodash".to_string(),
                version: "4.17.20".to_string(),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                name: "lodash".to_string(),
                version: "4.17.21".to_string(),
                dependencies: vec!["helper-alias@1.0.0".to_string()],
                alias_dependencies: vec![["helper-alias".to_string(), "real-helper".to_string()]],
                peers: vec!["peer-dep@2.0.0".to_string()],
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                name: "lodash".to_string(),
                version: "5.0.0".to_string(),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                name: "real-helper".to_string(),
                version: "1.0.0".to_string(),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                name: "peer-dep".to_string(),
                version: "2.0.0".to_string(),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                name: "custom-nonsemver".to_string(),
                version: "git-abc123".to_string(),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                name: "orphan".to_string(),
                version: "0.1.0".to_string(),
                ..Default::default()
            },
        ];

        let direct_specs = HashMap::from([
            ("lodash-alias".to_string(), "npm:lodash@^4.17.0".to_string()),
            ("custom-nonsemver".to_string(), "^1.0.0".to_string()),
        ]);

        let mask = legacy_reachable_mask(&lockfile, &direct_specs, &HashMap::new());
        assert_eq!(mask, vec![false, true, false, true, true, true, false]);
    }

    #[test]
    fn uninstall_last_regular_dependency_retains_root_required_peer_dependency() {
        let tmp = tempfile::tempdir().unwrap();
        let project_dir = tmp.path();
        let updated_manifest = serde_json::json!({
            "name": "peer-root-app",
            "version": "1.0.0",
            "dependencies": {},
            "peerDependencies": {
                "react": "^18.0.0"
            }
        });
        std::fs::write(
            project_dir.join("package.json"),
            serde_json::to_string_pretty(&updated_manifest).unwrap(),
        )
        .unwrap();

        let registry_source = "registry+https://registry.npmjs.org";
        let foo_id = lpm_common::PackageInstanceId::derive(
            "foo",
            "1.0.0",
            registry_source,
            "node_modules/foo",
        );
        let react_id = lpm_common::PackageInstanceId::derive(
            "react",
            "18.2.0",
            registry_source,
            "node_modules/react",
        );
        let mut lockfile = lpm_lockfile::Lockfile::default();
        lockfile.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES;
        lockfile.packages = vec![
            lpm_lockfile::LockedPackage {
                instance_id: Some(foo_id),
                name: "foo".to_string(),
                version: "1.0.0".to_string(),
                source: Some(registry_source.to_string()),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                instance_id: Some(react_id),
                name: "react".to_string(),
                version: "18.2.0".to_string(),
                source: Some(registry_source.to_string()),
                ..Default::default()
            },
        ];
        lockfile.importers.insert(
            ".".to_string(),
            lpm_lockfile::ImporterSnapshot {
                dependencies: std::collections::BTreeMap::from([(
                    "foo".to_string(),
                    "^1.0.0".to_string(),
                )]),
                peer_dependencies: std::collections::BTreeMap::from([(
                    "react".to_string(),
                    "^18.0.0".to_string(),
                )]),
                ..lpm_lockfile::ImporterSnapshot::default()
            },
        );
        lockfile.ambient_peer_installs = vec!["react".to_string()];
        lockfile.root_resolutions.insert(
            "foo".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(foo_id),
                package: "foo".to_string(),
                version: "1.0.0".to_string(),
                source: Some(registry_source.to_string()),
            },
        );
        lockfile.root_resolutions.insert(
            "react".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(react_id),
                package: "react".to_string(),
                version: "18.2.0".to_string(),
                source: Some(registry_source.to_string()),
            },
        );

        let mut cache = InstalledManifestCache::new(project_dir);
        let report = prune_lockfile_with_state(
            project_dir,
            &["foo".to_string()],
            Some(&updated_manifest),
            Some(lockfile),
            &mut cache,
        )
        .expect("prune lockfile keeping root peer");

        assert_eq!(report.removed_packages.len(), 1);
        assert_eq!(report.removed_packages[0].name, "foo");
        let written = lpm_lockfile::Lockfile::read_fast(&project_dir.join("lpm.lock")).unwrap();
        assert_eq!(written.packages.len(), 1);
        assert_eq!(written.packages[0].name, "react");
        assert_eq!(written.ambient_peer_installs, vec!["react".to_string()]);
        assert!(written.root_resolutions.contains_key("react"));
        assert!(!written.root_resolutions.contains_key("foo"));
    }

    #[test]
    fn uninstall_dev_and_peer_dep_promotes_to_ambient_peer_when_auto_install_peers_enabled() {
        let tmp = tempfile::tempdir().unwrap();
        let project_dir = tmp.path();
        let updated_manifest = serde_json::json!({
            "name": "lib-with-peer",
            "version": "1.0.0",
            "devDependencies": {},
            "peerDependencies": {
                "react": ">=17"
            },
            "lpm": {
                "autoInstallPeers": true
            }
        });
        std::fs::write(
            project_dir.join("package.json"),
            serde_json::to_string_pretty(&updated_manifest).unwrap(),
        )
        .unwrap();

        let registry_source = "registry+https://registry.npmjs.org";
        let react_id = lpm_common::PackageInstanceId::derive(
            "react",
            "17.0.2",
            registry_source,
            "node_modules/react",
        );
        let mut lockfile = lpm_lockfile::Lockfile::default();
        lockfile.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES;
        lockfile.packages = vec![lpm_lockfile::LockedPackage {
            instance_id: Some(react_id),
            name: "react".to_string(),
            version: "17.0.2".to_string(),
            source: Some(registry_source.to_string()),
            ..Default::default()
        }];
        lockfile.importers.insert(
            ".".to_string(),
            lpm_lockfile::ImporterSnapshot {
                dev_dependencies: std::collections::BTreeMap::from([(
                    "react".to_string(),
                    "17.0.2".to_string(),
                )]),
                peer_dependencies: std::collections::BTreeMap::from([(
                    "react".to_string(),
                    ">=17".to_string(),
                )]),
                ..lpm_lockfile::ImporterSnapshot::default()
            },
        );
        lockfile.root_resolutions.insert(
            "react".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(react_id),
                package: "react".to_string(),
                version: "17.0.2".to_string(),
                source: Some(registry_source.to_string()),
            },
        );

        let mut cache = InstalledManifestCache::new(project_dir);
        let report = prune_lockfile_with_state(
            project_dir,
            &["react".to_string()],
            Some(&updated_manifest),
            Some(lockfile),
            &mut cache,
        )
        .expect("prune lockfile promoting retained peer to ambient peer");

        assert!(report.removed_packages.is_empty());
        assert!(report.retained_roots.contains("react"));
        let written = lpm_lockfile::Lockfile::read_fast(&project_dir.join("lpm.lock")).unwrap();
        assert_eq!(written.packages.len(), 1);
        assert_eq!(written.packages[0].name, "react");
        assert_eq!(written.ambient_peer_installs, vec!["react".to_string()]);
        assert!(written.root_resolutions.contains_key("react"));
    }

    #[test]
    fn uninstall_dev_and_peer_dep_prunes_cleanly_when_auto_install_peers_disabled() {
        let tmp = tempfile::tempdir().unwrap();
        let project_dir = tmp.path();
        let updated_manifest = serde_json::json!({
            "name": "lib-with-peer-no-auto",
            "version": "1.0.0",
            "devDependencies": {},
            "peerDependencies": {
                "react": ">=17"
            },
            "lpm": {
                "autoInstallPeers": false
            }
        });
        std::fs::write(
            project_dir.join("package.json"),
            serde_json::to_string_pretty(&updated_manifest).unwrap(),
        )
        .unwrap();

        let registry_source = "registry+https://registry.npmjs.org";
        let react_id = lpm_common::PackageInstanceId::derive(
            "react",
            "17.0.2",
            registry_source,
            "node_modules/react",
        );
        let mut lockfile = lpm_lockfile::Lockfile::default();
        lockfile.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES;
        lockfile.packages = vec![lpm_lockfile::LockedPackage {
            instance_id: Some(react_id),
            name: "react".to_string(),
            version: "17.0.2".to_string(),
            source: Some(registry_source.to_string()),
            ..Default::default()
        }];
        lockfile.importers.insert(
            ".".to_string(),
            lpm_lockfile::ImporterSnapshot {
                dev_dependencies: std::collections::BTreeMap::from([(
                    "react".to_string(),
                    "17.0.2".to_string(),
                )]),
                peer_dependencies: std::collections::BTreeMap::from([(
                    "react".to_string(),
                    ">=17".to_string(),
                )]),
                ..lpm_lockfile::ImporterSnapshot::default()
            },
        );
        lockfile.root_resolutions.insert(
            "react".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(react_id),
                package: "react".to_string(),
                version: "17.0.2".to_string(),
                source: Some(registry_source.to_string()),
            },
        );

        let mut cache = InstalledManifestCache::new(project_dir);
        let report = prune_lockfile_with_state(
            project_dir,
            &["react".to_string()],
            Some(&updated_manifest),
            Some(lockfile),
            &mut cache,
        )
        .expect("prune lockfile dropping non-ambient peer when autoInstallPeers is false");

        assert_eq!(report.removed_packages.len(), 1);
        assert_eq!(report.removed_packages[0].name, "react");
        assert!(!report.retained_roots.contains("react"));
        let written = lpm_lockfile::Lockfile::read_fast(&project_dir.join("lpm.lock")).unwrap();
        assert!(written.packages.is_empty());
        assert!(written.ambient_peer_installs.is_empty());
        assert!(written.root_resolutions.is_empty());
    }

    #[test]
    fn uninstall_dev_and_peer_dep_prunes_when_locked_version_misses_peer_range() {
        let tmp = tempfile::tempdir().unwrap();
        let project_dir = tmp.path();
        let updated_manifest = serde_json::json!({
            "name": "lib-with-unsatisfied-peer",
            "version": "1.0.0",
            "devDependencies": {},
            "peerDependencies": {
                "react": ">=18"
            },
            "lpm": {
                "autoInstallPeers": true
            }
        });
        std::fs::write(
            project_dir.join("package.json"),
            serde_json::to_string_pretty(&updated_manifest).unwrap(),
        )
        .unwrap();

        let registry_source = "registry+https://registry.npmjs.org";
        let react_id = lpm_common::PackageInstanceId::derive(
            "react",
            "17.0.2",
            registry_source,
            "node_modules/react",
        );
        let mut lockfile = lpm_lockfile::Lockfile::default();
        lockfile.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES;
        lockfile.packages = vec![lpm_lockfile::LockedPackage {
            instance_id: Some(react_id),
            name: "react".to_string(),
            version: "17.0.2".to_string(),
            source: Some(registry_source.to_string()),
            ..Default::default()
        }];
        lockfile.importers.insert(
            ".".to_string(),
            lpm_lockfile::ImporterSnapshot {
                dev_dependencies: std::collections::BTreeMap::from([(
                    "react".to_string(),
                    "17.0.2".to_string(),
                )]),
                peer_dependencies: std::collections::BTreeMap::from([(
                    "react".to_string(),
                    ">=18".to_string(),
                )]),
                ..lpm_lockfile::ImporterSnapshot::default()
            },
        );
        lockfile.root_resolutions.insert(
            "react".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(react_id),
                package: "react".to_string(),
                version: "17.0.2".to_string(),
                source: Some(registry_source.to_string()),
            },
        );

        let mut cache = InstalledManifestCache::new(project_dir);
        let report = prune_lockfile_with_state(
            project_dir,
            &["react".to_string()],
            Some(&updated_manifest),
            Some(lockfile),
            &mut cache,
        )
        .expect("prune lockfile dropping unsatisfied peer version");

        assert_eq!(report.removed_packages.len(), 1);
        assert_eq!(report.removed_packages[0].name, "react");
        let written = lpm_lockfile::Lockfile::read_fast(&project_dir.join("lpm.lock")).unwrap();
        assert!(written.packages.is_empty());
        assert!(written.ambient_peer_installs.is_empty());
        assert!(written.root_resolutions.is_empty());
    }

    #[test]
    fn uninstall_prunes_stale_patched_dependencies_and_updates_lockfile_fingerprint() {
        let tmp = tempfile::tempdir().unwrap();
        let project_dir = tmp.path();
        let pkg_json = "{\r\n    \"name\": \"demo\",\r\n    \"version\": \"1.0.0\",\r\n    \"dependencies\": {\r\n        \"ms\": \"^2.1.3\",\r\n        \"keep\": \"^1.0.0\"\r\n    },\r\n    \"lpm\": {\r\n        \"patchedDependencies\": {\r\n            \"ms@2.1.3\": {\r\n                \"path\": \"patches/ms@2.1.3.patch\",\r\n                \"originalIntegrity\": \"sha512-ms\"\r\n            }\r\n        }\r\n    }\r\n}\r\n";
        std::fs::write(project_dir.join("package.json"), pkg_json).unwrap();
        std::fs::create_dir_all(project_dir.join("patches")).unwrap();
        std::fs::write(
            project_dir.join("patches/ms@2.1.3.patch"),
            "diff --git a/x b/x\n",
        )
        .unwrap();

        let ms_id =
            lpm_common::PackageInstanceId::derive("ms", "2.1.3", "registry", "node_modules/ms");
        let keep_id =
            lpm_common::PackageInstanceId::derive("keep", "1.0.0", "registry", "node_modules/keep");
        let mut lockfile = lpm_lockfile::Lockfile::default();
        lockfile.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES;
        lockfile.packages = vec![
            lpm_lockfile::LockedPackage {
                name: "keep".into(),
                version: "1.0.0".into(),
                instance_id: Some(keep_id),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                name: "ms".into(),
                version: "2.1.3".into(),
                instance_id: Some(ms_id),
                ..Default::default()
            },
        ];
        lockfile.root_resolutions.insert(
            "ms".into(),
            lpm_lockfile::LockedRootResolution {
                package: "ms".into(),
                version: "2.1.3".into(),
                instance_id: Some(ms_id),
                source: None,
            },
        );
        lockfile.root_resolutions.insert(
            "keep".into(),
            lpm_lockfile::LockedRootResolution {
                package: "keep".into(),
                version: "1.0.0".into(),
                instance_id: Some(keep_id),
                source: None,
            },
        );
        lockfile.patches.insert(
            "ms@2.1.3".into(),
            lpm_lockfile::LockfilePatch {
                path: "patches/ms@2.1.3.patch".into(),
                sha256: "abc".into(),
                original_integrity: Some("sha512-ms".into()),
                applied: BTreeMap::new(),
            },
        );
        let root_importer = lpm_lockfile::ImporterSnapshot {
            dependencies: BTreeMap::from([
                ("keep".into(), "^1.0.0".into()),
                ("ms".into(), "^2.1.3".into()),
            ]),
            patches_fingerprint: Some("sha256-old".into()),
            ..Default::default()
        };
        lockfile.importers.insert(".".into(), root_importer);
        workspace_lockfile::write(project_dir, lockfile).unwrap();

        let result = uninstall_from_project(project_dir, &["ms".to_string()], false).unwrap();
        assert_eq!(result.removed, vec!["ms"]);

        let updated_raw = std::fs::read_to_string(project_dir.join("package.json")).unwrap();
        assert!(
            updated_raw.contains("\r\n    \"name\""),
            "uninstall should preserve CRLF and 4-space indentation: {updated_raw:?}"
        );
        let updated_json: Value = serde_json::from_str(&updated_raw).unwrap();
        assert!(
            updated_json.get("lpm").is_none(),
            "stale patchedDependencies entry should be pruned from package.json: {updated_json}"
        );
        assert!(
            !project_dir.join("patches/ms@2.1.3.patch").exists(),
            "unreferenced patch file on disk should be deleted"
        );

        let updated_lock = workspace_lockfile::read_project(project_dir).unwrap();
        assert!(updated_lock.patches.is_empty());
        assert_eq!(
            updated_lock
                .importers
                .get(".")
                .and_then(|imp| imp.patches_fingerprint.as_deref()),
            None
        );
    }

    #[test]
    fn uninstall_preserves_surviving_patch_state_entries_when_pruning_one_patch() {
        let tmp = tempfile::tempdir().unwrap();
        let project_dir = tmp.path();
        let pkg_json = serde_json::json!({
            "name": "demo",
            "version": "1.0.0",
            "dependencies": {
                "ms": "^2.1.3",
                "keep": "^1.0.0"
            },
            "lpm": {
                "patchedDependencies": {
                    "ms@2.1.3": {
                        "path": "patches/ms@2.1.3.patch",
                        "originalIntegrity": "sha512-ms"
                    },
                    "keep@1.0.0": {
                        "path": "patches/keep@1.0.0.patch",
                        "originalIntegrity": "sha512-keep"
                    }
                }
            }
        });
        std::fs::write(
            project_dir.join("package.json"),
            serde_json::to_string_pretty(&pkg_json).unwrap(),
        )
        .unwrap();
        std::fs::create_dir_all(project_dir.join("patches")).unwrap();
        std::fs::write(project_dir.join("patches/ms@2.1.3.patch"), "diff\n").unwrap();
        std::fs::write(project_dir.join("patches/keep@1.0.0.patch"), "diff\n").unwrap();

        let initial_state = lpm_cli_install::patch_state::PatchState::capture(vec![
            lpm_cli_install::patch_state::AppliedPatchHit {
                raw_key: "ms@2.1.3".into(),
                name: "ms".into(),
                version: "2.1.3".into(),
                patch_path: "patches/ms@2.1.3.patch".into(),
                original_integrity: Some("sha512-ms".into()),
                locations: vec!["node_modules/ms".into()],
                files_modified: 1,
                files_added: 0,
                files_deleted: 0,
                output_digests: Vec::new(),
            },
            lpm_cli_install::patch_state::AppliedPatchHit {
                raw_key: "keep@1.0.0".into(),
                name: "keep".into(),
                version: "1.0.0".into(),
                patch_path: "patches/keep@1.0.0.patch".into(),
                original_integrity: Some("sha512-keep".into()),
                locations: vec!["node_modules/keep".into()],
                files_modified: 1,
                files_added: 0,
                files_deleted: 0,
                output_digests: Vec::new(),
            },
        ]);
        lpm_cli_install::patch_state::write_state(project_dir, &initial_state).unwrap();

        let ms_id =
            lpm_common::PackageInstanceId::derive("ms", "2.1.3", "registry", "node_modules/ms");
        let keep_id =
            lpm_common::PackageInstanceId::derive("keep", "1.0.0", "registry", "node_modules/keep");
        let mut lockfile = lpm_lockfile::Lockfile::default();
        lockfile.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES;
        lockfile.packages = vec![
            lpm_lockfile::LockedPackage {
                name: "keep".into(),
                version: "1.0.0".into(),
                instance_id: Some(keep_id),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                name: "ms".into(),
                version: "2.1.3".into(),
                instance_id: Some(ms_id),
                ..Default::default()
            },
        ];
        lockfile.root_resolutions.insert(
            "ms".into(),
            lpm_lockfile::LockedRootResolution {
                package: "ms".into(),
                version: "2.1.3".into(),
                instance_id: Some(ms_id),
                source: None,
            },
        );
        lockfile.root_resolutions.insert(
            "keep".into(),
            lpm_lockfile::LockedRootResolution {
                package: "keep".into(),
                version: "1.0.0".into(),
                instance_id: Some(keep_id),
                source: None,
            },
        );
        lockfile.importers.insert(
            ".".into(),
            lpm_lockfile::ImporterSnapshot {
                dependencies: BTreeMap::from([
                    ("keep".into(), "^1.0.0".into()),
                    ("ms".into(), "^2.1.3".into()),
                ]),
                ..Default::default()
            },
        );
        workspace_lockfile::write(project_dir, lockfile).unwrap();

        let result = uninstall_from_project(project_dir, &["ms".to_string()], false).unwrap();
        assert_eq!(result.removed, vec!["ms"]);

        let remaining_state = lpm_cli_install::patch_state::read_state(project_dir)
            .expect("patch-state.json should survive with remaining patched packages");
        assert_eq!(remaining_state.applied.len(), 1);
        assert_eq!(remaining_state.applied[0].raw_key, "keep@1.0.0");

        let result2 = uninstall_from_project(project_dir, &["keep".to_string()], false).unwrap();
        assert_eq!(result2.removed, vec!["keep"]);
        assert!(
            !lpm_cli_install::patch_state::state_path(project_dir).exists(),
            "patch-state.json should be deleted once no patched packages remain"
        );
    }

    #[cfg(unix)]
    #[test]
    fn remove_owned_bin_shim_deletes_lpm_generated_unix_wrapper_and_preserves_foreign_files() {
        let dir = tempfile::tempdir().unwrap();
        let nm = dir.path().join("node_modules");
        let bin_dir = nm.join(".bin");
        let target_dir = nm.join("my-tool").join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&target_dir).unwrap();
        let target_script = target_dir.join("cli.js");
        std::fs::write(&target_script, "#!/usr/bin/env node\n").unwrap();

        let wrapper_path = bin_dir.join("my-tool");
        std::fs::write(
            &wrapper_path,
            "#!/bin/sh\nbasedir=$(dirname \"$0\")\nexec '/usr/bin/env' 'node' \"$basedir\"/'../my-tool/bin/cli.js' \"$@\"\n",
        )
        .unwrap();

        let foreign_path = bin_dir.join("custom-tool");
        std::fs::write(&foreign_path, "#!/bin/sh\necho user-owned\n").unwrap();

        let cap_bin =
            cap_std::fs::Dir::open_ambient_dir(&bin_dir, cap_std::ambient_authority()).unwrap();
        let (removed, freed) =
            remove_owned_bin_shim(&cap_bin, &wrapper_path, &target_script, true).unwrap();
        assert!(
            removed && freed > 0,
            "expected generated wrapper bytes to be freed"
        );
        assert!(
            !wrapper_path.exists(),
            "LPM-generated Unix bin wrapper must be removed on uninstall"
        );

        let (foreign_removed, foreign_freed) =
            remove_owned_bin_shim(&cap_bin, &foreign_path, &target_script, true).unwrap();
        assert!(!foreign_removed && foreign_freed == 0);
        assert!(
            foreign_path.exists(),
            "user-owned regular file in .bin must not be removed"
        );

        let custom_wrapper_path = bin_dir.join("custom-exec");
        std::fs::write(
            &custom_wrapper_path,
            format!(
                "#!/bin/sh\nexport CUSTOM_FLAG=1\nexec '/usr/bin/env' 'node' '{}' \"$@\"\n",
                target_script.display()
            ),
        )
        .unwrap();
        let (custom_removed, custom_freed) =
            remove_owned_bin_shim(&cap_bin, &custom_wrapper_path, &target_script, true).unwrap();
        assert!(!custom_removed && custom_freed == 0);
        assert!(
            custom_wrapper_path.exists(),
            "custom user wrapper with extra commands must not be treated as LPM-generated"
        );

        let quoted_abs = parse_generated_unix_bin_wrapper(
            "#!/bin/sh\nexec '/usr/bin/env' 'node' '/tmp/dir with '\\''quote'\\''/cli.js' \"$@\"\n",
            &bin_dir,
        );
        assert_eq!(
            quoted_abs.map(|wrapper| wrapper.target),
            Some(PathBuf::from("/tmp/dir with 'quote'/cli.js"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn parse_generated_unix_bin_wrapper_rejects_non_template_scripts_and_accepts_exact_bin_shims() {
        let dir = tempfile::tempdir().unwrap();
        let nm = dir.path().join("node_modules");
        let bin_dir = nm.join(".bin");
        let target_dir = nm.join("my-tool").join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&target_dir).unwrap();
        let target_script = target_dir.join("cli.js");
        std::fs::write(&target_script, "#!/usr/bin/env node\n").unwrap();

        let cap_bin =
            cap_std::fs::Dir::open_ambient_dir(&bin_dir, cap_std::ambient_authority()).unwrap();

        let user_node_flags = bin_dir.join("user-node-flags");
        std::fs::write(
            &user_node_flags,
            format!(
                "#!/bin/sh\nexec 'node' '--trace-warnings' '{}' \"$@\"\n",
                target_script.display()
            ),
        )
        .unwrap();
        let (removed, freed) =
            remove_owned_bin_shim(&cap_bin, &user_node_flags, &target_script, true).unwrap();
        assert!(!removed && freed == 0);
        assert!(
            user_node_flags.exists(),
            "user-owned script whose interpreter/args do not match target shebang must not be deleted"
        );

        let user_abs_node_flags = bin_dir.join("user-abs-node-flags");
        std::fs::write(
            &user_abs_node_flags,
            format!(
                "#!/bin/sh\nexec '/usr/bin/node' '--trace-warnings' '{}' \"$@\"\n",
                target_script.display()
            ),
        )
        .unwrap();
        let (abs_removed, abs_freed) =
            remove_owned_bin_shim(&cap_bin, &user_abs_node_flags, &target_script, true).unwrap();
        assert!(!abs_removed && abs_freed == 0);
        assert!(
            user_abs_node_flags.exists(),
            "user-owned wrapper with absolute interpreter and custom flags must not be deleted when target shebang differs"
        );

        let bare_shebang_target = target_dir.join("bare-node.js");
        std::fs::write(&bare_shebang_target, "#!node\nconsole.log('ok');\n").unwrap();
        let bare_node_wrapper = bin_dir.join("bare-node");
        std::fs::write(
            &bare_node_wrapper,
            format!(
                "#!/bin/sh\nexec 'node' '{}' \"$@\"\n",
                bare_shebang_target.display()
            ),
        )
        .unwrap();
        let (bare_removed, bare_freed) =
            remove_owned_bin_shim(&cap_bin, &bare_node_wrapper, &bare_shebang_target, true)
                .unwrap();
        assert!(
            bare_removed && bare_freed > 0,
            "LPM-generated wrapper for non-absolute #!node shebang must be removed"
        );
        assert!(
            !bare_node_wrapper.exists(),
            "LPM-generated wrapper matching target's #!node shebang must be deleted"
        );

        let bare_node_custom_flags = bin_dir.join("bare-node-custom");
        std::fs::write(
            &bare_node_custom_flags,
            format!(
                "#!/bin/sh\nexec 'node' '--trace-warnings' '{}' \"$@\"\n",
                bare_shebang_target.display()
            ),
        )
        .unwrap();
        let (bare_custom_removed, bare_custom_freed) = remove_owned_bin_shim(
            &cap_bin,
            &bare_node_custom_flags,
            &bare_shebang_target,
            true,
        )
        .unwrap();
        assert!(!bare_custom_removed && bare_custom_freed == 0);
        assert!(
            bare_node_custom_flags.exists(),
            "wrapper adding custom flags to a #!node target must not be deleted"
        );

        let no_shebang_target = target_dir.join("plain.js");
        std::fs::write(&no_shebang_target, "console.log('no shebang');\n").unwrap();
        let no_shebang_wrapper = bin_dir.join("plain-tool");
        std::fs::write(
            &no_shebang_wrapper,
            format!(
                "#!/bin/sh\nexec '/usr/bin/env' 'node' '{}' \"$@\"\n",
                no_shebang_target.display()
            ),
        )
        .unwrap();
        let (no_shebang_removed, no_shebang_freed) =
            remove_owned_bin_shim(&cap_bin, &no_shebang_wrapper, &no_shebang_target, true).unwrap();
        assert!(!no_shebang_removed && no_shebang_freed == 0);
        assert!(
            no_shebang_wrapper.exists(),
            "shebang wrapper targeting a file without a shebang must not be deleted"
        );

        for invalid in [
            "#!/bin/sh\nexec '' '/abs/cli.js' \"$@\"\n",
            "#!/bin/sh\nexec '/usr/bin/env' 'node' '--extra' '/abs/cli.js' \"$@\"\n",
            "#!/bin/sh\nexec '/abs/cli.js' \"$@\"\n",
            "#!/bin/sh\nbasedir=$(dirname \"$0\")\nNODE_PATH=\"$basedir/..${NODE_PATH:+:$NODE_PATH}\"\nexport NODE_PATH\nexec '/usr/bin/env' 'node' \"$basedir\"/'../my-tool/bin/cli.js' \"$@\"\n",
            "#!/bin/sh\nbasedir=$(dirname \"$0\")\nexec '/usr/bin/env' 'node' '/abs/cli.js' \"$@\"\n",
            "#!/bin/sh\nexec '/usr/bin/env' 'node' \"$basedir\"/'../my-tool/bin/cli.js' \"$@\"\n",
            "#!/bin/sh\nexec '/usr/bin/env'  'node' '/abs/cli.js' \"$@\"\n",
            "#!/bin/sh\nexec \"$basedir\"/'../my-tool/bin/cli.js' '/abs/cli.js' \"$@\"\n",
        ] {
            assert_eq!(
                parse_generated_unix_bin_wrapper(invalid, &bin_dir),
                None,
                "non-template wrapper must be rejected: {invalid:?}"
            );
        }

        let symlink_basedir = "p=\"$0\"\nwhile [ -L \"$p\" ]; do\n  d=$(CDPATH= cd -- \"$(dirname -- \"$p\")\" && pwd)\n  t=$(readlink -- \"$p\") || break\n  case \"$t\" in /*) p=\"$t\" ;; *) p=\"$d/$t\" ;; esac\ndone\nbasedir=$(CDPATH= cd -- \"$(dirname -- \"$p\")\" && pwd)\n";
        let store_rel_direct = format!(
            "#!/bin/sh\n{symlink_basedir}NODE_PATH=\"$basedir/..${{NODE_PATH:+:$NODE_PATH}}\"\nexport NODE_PATH\nexec \"$basedir\"/'../my-tool/bin/cli.js' \"$@\"\n"
        );
        assert_eq!(
            parse_generated_unix_bin_wrapper(&store_rel_direct, &bin_dir),
            Some(ParsedUnixBinWrapper {
                target: bin_dir.join("../my-tool/bin/cli.js"),
                invocation: ParsedUnixWrapperInvocation::Direct,
            })
        );

        let store_rel_with_hidden_direct = format!(
            "#!/bin/sh\n{symlink_basedir}NODE_PATH=\"$basedir/..${{NODE_PATH:+:$NODE_PATH}}:$basedir/\"'../../../node_modules/.lpm/node_modules'\nexport NODE_PATH\nexec \"$basedir\"/'../../../node_modules/.lpm/my-tool@1.0.0/node_modules/my-tool/bin/cli.js' \"$@\"\n"
        );
        assert_eq!(
            parse_generated_unix_bin_wrapper(&store_rel_with_hidden_direct, &bin_dir),
            Some(ParsedUnixBinWrapper {
                target: bin_dir.join(
                    "../../../node_modules/.lpm/my-tool@1.0.0/node_modules/my-tool/bin/cli.js"
                ),
                invocation: ParsedUnixWrapperInvocation::Direct,
            })
        );

        let store_abs_direct = "#!/bin/sh\nNODE_PATH='/proj/node_modules'${NODE_PATH:+:$NODE_PATH}\nexport NODE_PATH\nexec '/store/pkg/cli.js' \"$@\"\n";
        assert_eq!(
            parse_generated_unix_bin_wrapper(store_abs_direct, &bin_dir),
            Some(ParsedUnixBinWrapper {
                target: PathBuf::from("/store/pkg/cli.js"),
                invocation: ParsedUnixWrapperInvocation::Direct,
            })
        );

        let store_abs_with_hidden_direct = "#!/bin/sh\nNODE_PATH='/proj/node_modules'${NODE_PATH:+:$NODE_PATH}:'/ws/node_modules/.lpm/node_modules'\nexport NODE_PATH\nexec '/store/pkg/cli.js' \"$@\"\n";
        assert_eq!(
            parse_generated_unix_bin_wrapper(store_abs_with_hidden_direct, &bin_dir),
            Some(ParsedUnixBinWrapper {
                target: PathBuf::from("/store/pkg/cli.js"),
                invocation: ParsedUnixWrapperInvocation::Direct,
            })
        );

        let store_rel_shebang = format!(
            "#!/bin/sh\n{symlink_basedir}exec '/bin/sh' \"$basedir\"/'../my-tool/bin/cli.sh' \"$@\"\n"
        );
        assert_eq!(
            parse_generated_unix_bin_wrapper(&store_rel_shebang, &bin_dir),
            Some(ParsedUnixBinWrapper {
                target: bin_dir.join("../my-tool/bin/cli.sh"),
                invocation: ParsedUnixWrapperInvocation::Shebang {
                    interpreter: "/bin/sh".to_string(),
                    arg: None,
                },
            })
        );
    }

    #[test]
    fn reconcile_importer_dependencies_prunes_removed_catalog_resolutions() {
        let mut lockfile = lpm_lockfile::Lockfile::new();
        let mut default_catalog = BTreeMap::new();
        default_catalog.insert(
            "x".to_string(),
            lpm_lockfile::CatalogSnapshotEntry {
                specifier: "^1.0.0".to_string(),
                version: "1.0.0".to_string(),
                reference: "catalog:".to_string(),
            },
        );
        default_catalog.insert(
            "y".to_string(),
            lpm_lockfile::CatalogSnapshotEntry {
                specifier: "^2.0.0".to_string(),
                version: "2.0.0".to_string(),
                reference: "catalog:".to_string(),
            },
        );
        lockfile
            .catalogs
            .insert("default".to_string(), default_catalog.clone());
        let mut importer = lpm_lockfile::ImporterSnapshot::default();
        importer
            .dependencies
            .insert("x".to_string(), "catalog:".to_string());
        importer
            .dependencies
            .insert("y".to_string(), "catalog:".to_string());
        importer
            .catalog_resolutions
            .insert("default".to_string(), default_catalog);
        lockfile.importers.insert(".".to_string(), importer);

        // Manifest after uninstalling `x` (only `y: catalog:` remains).
        let manifest = serde_json::json!({
            "name": "web",
            "version": "1.0.0",
            "dependencies": {
                "y": "catalog:"
            }
        });
        reconcile_importer_dependencies(&mut lockfile, &manifest, None);

        assert!(
            lockfile
                .catalogs
                .get("default")
                .is_some_and(|entries| !entries.contains_key("x") && entries.contains_key("y")),
            "lockfile.catalogs must drop uninstalled `x` and keep `y`, got: {:?}",
            lockfile.catalogs
        );
        let imp = lockfile.importers.get(".").unwrap();
        assert!(
            imp.catalog_resolutions
                .get("default")
                .is_some_and(|entries| !entries.contains_key("x") && entries.contains_key("y")),
            "importer.catalog_resolutions must drop uninstalled `x` and keep `y`, got: {:?}",
            imp.catalog_resolutions
        );
    }

    #[test]
    fn reconcile_importer_dependencies_retains_raw_override_and_workspace_root_catalog_refs() {
        let tmp = tempfile::tempdir().unwrap();
        let member_dir = tmp.path().join("packages/web");
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::write(
            tmp.path().join("package.json"),
            r#"{
  "name": "ws-root",
  "private": true,
  "workspaces": ["packages/*"],
  "catalog": {
    "ov-pkg": "^1.0.0",
    "ext-pkg": "^2.0.0",
    "removed-pkg": "^3.0.0"
  },
  "overrides": {
    "ov-pkg": "catalog:"
  },
  "lpm": {
    "packageExtensions": {
      "some-lib@*": {
        "dependencies": {
          "ext-pkg": "catalog:"
        }
      }
    }
  }
}"#,
        )
        .unwrap();
        std::fs::write(
            member_dir.join("package.json"),
            r#"{"name":"@ws/web","version":"1.0.0","dependencies":{}}"#,
        )
        .unwrap();

        let mut lockfile = lpm_lockfile::Lockfile::new();
        let mut default_catalog = BTreeMap::new();
        for (name, spec, ver) in [
            ("ov-pkg", "^1.0.0", "1.0.0"),
            ("ext-pkg", "^2.0.0", "2.0.0"),
            ("removed-pkg", "^3.0.0", "3.0.0"),
        ] {
            default_catalog.insert(
                name.to_string(),
                lpm_lockfile::CatalogSnapshotEntry {
                    specifier: spec.to_string(),
                    version: ver.to_string(),
                    reference: "catalog:".to_string(),
                },
            );
        }
        lockfile
            .catalogs
            .insert("default".to_string(), default_catalog.clone());
        let mut importer = lpm_lockfile::ImporterSnapshot::default();
        importer
            .overrides
            .insert("ov-pkg".to_string(), "^1.0.0".to_string());
        importer
            .catalog_resolutions
            .insert("default".to_string(), default_catalog);
        lockfile.importers.insert(".".to_string(), importer);

        let member_manifest = serde_json::json!({
            "name": "@ws/web",
            "version": "1.0.0",
            "dependencies": {}
        });
        reconcile_importer_dependencies(&mut lockfile, &member_manifest, Some(&member_dir));

        let remaining = lockfile
            .importers
            .get(".")
            .and_then(|imp| imp.catalog_resolutions.get("default"))
            .expect("default catalog resolutions should remain");
        assert!(
            remaining.contains_key("ov-pkg"),
            "root override catalog ref must be retained"
        );
        assert!(
            remaining.contains_key("ext-pkg"),
            "root packageExtensions catalog ref must be retained"
        );
        assert!(
            !remaining.contains_key("removed-pkg"),
            "unreferenced catalog entry must be pruned"
        );
    }

    #[test]
    fn peer_spec_version_check_rejects_cross_name_npm_alias() {
        assert!(version_satisfies_peer_spec("foo", "1.2.3", "^1.0.0"));
        assert!(version_satisfies_peer_spec(
            "foo",
            "1.2.3",
            "npm:foo@^1.0.0"
        ));
        assert!(!version_satisfies_peer_spec(
            "foo",
            "1.2.3",
            "npm:bar@^1.0.0"
        ));
    }

    #[test]
    fn swift_manifest_identity_scan_ignores_comments_prefixes_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let identities = vec![(0, "lpmdev.acme_kit".to_string())];

        std::fs::write(
            dir.path().join("Package.swift"),
            r#"// swift-tools-version: 5.9
// .package(id: "lpmdev.acme_kit", from: "1.0.0")
/* .product(name: "Kit", package: "lpmdev.acme_kit") */
import PackageDescription
let package = Package(
    name: "App",
    dependencies: [
        .package(id: "lpmdev.acme_kit-extra", from: "1.0.0"),
    ]
)
"#,
        )
        .unwrap();
        assert!(
            !dir_swift_manifests_mention_any_identity(dir.path(), &identities),
            "comments and longer identity prefixes must not trigger Swift manifest probing"
        );

        #[cfg(unix)]
        {
            let target = dir.path().join("external.swift");
            std::fs::write(&target, r#".package(id: "lpmdev.acme_kit", from: "1.0.0")"#).unwrap();
            std::os::unix::fs::symlink(&target, dir.path().join("Package@swift-6.swift")).unwrap();
            assert!(
                !dir_swift_manifests_mention_any_identity(dir.path(), &identities),
                "symlinked Swift manifest must not be read during uninstall probe"
            );
            std::fs::remove_file(dir.path().join("Package@swift-6.swift")).unwrap();
        }

        std::fs::write(
            dir.path().join("Package@swift-6.swift"),
            r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "App",
    dependencies: [
        .package(id: "lpmdev.acme_kit", from: "1.0.0"),
    ]
)
"#,
        )
        .unwrap();
        assert!(dir_swift_manifests_mention_any_identity(
            dir.path(),
            &identities
        ));
    }

    #[test]
    fn package_json_uninstall_membership_strips_bom_and_ignores_peer_or_optional_sections() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_json = dir.path().join("package.json");
        std::fs::write(
            &pkg_json,
            "\u{FEFF}{\"dependencies\":{\"@lpm.dev/acme.a\":\"^1.0.0\"},\"devDependencies\":{\"@lpm.dev/acme.b\":\"^1.0.0\"},\"peerDependencies\":{\"@lpm.dev/acme.peer\":\"^1.0.0\"},\"optionalDependencies\":{\"@lpm.dev/acme.opt\":\"^1.0.0\"}}",
        )
        .unwrap();

        assert!(package_json_declares_all_packages(
            &pkg_json,
            &["@lpm.dev/acme.a".into(), "@lpm.dev/acme.b".into()]
        ));
        assert!(!package_json_declares_all_packages(
            &pkg_json,
            &["@lpm.dev/acme.peer".into()]
        ));
        assert!(!package_json_declares_all_packages(
            &pkg_json,
            &["@lpm.dev/acme.opt".into()]
        ));
    }

    #[test]
    fn parsed_lockfile_cache_parses_workspace_lockfile_once_across_members() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let member_a = root.join("packages/a");
        let member_b = root.join("packages/b");
        std::fs::create_dir_all(&member_a).unwrap();
        std::fs::create_dir_all(&member_b).unwrap();

        let mut union = lpm_lockfile::Lockfile::new();
        let mut lock_a = lpm_lockfile::Lockfile::new();
        lock_a
            .importers
            .insert(".".to_string(), lpm_lockfile::ImporterSnapshot::default());
        let mut lock_b = lpm_lockfile::Lockfile::new();
        lock_b
            .importers
            .insert(".".to_string(), lpm_lockfile::ImporterSnapshot::default());
        union.absorb_importer("packages/a", lock_a).unwrap();
        union.absorb_importer("packages/b", lock_b).unwrap();
        let lock_path = root.join(lpm_lockfile::LOCKFILE_NAME);
        union.write_to_file(&lock_path).unwrap();

        let mut cache = ParsedLockfileCache::default();
        let first = cache
            .read_lockfile_content_for_install_hash(&member_a, &lock_path)
            .expect("member a projection");
        let second = cache
            .read_lockfile_content_for_install_hash(&member_b, &lock_path)
            .expect("member b projection");
        let third = cache
            .read_lockfile_content_for_install_hash(root, &lock_path)
            .expect("root projection");

        assert!(!first.is_empty());
        assert!(!second.is_empty());
        assert!(!third.is_empty());
        assert_eq!(
            cache.parse_count, 1,
            "workspace lockfile must be read and parsed only once across all members"
        );

        cache.invalidate(&lock_path);
        let _ = cache
            .read_lockfile_content_for_install_hash(&member_a, &lock_path)
            .expect("re-read after invalidate");
        assert_eq!(cache.parse_count, 2);
    }
}
