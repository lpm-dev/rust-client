//! Cache key computation for task caching.
//!
//! A cache key is a SHA-256 hash of everything that affects a task's output:
//! - Source files matching input globs
//! - The complete package.json contract
//! - The command string
//! - Environment variables
//! - Node.js version

use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt, OpenOptionsSyncExt};
use cap_std::fs::Dir;
use lpm_common::LpmError;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
mod cache_glob;
#[cfg(unix)]
use cache_glob::for_each_cache_glob_match;

const ECOSYSTEM_LOCKFILES: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
    "deno.lock",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkspaceContractFingerprint([u8; 32]);

#[derive(Clone, Debug)]
pub struct FilesystemValidation {
    root: PathBuf,
    fixed_names: Vec<String>,
    globs: Vec<String>,
    fingerprint: [u8; 32],
}

impl FilesystemValidation {
    pub fn is_unchanged(&self) -> Result<bool, LpmError> {
        Ok(
            compute_validation_fingerprint(&self.root, &self.fixed_names, &self.globs)?
                == self.fingerprint,
        )
    }

    /// The first file, in path order, that both these validation globs and
    /// `output_globs` match: a task that writes it changes its own inputs.
    pub fn first_file_also_matched_by_outputs(
        &self,
        output_globs: &[String],
    ) -> Result<Option<PathBuf>, LpmError> {
        let outputs: std::collections::HashSet<PathBuf> =
            crate::cache::collect_output_files(&self.root, output_globs)?
                .into_iter()
                .collect();
        if outputs.is_empty() {
            return Ok(None);
        }
        let mut first: Option<PathBuf> = None;
        for pattern in &self.globs {
            for expanded in expand_glob(pattern) {
                for_each_cache_glob_match(&self.root, &expanded, |relative| {
                    if outputs.contains(&relative)
                        && first.as_ref().is_none_or(|current| relative < *current)
                    {
                        first = Some(relative);
                    }
                    Ok(())
                })?;
            }
        }
        Ok(first)
    }
}

pub struct WorkspaceContractSnapshot {
    pub fingerprint: WorkspaceContractFingerprint,
    pub validation: FilesystemValidation,
}

pub struct CacheKeySnapshot {
    pub key: String,
    pub validation: FilesystemValidation,
}

pub fn compute_dependency_fingerprint(dependency_identities: &[(String, String)]) -> String {
    let mut hasher = Sha256::new();
    hash_record(&mut hasher, 0, &[b"task-dependencies-v1"]);
    let mut identities: Vec<_> = dependency_identities.iter().collect();
    identities.sort_unstable();
    for (task, identity) in identities {
        hash_record(&mut hasher, 1, &[task.as_bytes(), identity.as_bytes()]);
    }
    hex::encode(hasher.finalize())
}

/// Compute a cache key for a task.
///
/// The key is a hex-encoded SHA-256 hash of all inputs that affect the output.
/// Includes a format version prefix so key format changes invalidate old caches.
pub fn compute_cache_key(
    project_dir: &Path,
    command: &str,
    extra_args: &[String],
    runtime_identities: &[(String, String)],
    input_globs: &[String],
    env_vars: &HashMap<OsString, OsString>,
    package_json: &str,
) -> Result<String, LpmError> {
    compute_cache_key_with_workspace_root(
        project_dir,
        None,
        &[],
        command,
        extra_args,
        runtime_identities,
        input_globs,
        env_vars,
        package_json,
    )
}

/// Compute a task cache key with an optional containing-workspace contract.
#[expect(
    clippy::too_many_arguments,
    reason = "cache identity inputs are separate typed domains"
)]
pub fn compute_cache_key_with_workspace_root(
    project_dir: &Path,
    workspace_root: Option<&Path>,
    dependency_identities: &[(String, String)],
    command: &str,
    extra_args: &[String],
    runtime_identities: &[(String, String)],
    input_globs: &[String],
    env_vars: &HashMap<OsString, OsString>,
    package_json: &str,
) -> Result<String, LpmError> {
    let workspace_contract = workspace_root
        .map(compute_workspace_contract_fingerprint)
        .transpose()?;
    compute_cache_key_with_workspace_contract(
        project_dir,
        workspace_contract.as_ref(),
        dependency_identities,
        command,
        extra_args,
        runtime_identities,
        input_globs,
        env_vars,
        package_json,
    )
}

/// Compute a task cache key with a precomputed containing-workspace contract.
#[expect(
    clippy::too_many_arguments,
    reason = "cache identity inputs are separate typed domains"
)]
pub fn compute_cache_key_with_workspace_contract(
    project_dir: &Path,
    workspace_contract: Option<&WorkspaceContractFingerprint>,
    dependency_identities: &[(String, String)],
    command: &str,
    extra_args: &[String],
    runtime_identities: &[(String, String)],
    input_globs: &[String],
    env_vars: &HashMap<OsString, OsString>,
    package_json: &str,
) -> Result<String, LpmError> {
    Ok(compute_cache_key_snapshot_with_workspace_contract(
        project_dir,
        workspace_contract,
        dependency_identities,
        command,
        extra_args,
        runtime_identities,
        input_globs,
        env_vars,
        package_json,
    )?
    .key)
}

#[expect(
    clippy::too_many_arguments,
    reason = "cache identity inputs are separate typed domains"
)]
pub fn compute_cache_key_snapshot_with_workspace_contract(
    project_dir: &Path,
    workspace_contract: Option<&WorkspaceContractFingerprint>,
    dependency_identities: &[(String, String)],
    command: &str,
    extra_args: &[String],
    runtime_identities: &[(String, String)],
    input_globs: &[String],
    env_vars: &HashMap<OsString, OsString>,
    package_json: &str,
) -> Result<CacheKeySnapshot, LpmError> {
    for _ in 0..3 {
        let (before, captured_entries) =
            capture_cache_input_validation_with_entries(project_dir, input_globs)?;
        let Some(key) = compute_cache_key_inner(
            project_dir,
            workspace_contract,
            dependency_identities,
            command,
            extra_args,
            runtime_identities,
            env_vars,
            package_json,
            (&before.root, &captured_entries),
        )?
        else {
            continue;
        };
        let after = capture_cache_input_validation(project_dir, input_globs)?;
        if before.fingerprint == after.fingerprint {
            return Ok(CacheKeySnapshot {
                key,
                validation: after,
            });
        }
    }
    Err(LpmError::Task(
        "task cache inputs changed while their identity was captured".into(),
    ))
}

/// The version of what a key stands for. It moves whenever an entry an
/// earlier version stored can't stand for one this version stores: an
/// earlier entry may hold what a nested `lpm` read of another project with
/// personal overrides, which it didn't track, or name no folder an `lpm`
/// found no env project for, which this version checks still has none.
const KEY_VERSION: &[u8] = b"cache-v12";

#[expect(
    clippy::too_many_arguments,
    reason = "cache identity inputs are separate typed domains"
)]
fn compute_cache_key_inner(
    project_dir: &Path,
    workspace_contract: Option<&WorkspaceContractFingerprint>,
    dependency_identities: &[(String, String)],
    command: &str,
    extra_args: &[String],
    runtime_identities: &[(String, String)],
    env_vars: &HashMap<OsString, OsString>,
    package_json: &str,
    pre_collected: (&Path, &[CapturedInputEntry]),
) -> Result<Option<String>, LpmError> {
    let mut hasher = Sha256::new();

    hash_record(&mut hasher, 0, &[KEY_VERSION]);

    hash_record(&mut hasher, 1, &[command.as_bytes()]);

    // The task contract itself affects cache validity even when callers use
    // custom input globs. Hash the project config independently so changes to
    // outputs, environments, or dependency edges cannot reuse an older entry.
    let project = open_project_directory(project_dir)?;
    let mut read_buf = Vec::new();
    hash_implicit_project_file(&mut hasher, &project, "config", "lpm.json", &mut read_buf)?;
    hash_implicit_project_file(
        &mut hasher,
        &project,
        "workspace-config",
        "pnpm-workspace.yaml",
        &mut read_buf,
    )?;
    hash_implicit_project_file(
        &mut hasher,
        &project,
        "workspace-config",
        ".yarnrc.yml",
        &mut read_buf,
    )?;
    hash_implicit_project_file(&mut hasher, &project, "lockfile", "lpm.lock", &mut read_buf)?;
    for name in ECOSYSTEM_LOCKFILES {
        hash_implicit_project_file(&mut hasher, &project, "lockfile", name, &mut read_buf)?;
    }
    if let Some(workspace_contract) = workspace_contract {
        hash_record(&mut hasher, 9, &[&workspace_contract.0]);
    }
    let mut dependency_identities: Vec<_> = dependency_identities.iter().collect();
    dependency_identities.sort_unstable();
    for (task, identity) in dependency_identities {
        hash_record(&mut hasher, 8, &[task.as_bytes(), identity.as_bytes()]);
    }

    for argument in extra_args {
        hash_record(&mut hasher, 2, &[argument.as_bytes()]);
    }

    for (runtime, identity) in runtime_identities {
        hash_record(&mut hasher, 3, &[runtime.as_bytes(), identity.as_bytes()]);
    }

    // 2. Complete package contract, canonicalized for deterministic key ordering.
    let canonical_package = canonicalize_json(package_json);
    hash_record(&mut hasher, 4, &[canonical_package.as_bytes()]);

    // 3. Environment variables (sorted by key)
    // Hashed as raw bytes: two values that differ only in bytes that are not
    // valid UTF-8 must not share a cache entry. For UTF-8 these are the bytes
    // a `String` would hash.
    let mut env_keys: Vec<&OsString> = env_vars.keys().collect();
    env_keys.sort();
    for key in env_keys {
        hash_record(
            &mut hasher,
            5,
            &[key.as_encoded_bytes(), env_vars[key].as_encoded_bytes()],
        );
    }

    // 4. Source file contents matching input globs
    let (canonical_project, entries) = pre_collected;
    let Some(files) = collect_input_files_from_captured(canonical_project, entries, &mut read_buf)?
    else {
        return Ok(None);
    };
    for (path, content_hash) in &files {
        let path_bytes = encode_relative_path(path)?;
        hash_record(&mut hasher, 6, &[&path_bytes, content_hash.as_bytes()]);
    }

    let result = hasher.finalize();
    Ok(Some(hex::encode(result)))
}

pub fn compute_workspace_contract_fingerprint(
    workspace_root: &Path,
) -> Result<WorkspaceContractFingerprint, LpmError> {
    Ok(compute_workspace_contract_snapshot(workspace_root)?.fingerprint)
}

pub fn compute_workspace_contract_snapshot(
    workspace_root: &Path,
) -> Result<WorkspaceContractSnapshot, LpmError> {
    for _ in 0..3 {
        let before = capture_workspace_contract_validation(workspace_root)?;
        let fingerprint = compute_workspace_contract_fingerprint_inner(workspace_root)?;
        let after = capture_workspace_contract_validation(workspace_root)?;
        if before.fingerprint == after.fingerprint {
            return Ok(WorkspaceContractSnapshot {
                fingerprint,
                validation: after,
            });
        }
    }
    Err(LpmError::Task(
        "workspace cache contract changed while its identity was captured".into(),
    ))
}

fn compute_workspace_contract_fingerprint_inner(
    workspace_root: &Path,
) -> Result<WorkspaceContractFingerprint, LpmError> {
    let mut hasher = Sha256::new();
    hash_record(&mut hasher, 0, &[b"workspace-contract-v2"]);
    let workspace = open_project_directory(workspace_root)?;
    let mut read_buf = Vec::new();
    for name in ["package.json", "pnpm-workspace.yaml", ".yarnrc.yml"] {
        hash_implicit_project_file(
            &mut hasher,
            &workspace,
            "workspace-config",
            name,
            &mut read_buf,
        )?;
    }
    hash_workspace_root_lpm_json(&mut hasher, &workspace, &mut read_buf)?;
    hash_implicit_project_file(
        &mut hasher,
        &workspace,
        "workspace-lockfile",
        "lpm.lock",
        &mut read_buf,
    )?;
    for name in ECOSYSTEM_LOCKFILES {
        hash_implicit_project_file(
            &mut hasher,
            &workspace,
            "workspace-lockfile",
            name,
            &mut read_buf,
        )?;
    }
    Ok(WorkspaceContractFingerprint(hasher.finalize().into()))
}

/// Hash the workspace root's `lpm.json` excluding top-level `tasks`.
///
/// Effective per-task configs (merged from root + member) are hashed into each
/// member task's cache key instead, so editing `tasks.test` at the root does
/// not invalidate member `build` or `lint` cache entries.
fn hash_workspace_root_lpm_json(
    hasher: &mut Sha256,
    workspace: &Dir,
    read_buf: &mut Vec<u8>,
) -> Result<(), LpmError> {
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No).nonblock(true);
    let file = match workspace.open_with("lpm.json", &options) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(LpmError::Task(format!(
                "failed to open task cache workspace-config file 'lpm.json' without following links: {error}"
            )));
        }
    };
    let mut file = file.into_std();
    let metadata = file.metadata().map_err(|error| {
        LpmError::Task(format!(
            "failed to inspect task cache workspace-config file 'lpm.json': {error}"
        ))
    })?;
    if !metadata.is_file() {
        return Err(LpmError::Task(
            "task cache workspace-config file 'lpm.json' is not a regular file".to_string(),
        ));
    }
    if metadata.len() <= lpm_common::CONFIG_FILE_SIZE_CAP_BYTES {
        use std::io::Read as _;
        use std::io::Seek as _;
        read_buf.clear();
        (&mut file)
            .take(lpm_common::CONFIG_FILE_SIZE_CAP_BYTES + 1)
            .read_to_end(read_buf)
            .map_err(|error| {
                LpmError::Task(format!(
                    "failed to read task cache workspace-config file 'lpm.json': {error}"
                ))
            })?;
        if (read_buf.len() as u64) <= lpm_common::CONFIG_FILE_SIZE_CAP_BYTES {
            if let Ok(text) = std::str::from_utf8(read_buf)
                && let Ok(mut value) =
                    serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(text))
                && let Some(obj) = value.as_object_mut()
            {
                obj.remove("tasks");
                let canonical = serde_json::to_string(&canonicalize_value(&value))
                    .unwrap_or_else(|_| text.to_string());
                let hash = hex::encode(Sha256::digest(canonical.as_bytes()));
                hash_implicit_file_value(hasher, "workspace-config", "lpm.json", &hash);
                return Ok(());
            }
            let hash = hex::encode(Sha256::digest(&*read_buf));
            hash_implicit_file_value(hasher, "workspace-config", "lpm.json", &hash);
            return Ok(());
        }
        let _ = file.rewind();
    }
    let hash =
        file_content_hash_with_metadata(&mut file, &metadata, read_buf).map_err(|error| {
            LpmError::Task(format!(
                "failed to hash task cache workspace-config file 'lpm.json': {error}"
            ))
        })?;
    hash_implicit_file_value(hasher, "workspace-config", "lpm.json", &hash);
    Ok(())
}

pub fn capture_task_output_validation(
    project_dir: &Path,
    output_globs: &[String],
) -> Result<FilesystemValidation, LpmError> {
    capture_filesystem_validation(project_dir, Vec::new(), output_globs.to_vec())
}

/// Capture a content fingerprint and validation handle for all non-ignored source
/// files in a workspace package directory (used when an inherited `^task` skips
/// over a scriptless source-only upstream package).
pub fn capture_package_source_validation(
    project_dir: &Path,
) -> Result<(String, FilesystemValidation), LpmError> {
    let validation = capture_cache_input_validation(project_dir, &["**/*".to_string()])?;
    let fingerprint = hex::encode(validation.fingerprint);
    Ok((fingerprint, validation))
}

struct CapturedInputEntry {
    relative: PathBuf,
    unlinked_metadata: Option<std::fs::Metadata>,
    unlinked_identity: Option<Vec<u8>>,
}

fn cache_input_fixed_names() -> Vec<String> {
    let mut fixed_names = BTreeSet::from([
        "package.json".to_string(),
        "lpm.json".to_string(),
        "pnpm-workspace.yaml".to_string(),
        ".yarnrc.yml".to_string(),
        "lpm.lock".to_string(),
    ]);
    fixed_names.extend(ECOSYSTEM_LOCKFILES.iter().map(|name| (*name).to_string()));
    fixed_names.into_iter().collect()
}

fn capture_cache_input_validation(
    project_dir: &Path,
    input_globs: &[String],
) -> Result<FilesystemValidation, LpmError> {
    capture_filesystem_validation(project_dir, cache_input_fixed_names(), input_globs.to_vec())
}

fn capture_cache_input_validation_with_entries(
    project_dir: &Path,
    input_globs: &[String],
) -> Result<(FilesystemValidation, Vec<CapturedInputEntry>), LpmError> {
    let root = project_dir.canonicalize().map_err(|error| {
        LpmError::Task(format!(
            "failed to resolve task cache validation root {}: {error}",
            project_dir.display()
        ))
    })?;
    let fixed_names = cache_input_fixed_names();
    let globs = input_globs.to_vec();
    let (fingerprint, entries) =
        compute_validation_fingerprint_canonical_with_entries(&root, &fixed_names, &globs, true)?;
    Ok((
        FilesystemValidation {
            root,
            fixed_names,
            globs,
            fingerprint,
        },
        entries,
    ))
}

fn capture_workspace_contract_validation(
    workspace_root: &Path,
) -> Result<FilesystemValidation, LpmError> {
    let mut fixed_names = BTreeSet::from([
        "package.json".to_string(),
        "lpm.json".to_string(),
        "pnpm-workspace.yaml".to_string(),
        ".yarnrc.yml".to_string(),
        "lpm.lock".to_string(),
    ]);
    fixed_names.extend(ECOSYSTEM_LOCKFILES.iter().map(|name| (*name).to_string()));
    capture_filesystem_validation(
        workspace_root,
        fixed_names.into_iter().collect(),
        Vec::new(),
    )
}

fn capture_filesystem_validation(
    root: &Path,
    fixed_names: Vec<String>,
    globs: Vec<String>,
) -> Result<FilesystemValidation, LpmError> {
    let root = root.canonicalize().map_err(|error| {
        LpmError::Task(format!(
            "failed to resolve task cache validation root {}: {error}",
            root.display()
        ))
    })?;
    let fingerprint = compute_validation_fingerprint_canonical(&root, &fixed_names, &globs)?;
    Ok(FilesystemValidation {
        root,
        fixed_names,
        globs,
        fingerprint,
    })
}

fn compute_validation_fingerprint(
    root: &Path,
    fixed_names: &[String],
    globs: &[String],
) -> Result<[u8; 32], LpmError> {
    let canonical_root = root.canonicalize().map_err(|error| {
        LpmError::Task(format!(
            "failed to resolve task cache validation root {}: {error}",
            root.display()
        ))
    })?;
    compute_validation_fingerprint_canonical(&canonical_root, fixed_names, globs)
}

const PARALLEL_STAT_THRESHOLD: usize = 64;
const PARALLEL_HASH_THRESHOLD: usize = 16;

struct InspectedValidationEntry {
    relative: PathBuf,
    is_link: bool,
    metadata_bytes: Vec<u8>,
    link_target: Option<Vec<u8>>,
    metadata: Option<std::fs::Metadata>,
}

fn inspect_validation_entry(
    canonical_root: &Path,
    relative: PathBuf,
    keep_metadata: bool,
) -> Result<InspectedValidationEntry, LpmError> {
    let path = canonical_root.join(&relative);
    let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
        LpmError::Task(format!(
            "failed to inspect task cache validation path {}: {error}",
            path.display()
        ))
    })?;
    let is_link = lpm_common::is_symlink_or_junction(&metadata);
    let metadata_bytes =
        validation_metadata_identity_bytes(&path, false, &metadata, metadata.is_dir() && !is_link);
    let link_target = if is_link {
        let target = std::fs::read_link(&path).map_err(|error| {
            LpmError::Task(format!(
                "failed to read task cache validation link {}: {error}",
                path.display()
            ))
        })?;
        Some(os_str_bytes(target.as_os_str()))
    } else {
        None
    };
    Ok(InspectedValidationEntry {
        relative,
        is_link,
        metadata_bytes,
        link_target,
        metadata: keep_metadata.then_some(metadata),
    })
}

fn compute_validation_fingerprint_canonical(
    canonical_root: &Path,
    fixed_names: &[String],
    globs: &[String],
) -> Result<[u8; 32], LpmError> {
    let (fingerprint, _) = compute_validation_fingerprint_canonical_with_entries(
        canonical_root,
        fixed_names,
        globs,
        false,
    )?;
    Ok(fingerprint)
}

fn compute_validation_fingerprint_canonical_with_entries(
    canonical_root: &Path,
    fixed_names: &[String],
    globs: &[String],
    collect_entries: bool,
) -> Result<([u8; 32], Vec<CapturedInputEntry>), LpmError> {
    use rayon::prelude::*;

    let mut hasher = Sha256::new();
    hash_record(&mut hasher, 0, &[b"task-filesystem-validation-v1"]);
    hash_validation_path(&mut hasher, b"root", canonical_root, true)?;

    for name in fixed_names {
        let path = canonical_root.join(name);
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {
                hash_validation_path(&mut hasher, name.as_bytes(), &path, false)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                hash_record(&mut hasher, 20, &[name.as_bytes(), b"missing"]);
            }
            Err(error) => {
                return Err(LpmError::Task(format!(
                    "failed to inspect task cache validation path {}: {error}",
                    path.display()
                )));
            }
        }
    }

    let mut entries = BTreeSet::new();
    for pattern in globs {
        if !crate::cache::validate_glob_pattern(pattern) {
            return Err(LpmError::Task(format!(
                "invalid task cache validation glob: {pattern}"
            )));
        }
        for expanded in expand_glob(pattern) {
            for_each_cache_glob_match(canonical_root, &expanded, |relative| {
                entries.insert(relative);
                Ok(())
            })?;
        }
    }

    let mut lexical_components = BTreeSet::new();
    for relative in &entries {
        let mut component_path = PathBuf::new();
        for component in relative.components() {
            let Component::Normal(name) = component else {
                return Err(LpmError::Task(format!(
                    "invalid task cache validation path: {}",
                    relative.display()
                )));
            };
            component_path.push(name);
            if !lexical_components.contains(&component_path) {
                lexical_components.insert(component_path.clone());
            }
        }
    }
    let lexical_vec: Vec<PathBuf> = lexical_components.into_iter().collect();
    let inspected: Vec<InspectedValidationEntry> = if lexical_vec.len() >= PARALLEL_STAT_THRESHOLD {
        lexical_vec
            .into_par_iter()
            .map(|relative| inspect_validation_entry(canonical_root, relative, collect_entries))
            .collect::<Result<Vec<_>, LpmError>>()?
    } else {
        lexical_vec
            .into_iter()
            .map(|relative| inspect_validation_entry(canonical_root, relative, collect_entries))
            .collect::<Result<Vec<_>, LpmError>>()?
    };

    let mut linked_components = std::collections::HashSet::new();
    for item in &inspected {
        let key = os_str_bytes(item.relative.as_os_str());
        if let Some(target_bytes) = item.link_target.as_deref() {
            hash_record(&mut hasher, 21, &[&key, &item.metadata_bytes, target_bytes]);
            linked_components.insert(item.relative.clone());
        } else {
            hash_record(&mut hasher, 21, &[&key, &item.metadata_bytes]);
        }
    }

    // Both `inspected` and `entries` are sorted in identical `PathBuf` order,
    // so a single linear merge matches each leaf to its already-statted component
    // without allocating a lookup map or re-statting unlinked paths.
    let mut captured = if collect_entries {
        Vec::with_capacity(entries.len())
    } else {
        Vec::new()
    };
    let mut inspected_iter = inspected.into_iter();
    let mut current_inspected = inspected_iter.next();

    for relative in entries {
        let mut matched_inspected = None;
        while let Some(item) = current_inspected.take() {
            match item.relative.cmp(&relative) {
                std::cmp::Ordering::Less => {
                    current_inspected = inspected_iter.next();
                }
                std::cmp::Ordering::Equal => {
                    matched_inspected = Some(item);
                    current_inspected = inspected_iter.next();
                    break;
                }
                std::cmp::Ordering::Greater => {
                    current_inspected = Some(item);
                    break;
                }
            }
        }

        let crosses_link = crosses_linked_component(&relative, &linked_components);
        let path = canonical_root.join(&relative);
        // Unlinked components below the already-canonical root resolve to
        // themselves, so canonicalize only when a component along the path is a
        // link.
        let resolved = if crosses_link {
            canonicalize_input(&path).map_err(|error| {
                LpmError::Task(format!(
                    "failed to resolve task cache validation path {}: {error}",
                    path.display()
                ))
            })?
        } else {
            path.clone()
        };
        let resolved_relative = resolved.strip_prefix(canonical_root).map_err(|_| {
            LpmError::Task(format!(
                "task cache validation path resolves outside project: {}",
                path.display()
            ))
        })?;
        let mut key = os_str_bytes(relative.as_os_str());
        key.push(0);
        key.extend_from_slice(&os_str_bytes(resolved_relative.as_os_str()));

        #[cfg(unix)]
        let reused_bytes = if !crosses_link {
            matched_inspected
                .as_ref()
                .filter(|item| !item.is_link)
                .map(|item| item.metadata_bytes.as_slice())
        } else {
            None
        };
        #[cfg(not(unix))]
        let reused_bytes: Option<&[u8]> = None;

        if let Some(metadata_bytes) = reused_bytes {
            hash_record(&mut hasher, 21, &[&key, metadata_bytes]);
        } else {
            hash_validation_path(&mut hasher, &key, &resolved, true)?;
        }

        if collect_entries {
            let (unlinked_metadata, unlinked_identity) = if !crosses_link {
                match matched_inspected.filter(|item| !item.is_link) {
                    Some(item) => (item.metadata, Some(item.metadata_bytes)),
                    None => (None, None),
                }
            } else {
                (None, None)
            };
            captured.push(CapturedInputEntry {
                relative,
                unlinked_metadata,
                unlinked_identity,
            });
        }
    }
    Ok((hasher.finalize().into(), captured))
}

/// Resolves one input or validation path through the links it crosses.
fn canonicalize_input(path: &Path) -> std::io::Result<PathBuf> {
    #[cfg(test)]
    INPUT_CANONICALIZATIONS.with(|count| count.set(count.get() + 1));
    path.canonicalize()
}

#[cfg(test)]
thread_local! {
    static INPUT_CANONICALIZATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn crosses_linked_component(
    relative: &Path,
    linked_components: &std::collections::HashSet<PathBuf>,
) -> bool {
    if linked_components.is_empty() {
        return false;
    }
    let mut prefix = PathBuf::with_capacity(relative.as_os_str().len());
    relative.components().any(|component| {
        prefix.push(component);
        linked_components.contains(&prefix)
    })
}

/// Hashes `path`'s identity, and says whether it is a link.
fn hash_validation_path(
    hasher: &mut Sha256,
    key: &[u8],
    path: &Path,
    follow: bool,
) -> Result<bool, LpmError> {
    let metadata = if follow {
        std::fs::metadata(path)
    } else {
        std::fs::symlink_metadata(path)
    }
    .map_err(|error| {
        LpmError::Task(format!(
            "failed to inspect task cache validation path {}: {error}",
            path.display()
        ))
    })?;
    let is_link = lpm_common::is_symlink_or_junction(&metadata);
    let metadata_bytes =
        validation_metadata_identity_bytes(path, follow, &metadata, metadata.is_dir() && !is_link);
    if is_link {
        let target = std::fs::read_link(path).map_err(|error| {
            LpmError::Task(format!(
                "failed to read task cache validation link {}: {error}",
                path.display()
            ))
        })?;
        let target_bytes = os_str_bytes(target.as_os_str());
        hash_record(hasher, 21, &[key, &metadata_bytes, &target_bytes]);
    } else {
        hash_record(hasher, 21, &[key, &metadata_bytes]);
    }
    Ok(is_link)
}

#[cfg(unix)]
fn metadata_object_identity_bytes(metadata: &std::fs::Metadata) -> Vec<u8> {
    use std::os::unix::fs::MetadataExt as _;

    let mut bytes = Vec::with_capacity(24);
    for value in [metadata.dev(), metadata.ino(), metadata.mode() as u64] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes
}

#[cfg(windows)]
fn metadata_object_identity_bytes(metadata: &std::fs::Metadata) -> Vec<u8> {
    use std::os::windows::fs::MetadataExt as _;

    let mut bytes = Vec::with_capacity(16);
    for value in [metadata.file_attributes() as u64, metadata.creation_time()] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes
}

#[cfg(not(any(unix, windows)))]
fn metadata_object_identity_bytes(metadata: &std::fs::Metadata) -> Vec<u8> {
    format!("{:?}", metadata.file_type()).into_bytes()
}

#[cfg(unix)]
fn metadata_identity_bytes_from_metadata(metadata: &std::fs::Metadata) -> Vec<u8> {
    use std::os::unix::fs::MetadataExt as _;

    let mut bytes = Vec::with_capacity(80);
    for value in [
        metadata.dev(),
        metadata.ino(),
        metadata.mode() as u64,
        metadata.size(),
        metadata.mtime() as u64,
        metadata.mtime_nsec() as u64,
        metadata.ctime() as u64,
        metadata.ctime_nsec() as u64,
    ] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes
}

#[cfg(windows)]
fn metadata_identity_bytes_from_metadata(metadata: &std::fs::Metadata) -> Vec<u8> {
    use std::os::windows::fs::MetadataExt as _;

    let mut bytes = Vec::with_capacity(32);
    for value in [
        metadata.file_attributes() as u64,
        metadata.creation_time(),
        metadata.last_write_time(),
        metadata.file_size(),
    ] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes
}

#[cfg(not(any(unix, windows)))]
fn metadata_identity_bytes_from_metadata(metadata: &std::fs::Metadata) -> Vec<u8> {
    format!("{metadata:?}").into_bytes()
}

fn validation_metadata_identity_bytes(
    path: &Path,
    follow: bool,
    metadata: &std::fs::Metadata,
    object_only: bool,
) -> Vec<u8> {
    let bytes = if object_only {
        metadata_object_identity_bytes(metadata)
    } else {
        metadata_identity_bytes_from_metadata(metadata)
    };
    #[cfg(windows)]
    let bytes = {
        let mut bytes = bytes;
        append_windows_file_identity(
            &mut bytes,
            windows_path_identity(path, follow, !object_only),
        );
        bytes
    };
    #[cfg(not(windows))]
    let _ = (path, follow);
    bytes
}

pub(crate) fn archive_metadata_identity_bytes(
    file: &std::fs::File,
    metadata: &std::fs::Metadata,
) -> Vec<u8> {
    archive_metadata_identity_bytes_with_usn(file, metadata).0
}

fn archive_metadata_identity_bytes_with_usn(
    file: &std::fs::File,
    metadata: &std::fs::Metadata,
) -> (Vec<u8>, bool) {
    let bytes = metadata_identity_bytes_from_metadata(metadata);
    #[cfg(windows)]
    let (bytes, has_usn) = {
        let mut bytes = bytes;
        let identity = windows_handle_identity(file, true);
        let has_usn = identity.and_then(|id| id.usn).is_some_and(|usn| usn > 0);
        append_windows_file_identity(&mut bytes, identity);
        (bytes, has_usn)
    };
    #[cfg(not(windows))]
    let (bytes, has_usn) = {
        let _ = file;
        (bytes, true)
    };
    (bytes, has_usn)
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WindowsFileIdentity {
    volume_serial_number: u32,
    number_of_links: u32,
    file_index: u64,
    change_time: Option<i64>,
    /// The file's update sequence number in its volume's change journal,
    /// when asked for and the volume keeps an active journal (`usn > 0`).
    usn: Option<i64>,
}

#[cfg(windows)]
fn append_windows_file_identity(bytes: &mut Vec<u8>, identity: Option<WindowsFileIdentity>) {
    bytes.reserve(43);
    let Some(identity) = identity else {
        bytes.push(0);
        return;
    };
    bytes.push(1);
    for value in [
        u64::from(identity.volume_serial_number),
        u64::from(identity.number_of_links),
        identity.file_index,
    ] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    match identity.change_time {
        Some(change_time) => {
            bytes.push(1);
            bytes.extend_from_slice(&change_time.to_le_bytes());
        }
        None => bytes.push(0),
    }
    match identity.usn {
        Some(usn) => {
            bytes.push(1);
            bytes.extend_from_slice(&usn.to_le_bytes());
        }
        None => bytes.push(0),
    }
}

#[cfg(windows)]
pub(crate) fn path_object_identity(path: &Path) -> Option<(u64, u64)> {
    let identity = windows_path_identity(path, false, false)?;
    Some((
        u64::from(identity.volume_serial_number),
        identity.file_index,
    ))
}

#[cfg(windows)]
fn windows_path_identity(path: &Path, follow: bool, usn: bool) -> Option<WindowsFileIdentity> {
    use std::os::windows::fs::OpenOptionsExt as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let flags = FILE_FLAG_BACKUP_SEMANTICS
        | if follow {
            0
        } else {
            FILE_FLAG_OPEN_REPARSE_POINT
        };
    let file = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(flags)
        .open(path)
        .ok()?;
    windows_handle_identity(&file, usn)
}

#[cfg(windows)]
fn windows_handle_identity(file: &std::fs::File, usn: bool) -> Option<WindowsFileIdentity> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_BASIC_INFO, FileBasicInfo, GetFileInformationByHandle,
        GetFileInformationByHandleEx,
    };

    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle belongs to the live `File`, and `information` is
    // writable storage of the exact Win32 structure expected by the API.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) } == 0 {
        return None;
    }
    let change_time = if usn {
        let mut basic = FILE_BASIC_INFO::default();
        // SAFETY: the handle is live and `basic` is valid writable storage for `FILE_BASIC_INFO`.
        if unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileBasicInfo,
                (&raw mut basic).cast(),
                size_of::<FILE_BASIC_INFO>() as u32,
            )
        } != 0
        {
            Some(basic.ChangeTime)
        } else {
            None
        }
    } else {
        None
    };
    Some(WindowsFileIdentity {
        volume_serial_number: information.dwVolumeSerialNumber,
        number_of_links: information.nNumberOfLinks,
        file_index: (u64::from(information.nFileIndexHigh) << 32)
            | u64::from(information.nFileIndexLow),
        change_time,
        usn: if usn { windows_handle_usn(file) } else { None },
    })
}

/// The update sequence number of `file` in its volume's change journal, or
/// `None` where the volume keeps no journal.
#[cfg(windows)]
fn windows_handle_usn(file: &std::fs::File) -> Option<i64> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{FSCTL_READ_FILE_USN_DATA, READ_FILE_USN_DATA};

    /// A change-journal record: its fixed fields, then the file's name of at
    /// most 255 UTF-16 units.
    #[repr(C, align(8))]
    struct Record([u8; 768]);

    // Version 2 records hold 64-bit file references and version 3 the
    // 128-bit ones ReFS uses; in both the USN follows the two references.
    let request = READ_FILE_USN_DATA {
        MinMajorVersion: 2,
        MaxMajorVersion: 3,
    };
    let mut record = Record([0; 768]);
    let mut returned = 0u32;
    // SAFETY: the handle belongs to the live `File`, the request and the
    // record are valid for the sizes passed, and the call completes before
    // it returns.
    let succeeded = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_READ_FILE_USN_DATA,
            (&raw const request).cast(),
            size_of::<READ_FILE_USN_DATA>() as u32,
            (&raw mut record).cast(),
            size_of::<Record>() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    } != 0;
    if !succeeded {
        return None;
    }
    let record = record.0.get(..returned as usize)?;
    let usn_offset = match u16::from_le_bytes(record.get(4..6)?.try_into().ok()?) {
        2 => 24,
        3 => 40,
        _ => return None,
    };
    Some(i64::from_le_bytes(
        record.get(usn_offset..usn_offset + 8)?.try_into().ok()?,
    ))
    .filter(|&usn| usn > 0)
}

#[cfg(all(test, windows))]
fn windows_path_has_active_usn(path: &Path) -> bool {
    windows_path_identity(path, false, true)
        .and_then(|id| id.usn)
        .is_some_and(|usn| usn > 0)
}

fn hash_record(hasher: &mut Sha256, kind: u8, fields: &[&[u8]]) {
    hasher.update([kind]);
    hasher.update((fields.len() as u64).to_le_bytes());
    for field in fields {
        hasher.update((field.len() as u64).to_le_bytes());
        hasher.update(field);
    }
}

/// Collect input files matching glob patterns and hash their contents using
/// the shipped capture-then-hash pipeline.
#[cfg(test)]
fn collect_input_files(
    project_dir: &Path,
    globs: &[String],
) -> Result<Vec<(PathBuf, String)>, LpmError> {
    let (validation, captured) = capture_cache_input_validation_with_entries(project_dir, globs)?;
    let mut read_buf = Vec::new();
    collect_input_files_from_captured(&validation.root, &captured, &mut read_buf)?
        .ok_or_else(|| LpmError::Task("task cache input vanished while hashing".into()))
}

struct InputHashCandidate {
    relative: PathBuf,
    resolved_relative: PathBuf,
    entry: PathBuf,
    metadata: std::fs::Metadata,
    unlinked: bool,
    precomputed_identity: Option<Vec<u8>>,
}

fn input_cache_identity_bytes(entry: &Path, metadata: &std::fs::Metadata) -> Vec<u8> {
    validation_metadata_identity_bytes(entry, false, metadata, false)
}

fn open_file_is_settled_for_persistent_cache(
    file: &std::fs::File,
    metadata: &std::fs::Metadata,
    has_usn: bool,
    read_started: std::time::SystemTime,
) -> bool {
    #[cfg(unix)]
    {
        let _ = (file, has_usn);
        crate::hash_cache::is_settled_unix(metadata, read_started)
    }
    #[cfg(windows)]
    {
        let _ = metadata;
        // Volumes without a USN change journal cannot detect same-size
        // preserved-mtime rewrites from metadata alone; decline persistent
        // caching there.
        if !has_usn {
            return false;
        }
        lpm_common::windows_regular_file_stamp_from_open_file(file)
            .is_some_and(|stamp| crate::hash_cache::is_settled_windows(&stamp, read_started))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, metadata, has_usn, read_started);
        false
    }
}

type CacheLookupKey = (Vec<u8>, Vec<u8>);
type CacheUpdateEntry = (Vec<u8>, Vec<u8>, [u8; 32]);
type HashedCandidateResult = (PathBuf, String, Option<CacheUpdateEntry>);

enum OpenInputOutcome {
    Opened(std::fs::File, std::fs::Metadata),
    Vanished,
}

fn is_vanished_input_error(error: &std::io::Error) -> bool {
    if error.kind() == std::io::ErrorKind::NotFound {
        return true;
    }
    #[cfg(windows)]
    {
        // ERROR_DELETE_PENDING (303): file is marked for deletion between
        // capture and open.
        if error.raw_os_error() == Some(303) {
            return true;
        }
    }
    false
}

fn hash_input_candidates(
    canonical_project: &Path,
    candidates: Vec<InputHashCandidate>,
    read_buf: &mut Vec<u8>,
) -> Result<Option<Vec<(PathBuf, String)>>, LpmError> {
    use rayon::prelude::*;

    if candidates.is_empty() {
        return Ok(Some(Vec::new()));
    }

    let mut hash_cache = crate::hash_cache::InputHashCache::load_for_project(canonical_project);
    let cache_enabled = hash_cache.is_enabled();
    let mut files = Vec::with_capacity(candidates.len());
    let mut misses: Vec<(InputHashCandidate, Option<CacheLookupKey>)> = Vec::new();

    for mut candidate in candidates {
        if cache_enabled && candidate.unlinked {
            let rel_bytes = os_str_bytes(candidate.relative.as_os_str());
            let identity = candidate.precomputed_identity.take().unwrap_or_else(|| {
                input_cache_identity_bytes(&candidate.entry, &candidate.metadata)
            });
            if let Some(sha256) = hash_cache.lookup(&rel_bytes, &identity) {
                let content_hash = hex::encode(sha256);
                let identity_hash =
                    hash_unlinked_input_identity(&candidate.metadata, &content_hash);
                files.push((candidate.relative, identity_hash));
                continue;
            }
            misses.push((candidate, Some((rel_bytes, identity))));
        } else {
            misses.push((candidate, None));
        }
    }

    if !misses.is_empty() {
        let project = Dir::open_ambient_dir(canonical_project, cap_std::ambient_authority())?;
        let hash_one = |directories: &mut InputDirectories,
                        buf: &mut Vec<u8>,
                        candidate: InputHashCandidate,
                        cache_key: Option<CacheLookupKey>|
         -> Result<Option<HashedCandidateResult>, LpmError> {
            let read_started = std::time::SystemTime::now();
            let (mut file, file_metadata) =
                match directories.open_file_or_vanished(&project, &candidate.resolved_relative)? {
                    OpenInputOutcome::Opened(file, metadata) => (file, metadata),
                    OpenInputOutcome::Vanished => return Ok(None),
                };
            let content_hash = file_content_hash_with_metadata(&mut file, &file_metadata, buf)
                .map_err(|error| {
                    LpmError::Task(format!(
                        "failed to hash task cache input {}: {error}",
                        candidate.entry.display()
                    ))
                })?;
            let cache_update = if let Some((rel_bytes, pre_identity)) = cache_key {
                let post_metadata = file.metadata().ok();
                let post_checked = post_metadata
                    .as_ref()
                    .map(|m| (m, archive_metadata_identity_bytes_with_usn(&file, m)));
                let cacheable = post_checked.is_some_and(|(m, (post_id, has_usn))| {
                    post_id.as_slice() == pre_identity.as_slice()
                        && open_file_is_settled_for_persistent_cache(
                            &file,
                            m,
                            has_usn,
                            read_started,
                        )
                });
                if cacheable {
                    let mut digest = [0u8; 32];
                    hex::decode_to_slice(&content_hash, &mut digest)
                        .ok()
                        .map(|()| (rel_bytes, pre_identity, digest))
                } else {
                    None
                }
            } else {
                None
            };
            let identity_hash = if candidate.unlinked {
                hash_unlinked_input_identity(&candidate.metadata, &content_hash)
            } else {
                hash_input_path_identity(
                    canonical_project,
                    &candidate.relative,
                    &candidate.metadata,
                    &content_hash,
                )?
            };
            Ok(Some((candidate.relative, identity_hash, cache_update)))
        };

        let hashed: Vec<Option<HashedCandidateResult>> = if misses.len() >= PARALLEL_HASH_THRESHOLD
        {
            misses
                .into_par_iter()
                .map_init(
                    || (InputDirectories::default(), Vec::new()),
                    |(directories, buf), (candidate, cache_key)| {
                        hash_one(directories, buf, candidate, cache_key)
                    },
                )
                .collect::<Result<Vec<_>, LpmError>>()?
        } else {
            let mut directories = InputDirectories::default();
            misses
                .into_iter()
                .map(|(candidate, cache_key)| {
                    hash_one(&mut directories, read_buf, candidate, cache_key)
                })
                .collect::<Result<Vec<_>, LpmError>>()?
        };

        for item in hashed {
            let Some((relative, identity_hash, cache_update)) = item else {
                return Ok(None);
            };
            if let Some((rel_bytes, identity, digest)) = cache_update {
                hash_cache.insert_settled(rel_bytes, identity, digest);
            }
            files.push((relative, identity_hash));
        }
        hash_cache.save_if_dirty();
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Some(files))
}

fn collect_input_files_from_captured(
    canonical_project: &Path,
    captured: &[CapturedInputEntry],
    read_buf: &mut Vec<u8>,
) -> Result<Option<Vec<(PathBuf, String)>>, LpmError> {
    let mut candidates = Vec::with_capacity(captured.len());
    for item in captured {
        let entry = canonical_project.join(&item.relative);
        let (unlinked, resolved, metadata, precomputed_identity) = match &item.unlinked_metadata {
            Some(metadata) => (
                true,
                entry.clone(),
                metadata.clone(),
                item.unlinked_identity.clone(),
            ),
            None => {
                let resolved = match canonicalize_input(&entry) {
                    Ok(resolved) => resolved,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(error) => {
                        return Err(LpmError::Task(format!(
                            "failed to resolve task cache input {}: {error}",
                            entry.display()
                        )));
                    }
                };
                let metadata = match std::fs::metadata(&resolved) {
                    Ok(metadata) => metadata,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(error) => return Err(error.into()),
                };
                (false, resolved, metadata, None)
            }
        };
        if !resolved.starts_with(canonical_project) {
            return Err(LpmError::Task(format!(
                "task cache input resolves outside project: {}",
                entry.display()
            )));
        }
        if !metadata.is_file() {
            continue;
        }
        let resolved_relative = resolved
            .strip_prefix(canonical_project)
            .map_err(|_| {
                LpmError::Task(format!(
                    "task cache input resolves outside project: {}",
                    entry.display()
                ))
            })?
            .to_path_buf();
        candidates.push(InputHashCandidate {
            relative: item.relative.clone(),
            resolved_relative,
            entry,
            metadata,
            unlinked,
            precomputed_identity,
        });
    }
    hash_input_candidates(canonical_project, candidates, read_buf)
}

#[cfg(test)]
fn collect_input_files_with_buf(
    project_dir: &Path,
    globs: &[String],
    read_buf: &mut Vec<u8>,
) -> Result<Vec<(PathBuf, String)>, LpmError> {
    let mut candidates = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let canonical_project = project_dir.canonicalize().map_err(|error| {
        LpmError::Task(format!(
            "failed to resolve task cache project directory {}: {error}",
            project_dir.display()
        ))
    })?;
    let mut links = ComponentLinks::default();

    for pattern in globs {
        if !crate::cache::validate_glob_pattern(pattern) {
            return Err(LpmError::Task(format!(
                "invalid task cache input glob: {pattern}"
            )));
        }

        let patterns = expand_glob(pattern);

        for pat in &patterns {
            for_each_cache_glob_match(&canonical_project, pat, |relative| {
                let entry = canonical_project.join(&relative);
                // A path below the canonical root with no linked component
                // is its own canonical form, and its lstat is its stat.
                let unlinked_metadata = links.unlinked_metadata(&canonical_project, &relative)?;
                let unlinked = unlinked_metadata.is_some();
                let (resolved, metadata) = match unlinked_metadata {
                    Some(metadata) => (entry.clone(), metadata),
                    None => {
                        let resolved = canonicalize_input(&entry).map_err(|error| {
                            LpmError::Task(format!(
                                "failed to resolve task cache input {}: {error}",
                                entry.display()
                            ))
                        })?;
                        let metadata = std::fs::metadata(&resolved)?;
                        (resolved, metadata)
                    }
                };
                if !resolved.starts_with(&canonical_project) {
                    return Err(LpmError::Task(format!(
                        "task cache input resolves outside project: {}",
                        entry.display()
                    )));
                }
                if !metadata.is_file() {
                    return Ok(());
                }
                if seen.insert(relative.clone()) {
                    let resolved_relative = resolved
                        .strip_prefix(&canonical_project)
                        .map_err(|_| {
                            LpmError::Task(format!(
                                "task cache input resolves outside project: {}",
                                entry.display()
                            ))
                        })?
                        .to_path_buf();
                    candidates.push(InputHashCandidate {
                        relative,
                        resolved_relative,
                        entry,
                        metadata,
                        unlinked,
                        precomputed_identity: None,
                    });
                }
                Ok(())
            })?;
        }
    }

    hash_input_candidates(&canonical_project, candidates, read_buf)?
        .ok_or_else(|| LpmError::Task("task cache input vanished while hashing".into()))
}

/// Whether each directory below the project root is a link, looked up once
/// per hashing pass.
#[cfg(test)]
#[derive(Default)]
struct ComponentLinks {
    directories: HashMap<PathBuf, bool>,
}

#[cfg(test)]
impl ComponentLinks {
    /// The lstat of `relative` when neither it nor a directory above it
    /// (below `root`) is a link; `None` when one is.
    fn unlinked_metadata(
        &mut self,
        root: &Path,
        relative: &Path,
    ) -> Result<Option<std::fs::Metadata>, LpmError> {
        let inspect = |path: &Path| {
            std::fs::symlink_metadata(root.join(path)).map_err(|error| {
                LpmError::Task(format!(
                    "failed to resolve task cache input {}: {error}",
                    root.join(relative).display()
                ))
            })
        };
        let mut prefix = PathBuf::new();
        let mut components = relative.components().peekable();
        while let Some(component) = components.next() {
            let Component::Normal(name) = component else {
                return Ok(None);
            };
            prefix.push(name);
            if components.peek().is_none() {
                let metadata = inspect(&prefix)?;
                return Ok((!lpm_common::is_symlink_or_junction(&metadata)).then_some(metadata));
            }
            let linked = match self.directories.get(&prefix) {
                Some(linked) => *linked,
                None => {
                    let metadata = inspect(&prefix)?;
                    let linked = lpm_common::is_symlink_or_junction(&metadata);
                    self.directories.insert(prefix.clone(), linked);
                    linked
                }
            };
            if linked {
                return Ok(None);
            }
        }
        Ok(None)
    }
}

/// Opens task inputs without following links, reusing the parent directory
/// of the last input while inputs come from the same directory, which is
/// how the glob walk yields them.
#[derive(Default)]
struct InputDirectories {
    last_parent: Option<(PathBuf, Dir)>,
}

impl InputDirectories {
    fn open_file_or_vanished(
        &mut self,
        project: &Dir,
        relative: &Path,
    ) -> Result<OpenInputOutcome, LpmError> {
        let invalid_path = || {
            LpmError::Task(format!(
                "invalid task cache input path: {}",
                relative.display()
            ))
        };
        let Some(name) = relative.file_name() else {
            return Err(match relative.components().next() {
                None => LpmError::Task("invalid empty task cache input path".into()),
                Some(_) => invalid_path(),
            });
        };
        if !matches!(
            relative.components().next_back(),
            Some(Component::Normal(_))
        ) {
            return Err(invalid_path());
        }
        let parent_path = relative.parent().unwrap_or_else(|| Path::new(""));
        let reuse = self
            .last_parent
            .as_ref()
            .is_some_and(|(path, _)| path == parent_path);
        if !reuse {
            let mut parent = project.try_clone()?;
            for component in parent_path.components() {
                let Component::Normal(component) = component else {
                    return Err(invalid_path());
                };
                parent = match parent.open_dir_nofollow(component) {
                    Ok(dir) => dir,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(OpenInputOutcome::Vanished);
                    }
                    Err(error) => {
                        return Err(LpmError::Task(format!(
                            "task cache input parent is unsafe at {}: {error}",
                            relative.display()
                        )));
                    }
                };
            }
            self.last_parent = Some((parent_path.to_path_buf(), parent));
        }
        let (_, parent) = self
            .last_parent
            .as_ref()
            .expect("input parent directory was opened");
        let mut options = cap_std::fs::OpenOptions::new();
        options.read(true).follow(FollowSymlinks::No).nonblock(true);
        let file = match parent.open_with(name, &options) {
            Ok(file) => file,
            Err(error) if is_vanished_input_error(&error) => {
                return Ok(OpenInputOutcome::Vanished);
            }
            Err(error) => {
                return Err(LpmError::Task(format!(
                    "failed to open task cache input {} without following links: {error}",
                    relative.display()
                )));
            }
        };
        let file = file.into_std();
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(LpmError::Task(format!(
                "task cache input is not a real file: {}",
                relative.display()
            )));
        }
        Ok(OpenInputOutcome::Opened(file, metadata))
    }
}

/// [`hash_input_path_identity`] for a path none of whose components is a
/// link: no component record applies.
fn hash_unlinked_input_identity(
    resolved_metadata: &std::fs::Metadata,
    content_hash: &str,
) -> String {
    let mut hasher = Sha256::new();
    hash_record(&mut hasher, 0, &[b"task-input-v3"]);
    let semantic_metadata = input_semantic_metadata_bytes(resolved_metadata);
    hash_record(
        &mut hasher,
        2,
        &[&semantic_metadata, content_hash.as_bytes()],
    );
    hex::encode(hasher.finalize())
}

fn hash_input_path_identity(
    project_dir: &Path,
    relative: &Path,
    resolved_metadata: &std::fs::Metadata,
    content_hash: &str,
) -> Result<String, LpmError> {
    let mut hasher = Sha256::new();
    hash_record(&mut hasher, 0, &[b"task-input-v3"]);
    let mut current = project_dir.to_path_buf();
    let mut relative_component = PathBuf::new();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err(LpmError::Task(format!(
                "invalid task cache input path: {}",
                relative.display()
            )));
        };
        current.push(name);
        relative_component.push(name);
        let metadata = std::fs::symlink_metadata(&current).map_err(|error| {
            LpmError::Task(format!(
                "failed to inspect task cache input {}: {error}",
                current.display()
            ))
        })?;
        if lpm_common::is_symlink_or_junction(&metadata) {
            let target = std::fs::read_link(&current).map_err(|error| {
                LpmError::Task(format!(
                    "failed to read task cache input link {}: {error}",
                    current.display()
                ))
            })?;
            let component_bytes = os_str_bytes(relative_component.as_os_str());
            let target_bytes = os_str_bytes(target.as_os_str());
            hash_record(&mut hasher, 1, &[&component_bytes, &target_bytes]);
        }
    }
    let semantic_metadata = input_semantic_metadata_bytes(resolved_metadata);
    hash_record(
        &mut hasher,
        2,
        &[&semantic_metadata, content_hash.as_bytes()],
    );
    Ok(hex::encode(hasher.finalize()))
}

fn encode_relative_path(path: &Path) -> Result<Vec<u8>, LpmError> {
    let mut encoded = Vec::with_capacity(64);
    for component in path.components() {
        let Component::Normal(name) = component else {
            return Err(LpmError::Task(format!(
                "invalid task cache input path: {}",
                path.display()
            )));
        };
        let (encoding, bytes) = if let Some(text) = name.to_str() {
            (0u8, text.as_bytes().to_vec())
        } else {
            (1u8, os_str_bytes(name))
        };
        encoded.push(encoding);
        encoded.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        encoded.extend_from_slice(&bytes);
    }
    Ok(encoded)
}

#[cfg(unix)]
fn input_semantic_metadata_bytes(metadata: &std::fs::Metadata) -> [u8; 4] {
    use std::os::unix::fs::MetadataExt as _;

    (metadata.mode() & 0o111).to_le_bytes()
}

#[cfg(not(unix))]
fn input_semantic_metadata_bytes(_metadata: &std::fs::Metadata) -> [u8; 0] {
    []
}

#[cfg(unix)]
fn os_str_bytes(value: &OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt as _;
    value.as_bytes().to_vec()
}

#[cfg(windows)]
fn os_str_bytes(value: &OsStr) -> Vec<u8> {
    use std::os::windows::ffi::OsStrExt as _;
    value.encode_wide().flat_map(u16::to_le_bytes).collect()
}

#[cfg(not(any(unix, windows)))]
fn os_str_bytes(value: &OsStr) -> Vec<u8> {
    value.to_string_lossy().into_owned().into_bytes()
}

fn expand_glob(pattern: &str) -> Vec<String> {
    #[cfg(unix)]
    let patterns = vec![pattern.to_string()];
    #[cfg(not(unix))]
    let patterns = {
        let mut patterns = vec![pattern.to_string()];
        if pattern.ends_with("/**") || (cfg!(windows) && pattern.ends_with("\\**")) {
            patterns.push(format!("{pattern}/*"));
        }
        patterns
    };
    patterns
}

#[cfg(not(unix))]
fn for_each_cache_glob_match(
    root: &Path,
    pattern: &str,
    mut visit: impl FnMut(PathBuf) -> Result<(), LpmError>,
) -> Result<(), LpmError> {
    let glob_root = lpm_common::project_glob::project_glob_root(root);
    let rooted = lpm_common::rooted_project_glob(&glob_root, pattern);
    let entries = glob::glob(&rooted)
        .map_err(|error| LpmError::Task(format!("invalid task cache glob {pattern:?}: {error}")))?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            LpmError::Task(format!(
                "failed to expand task cache glob {pattern:?}: {error}"
            ))
        })?;
        let relative = entry.strip_prefix(&glob_root).map_err(|_| {
            LpmError::Task(format!(
                "task cache glob path is outside project: {}",
                entry.display()
            ))
        })?;
        if relative.as_os_str().is_empty() {
            continue;
        }
        visit(relative.to_path_buf())?;
    }
    Ok(())
}

#[cfg(test)]
fn target_stays_in_project(entry: &Path, project_dir: &Path) -> bool {
    entry.canonicalize().is_ok_and(|entry| {
        project_dir
            .canonicalize()
            .is_ok_and(|project| entry.starts_with(project))
    })
}

fn open_project_directory(project_dir: &Path) -> Result<Dir, LpmError> {
    let canonical_project = project_dir.canonicalize().map_err(|error| {
        LpmError::Task(format!(
            "failed to resolve task cache project directory {}: {error}",
            project_dir.display()
        ))
    })?;
    Dir::open_ambient_dir(&canonical_project, cap_std::ambient_authority()).map_err(|error| {
        LpmError::Task(format!(
            "failed to open task cache project directory {}: {error}",
            canonical_project.display()
        ))
    })
}

fn hash_implicit_project_file(
    hasher: &mut Sha256,
    project: &Dir,
    kind: &str,
    name: &str,
    read_buf: &mut Vec<u8>,
) -> Result<(), LpmError> {
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No).nonblock(true);
    let file = match project.open_with(name, &options) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(LpmError::Task(format!(
                "failed to open task cache {kind} file '{name}' without following links: {error}"
            )));
        }
    };
    let mut file = file.into_std();
    let metadata = file.metadata().map_err(|error| {
        LpmError::Task(format!(
            "failed to inspect task cache {kind} file '{name}': {error}"
        ))
    })?;
    if !metadata.is_file() {
        return Err(LpmError::Task(format!(
            "task cache {kind} file '{name}' is not a regular file"
        )));
    }
    let hash =
        file_content_hash_with_metadata(&mut file, &metadata, read_buf).map_err(|error| {
            LpmError::Task(format!(
                "failed to hash task cache {kind} file '{name}': {error}"
            ))
        })?;
    hash_implicit_file_value(hasher, kind, name, &hash);
    Ok(())
}

fn hash_implicit_file_value(hasher: &mut Sha256, kind: &str, name: &str, value: &str) {
    hash_record(
        hasher,
        7,
        &[kind.as_bytes(), name.as_bytes(), value.as_bytes()],
    );
}

const HASH_READ_BUF_SIZE: usize = 64 * 1024;

#[cfg(test)]
fn file_content_hash(file: &mut std::fs::File) -> std::io::Result<String> {
    let metadata = file.metadata()?;
    let mut buf = Vec::new();
    file_content_hash_with_metadata(file, &metadata, &mut buf)
}

/// The SHA-256 of an open input file. A file hashed earlier in this process
/// that still has the same device, inode, size and change times reuses that
/// hash: a run hashes its inputs before and after each task, and tasks share
/// the default inputs.
fn file_content_hash_with_metadata(
    file: &mut std::fs::File,
    metadata: &std::fs::Metadata,
    buf: &mut Vec<u8>,
) -> std::io::Result<String> {
    #[cfg(unix)]
    {
        content_memo::hash_with_metadata(file, metadata, std::time::SystemTime::now(), buf)
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        sha256_hex_reader_with_buf(file, buf)
    }
}

#[cfg(unix)]
mod content_memo {
    use std::collections::HashMap;
    use std::os::unix::fs::MetadataExt as _;
    use std::sync::{LazyLock, Mutex, PoisonError};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    /// A file changed this recently is always read. Filesystems that keep
    /// whole-second times would give a second same-size write within one
    /// tick the identity of the first.
    const SETTLED_AFTER: Duration = Duration::from_secs(2);
    /// Bounds the memo in a long watch session, where each edit adds an entry.
    const MAX_ENTRIES: usize = 200_000;

    #[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
    pub(super) struct ContentIdentity {
        dev: u64,
        ino: u64,
        size: u64,
        mtime: (i64, i64),
        ctime: (i64, i64),
    }

    impl ContentIdentity {
        pub(super) fn of(metadata: &std::fs::Metadata) -> Self {
            Self {
                dev: metadata.dev(),
                ino: metadata.ino(),
                size: metadata.size(),
                mtime: (metadata.mtime(), metadata.mtime_nsec()),
                ctime: (metadata.ctime(), metadata.ctime_nsec()),
            }
        }

        /// The kernel sets the change time on every write and metadata
        /// change, and nothing can set it back, unlike the modification time.
        fn settled_at(&self, now: SystemTime) -> bool {
            let (seconds, nanos) = self.ctime;
            let Ok(seconds) = u64::try_from(seconds) else {
                return false;
            };
            let changed = UNIX_EPOCH + Duration::new(seconds, u32::try_from(nanos).unwrap_or(0));
            now.duration_since(changed)
                .is_ok_and(|age| age >= SETTLED_AFTER)
        }
    }

    const SHARD_COUNT: usize = 16;
    const MAX_ENTRIES_PER_SHARD: usize = MAX_ENTRIES / SHARD_COUNT;

    static MEMO_SHARDS: LazyLock<[Mutex<HashMap<ContentIdentity, String>>; SHARD_COUNT]> =
        LazyLock::new(|| std::array::from_fn(|_| Mutex::new(HashMap::new())));

    pub(super) fn shard_for(
        identity: ContentIdentity,
    ) -> &'static Mutex<HashMap<ContentIdentity, String>> {
        let idx = ((identity.ino ^ identity.dev) as usize) & (SHARD_COUNT - 1);
        &MEMO_SHARDS[idx]
    }

    #[cfg(test)]
    pub(super) fn hash(file: &mut std::fs::File, now: SystemTime) -> std::io::Result<String> {
        let metadata = file.metadata()?;
        let mut buf = Vec::new();
        hash_with_metadata(file, &metadata, now, &mut buf)
    }

    pub(super) fn hash_with_metadata(
        file: &mut std::fs::File,
        metadata: &std::fs::Metadata,
        now: SystemTime,
        buf: &mut Vec<u8>,
    ) -> std::io::Result<String> {
        let identity = ContentIdentity::of(metadata);
        let shard = shard_for(identity);
        if let Some(hash) = shard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&identity)
        {
            return Ok(hash.clone());
        }
        let hash = super::sha256_hex_reader_with_buf(file, buf)?;
        if identity.settled_at(now) && ContentIdentity::of(&file.metadata()?) == identity {
            let mut memo = shard.lock().unwrap_or_else(PoisonError::into_inner);
            if memo.len() >= MAX_ENTRIES_PER_SHARD {
                memo.clear();
            }
            memo.insert(identity, hash.clone());
        }
        Ok(hash)
    }
}

/// Compute SHA-256 hex string of a file using streaming reads into a lazily-allocated `buf`.
fn sha256_hex_reader_with_buf(
    reader: &mut impl std::io::Read,
    buf: &mut Vec<u8>,
) -> std::io::Result<String> {
    if buf.is_empty() {
        buf.resize(HASH_READ_BUF_SIZE, 0);
    }
    let mut hasher = Sha256::new();
    loop {
        let n = reader.read(buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
fn sha256_hex_file(path: &Path) -> std::io::Result<String> {
    let mut buf = Vec::new();
    sha256_hex_reader_with_buf(&mut std::fs::File::open(path)?, &mut buf)
}

/// Canonicalize a JSON string so key ordering is deterministic.
///
/// Parses the JSON, explicitly sorts object keys recursively via `BTreeMap`,
/// then re-serializes. If parsing fails, returns the original string as-is.
fn canonicalize_json(json: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(json) {
        Ok(value) => {
            let canonical = canonicalize_value(&value);
            serde_json::to_string(&canonical).unwrap_or_else(|_| json.to_string())
        }
        Err(_) => json.to_string(),
    }
}

/// Recursively sort all object keys using BTreeMap for deterministic output.
fn canonicalize_value(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let sorted: BTreeMap<String, serde_json::Value> = map
                .iter()
                .map(|(k, v)| (k.clone(), canonicalize_value(v)))
                .collect();
            serde_json::Value::Object(sorted.into_iter().collect())
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(canonicalize_value).collect())
        }
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key an earlier LPM CLI computes for these inputs, which tracked
    /// no nested lpm's reads of other projects, so its entries could hold
    /// what one read with personal overrides.
    const EARLIER_KEY: &str = "93bbb556a34dcfe39fba94369e1918ac7ad46990fe3f1df0628c8bb68b40c2e7";

    #[test]
    fn an_entry_an_earlier_lpm_stored_is_never_this_one_s() {
        let project = tempfile::tempdir().unwrap();
        let first = super::compute_cache_key(
            project.path(),
            "node build.js",
            &[],
            &[],
            &[],
            &HashMap::new(),
            r#"{"name":"earlier"}"#,
        )
        .unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let second = super::compute_cache_key(
            elsewhere.path(),
            "node build.js",
            &[],
            &[],
            &[],
            &HashMap::new(),
            r#"{"name":"earlier"}"#,
        )
        .unwrap();
        assert_eq!(first, second, "the key doesn't name the project's folder");
        assert_ne!(first, EARLIER_KEY);
    }
    use std::fs;

    #[cfg(unix)]
    fn hash_later(path: &Path) -> String {
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(10);
        content_memo::hash(&mut fs::File::open(path).unwrap(), later).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn a_settled_input_reuses_its_hash_until_its_identity_changes() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("input.txt");
        fs::write(&input, "first").unwrap();
        let identity = content_memo::ContentIdentity::of(&fs::metadata(&input).unwrap());
        content_memo::shard_for(identity)
            .lock()
            .unwrap()
            .insert(identity, "memoized".into());

        assert_eq!(hash_later(&input), "memoized");

        // A same-size rewrite changes the change time, so the file is read.
        fs::write(&input, "other").unwrap();
        assert_eq!(hash_later(&input), sha256_hex_file(&input).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn a_recently_changed_input_is_hashed_again_every_time() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("input.txt");
        fs::write(&input, "fresh").unwrap();
        let identity = content_memo::ContentIdentity::of(&fs::metadata(&input).unwrap());

        let hash = content_memo::hash(
            &mut fs::File::open(&input).unwrap(),
            std::time::SystemTime::now(),
        )
        .unwrap();

        assert_eq!(hash, sha256_hex_file(&input).unwrap());
        assert!(
            !content_memo::shard_for(identity)
                .lock()
                .unwrap()
                .contains_key(&identity)
        );
    }

    fn compute_cache_key(
        project_dir: &Path,
        command: &str,
        extra_args: &[String],
        runtime_identities: &[(String, String)],
        input_globs: &[String],
        env_vars: &HashMap<OsString, OsString>,
        deps_json: &str,
    ) -> String {
        super::compute_cache_key(
            project_dir,
            command,
            extra_args,
            runtime_identities,
            input_globs,
            env_vars,
            deps_json,
        )
        .unwrap()
    }

    fn collect_input_files(project_dir: &Path, globs: &[String]) -> Vec<(PathBuf, String)> {
        super::collect_input_files(project_dir, globs).unwrap()
    }

    /// What an empty project's key is. It moves with what a key hashes, and
    /// with [`KEY_VERSION`], which moves whenever an entry an earlier version
    /// stored can't stand for one this version stores: as an entry that
    /// names no folder an `lpm` the task started found no env project for.
    #[test]
    fn an_entry_stored_before_entries_named_folders_without_an_env_project_is_never_found() {
        let dir = tempfile::tempdir().unwrap();
        let key = compute_cache_key(dir.path(), "build", &[], &[], &[], &HashMap::new(), "{}");
        assert_eq!(
            key,
            "2ea1b10cbe082f400dd1cc96e9c6610555dc8f9a380cd314c80756598b008df0"
        );
        // The keys earlier cache versions (v11, v10, v9) computed for the same empty project.
        assert_ne!(
            key,
            "f9735f972ca3fb081554d3b48cdcc7893a07252f898bc5988278eba4693aa7d2"
        );
        assert_ne!(
            key,
            "d3b2a1bcebe04b9fc98188966738004448d07cd1471580d4d485082fb64e8a45"
        );
        assert_ne!(
            key,
            "644dbb1b52adeaa6a6f22218b14ccbed4969320c94331be368d7cfaac9010183"
        );
    }

    #[test]
    fn deterministic_key() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(dir.path().join("src/index.js"), "console.log('hi')").unwrap();
        fs::write(dir.path().join("package.json"), "{}").unwrap();

        let env = HashMap::new();
        let key1 = compute_cache_key(
            dir.path(),
            "echo build",
            &[],
            &[],
            &["src/**".into()],
            &env,
            "{}",
        );
        let key2 = compute_cache_key(
            dir.path(),
            "echo build",
            &[],
            &[],
            &["src/**".into()],
            &env,
            "{}",
        );
        assert_eq!(key1, key2);
        assert_eq!(key1.len(), 64); // SHA-256 hex = 64 chars
    }

    #[test]
    fn different_command_different_key() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package.json"), "{}").unwrap();
        let env = HashMap::new();

        let key1 = compute_cache_key(dir.path(), "echo a", &[], &[], &[], &env, "{}");
        let key2 = compute_cache_key(dir.path(), "echo b", &[], &[], &[], &env, "{}");
        assert_ne!(key1, key2);
    }

    #[test]
    fn lpm_json_change_invalidates_cache_with_custom_inputs() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("source.txt"), "source").unwrap();
        fs::write(dir.path().join("lpm.json"), r#"{"tasks":{}}"#).unwrap();
        let env = HashMap::new();
        let inputs = ["source.txt".into()];
        let key1 = compute_cache_key(dir.path(), "build", &[], &[], &inputs, &env, "{}");

        fs::write(
            dir.path().join("lpm.json"),
            r#"{"tasks":{"build":{"dependsOn":["generate"]}}}"#,
        )
        .unwrap();
        let key2 = compute_cache_key(dir.path(), "build", &[], &[], &inputs, &env, "{}");

        assert_ne!(key1, key2);
    }

    #[test]
    fn authoritative_lockfile_change_invalidates_cache_with_custom_inputs() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("source.txt"), "source").unwrap();
        fs::write(dir.path().join("lpm.lock"), "resolution = 1").unwrap();
        let env = HashMap::new();
        let inputs = ["source.txt".into()];
        let key1 = compute_cache_key(dir.path(), "build", &[], &[], &inputs, &env, "{}");

        fs::write(dir.path().join("lpm.lock"), "resolution = 2").unwrap();
        let key2 = compute_cache_key(dir.path(), "build", &[], &[], &inputs, &env, "{}");

        assert_ne!(key1, key2);
    }

    #[test]
    fn leftover_binary_lockfile_does_not_change_the_cache_key() {
        let env = HashMap::new();
        for with_text_lockfile in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            if with_text_lockfile {
                fs::write(dir.path().join("lpm.lock"), "resolution = 1").unwrap();
            }
            let without = compute_cache_key(dir.path(), "build", &[], &[], &[], &env, "{}");

            fs::write(dir.path().join("lpm.lockb"), "leftover").unwrap();
            let with = compute_cache_key(dir.path(), "build", &[], &[], &[], &env, "{}");

            assert_eq!(without, with, "lpm.lock present: {with_text_lockfile}");
        }
    }

    #[test]
    fn ecosystem_lockfile_change_invalidates_cache() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("pnpm-lock.yaml"), "version: 1").unwrap();
        let env = HashMap::new();
        let key1 = compute_cache_key(dir.path(), "build", &[], &[], &[], &env, "{}");

        fs::write(dir.path().join("pnpm-lock.yaml"), "version: 2").unwrap();
        let key2 = compute_cache_key(dir.path(), "build", &[], &[], &[], &env, "{}");

        assert_ne!(key1, key2);
    }

    #[test]
    fn pnpm_workspace_file_change_invalidates_root_task_cache() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            "packages:\n  - packages/*\n",
        )
        .unwrap();
        let env = HashMap::new();
        let key1 = compute_cache_key(dir.path(), "build", &[], &[], &[], &env, "{}");

        fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            "packages:\n  - apps/*\n",
        )
        .unwrap();
        let key2 = compute_cache_key(dir.path(), "build", &[], &[], &[], &env, "{}");

        assert_ne!(key1, key2);
    }

    #[cfg(unix)]
    #[test]
    fn workspace_contract_rejects_symlinked_lockfiles() {
        let workspace = tempfile::tempdir().unwrap();
        let member = workspace.path().join("packages/app");
        fs::create_dir_all(&member).unwrap();
        fs::write(workspace.path().join("real.lock"), "resolution = 1").unwrap();
        std::os::unix::fs::symlink(
            workspace.path().join("real.lock"),
            workspace.path().join("lpm.lock"),
        )
        .unwrap();

        let error = compute_cache_key_with_workspace_root(
            &member,
            Some(workspace.path()),
            &[],
            "build",
            &[],
            &[],
            &[],
            &HashMap::new(),
            "{}",
        )
        .unwrap_err();

        assert!(error.to_string().contains("workspace-lockfile"));
    }

    #[test]
    fn different_env_different_key() {
        let dir = tempfile::tempdir().unwrap();
        let mut env1 = HashMap::new();
        env1.insert("NODE_ENV".into(), "development".into());

        let mut env2 = HashMap::new();
        env2.insert("NODE_ENV".into(), "production".into());

        let key1 = compute_cache_key(dir.path(), "echo", &[], &[], &[], &env1, "{}");
        let key2 = compute_cache_key(dir.path(), "echo", &[], &[], &[], &env2, "{}");
        assert_ne!(key1, key2);
    }

    #[cfg(unix)]
    #[test]
    fn env_values_that_differ_only_in_non_utf8_bytes_get_different_keys() {
        use std::os::unix::ffi::OsStrExt;

        let dir = tempfile::tempdir().unwrap();
        let value = |bytes: &[u8]| {
            HashMap::from([(
                OsString::from("BUILD_VALUE"),
                OsStr::from_bytes(bytes).to_os_string(),
            )])
        };

        let ff = compute_cache_key(dir.path(), "build", &[], &[], &[], &value(b"\xff"), "{}");
        let fe = compute_cache_key(dir.path(), "build", &[], &[], &[], &value(b"\xfe"), "{}");

        assert_ne!(ff, fe);
    }

    #[test]
    fn environment_hash_framing_distinguishes_embedded_record_text() {
        let dir = tempfile::tempdir().unwrap();
        let one_variable = HashMap::from([("A".into(), "x\nenv:B=y".into())]);
        let two_variables = HashMap::from([("A".into(), "x".into()), ("B".into(), "y".into())]);

        let one_key = compute_cache_key(dir.path(), "build", &[], &[], &[], &one_variable, "{}");
        let two_keys = compute_cache_key(dir.path(), "build", &[], &[], &[], &two_variables, "{}");

        assert_ne!(one_key, two_keys);
    }

    #[test]
    fn file_change_invalidates_cache() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(dir.path().join("src/index.js"), "v1").unwrap();
        let env = HashMap::new();

        let key1 = compute_cache_key(
            dir.path(),
            "build",
            &[],
            &[],
            &["src/**".into()],
            &env,
            "{}",
        );

        fs::write(dir.path().join("src/index.js"), "v2").unwrap();

        let key2 = compute_cache_key(
            dir.path(),
            "build",
            &[],
            &[],
            &["src/**".into()],
            &env,
            "{}",
        );
        assert_ne!(key1, key2);
    }

    #[test]
    fn deps_json_ordering_does_not_affect_key() {
        let dir = tempfile::tempdir().unwrap();
        let env = HashMap::new();

        // Two different JSON key orderings of the same data
        let key1 = compute_cache_key(
            dir.path(),
            "build",
            &[],
            &[],
            &[],
            &env,
            r#"{"react":"^19","lodash":"^4"}"#,
        );
        let key2 = compute_cache_key(
            dir.path(),
            "build",
            &[],
            &[],
            &[],
            &env,
            r#"{"lodash":"^4","react":"^19"}"#,
        );
        assert_eq!(
            key1, key2,
            "different JSON key ordering should produce same cache key"
        );
    }

    #[test]
    fn canonicalize_json_sorts_keys() {
        let a = canonicalize_json(r#"{"b":"2","a":"1"}"#);
        let b = canonicalize_json(r#"{"a":"1","b":"2"}"#);
        assert_eq!(a, b);
    }

    #[test]
    fn canonicalize_json_invalid_passthrough() {
        let result = canonicalize_json("not-json");
        assert_eq!(result, "not-json");
    }

    #[test]
    fn deps_change_invalidates_cache() {
        let dir = tempfile::tempdir().unwrap();
        let env = HashMap::new();

        let key1 = compute_cache_key(
            dir.path(),
            "build",
            &[],
            &[],
            &[],
            &env,
            r#"{"react":"^18"}"#,
        );
        let key2 = compute_cache_key(
            dir.path(),
            "build",
            &[],
            &[],
            &[],
            &env,
            r#"{"react":"^19"}"#,
        );
        assert_ne!(key1, key2);
    }

    #[test]
    fn different_cli_arguments_produce_different_keys() {
        let dir = tempfile::tempdir().unwrap();
        let env = HashMap::new();

        let key1 = compute_cache_key(
            dir.path(),
            "build",
            &["--target".into(), "node".into()],
            &[],
            &[],
            &env,
            "{}",
        );
        let key2 = compute_cache_key(
            dir.path(),
            "build",
            &["--target".into(), "browser".into()],
            &[],
            &[],
            &env,
            "{}",
        );

        assert_ne!(key1, key2);
    }

    #[test]
    fn different_runtime_identities_produce_different_keys() {
        let dir = tempfile::tempdir().unwrap();
        let env = HashMap::new();

        let key1 = compute_cache_key(
            dir.path(),
            "build",
            &[],
            &[("node".into(), "fingerprint-a".into())],
            &[],
            &env,
            "{}",
        );
        let key2 = compute_cache_key(
            dir.path(),
            "build",
            &[],
            &[("node".into(), "fingerprint-b".into())],
            &[],
            &env,
            "{}",
        );

        assert_ne!(key1, key2);
    }

    #[test]
    fn upstream_task_identity_change_invalidates_cache() {
        let dir = tempfile::tempdir().unwrap();
        let env = HashMap::new();
        let key1 = compute_cache_key_with_workspace_root(
            dir.path(),
            None,
            &[("@test/utils#build".into(), "identity-v1".into())],
            "build",
            &[],
            &[],
            &[],
            &env,
            "{}",
        )
        .unwrap();
        let key2 = compute_cache_key_with_workspace_root(
            dir.path(),
            None,
            &[("@test/utils#build".into(), "identity-v2".into())],
            "build",
            &[],
            &[],
            &[],
            &env,
            "{}",
        )
        .unwrap();

        assert_ne!(key1, key2);
    }

    #[test]
    fn upstream_task_identity_order_does_not_change_cache_key() {
        let dir = tempfile::tempdir().unwrap();
        let env = HashMap::new();
        let key1 = compute_cache_key_with_workspace_root(
            dir.path(),
            None,
            &[
                ("@test/core#build".into(), "core".into()),
                ("@test/utils#build".into(), "utils".into()),
            ],
            "build",
            &[],
            &[],
            &[],
            &env,
            "{}",
        )
        .unwrap();
        let key2 = compute_cache_key_with_workspace_root(
            dir.path(),
            None,
            &[
                ("@test/utils#build".into(), "utils".into()),
                ("@test/core#build".into(), "core".into()),
            ],
            "build",
            &[],
            &[],
            &[],
            &env,
            "{}",
        )
        .unwrap();

        assert_eq!(key1, key2);
    }

    #[test]
    fn dependency_fingerprint_is_independent_of_graph_iteration_order() {
        let first = compute_dependency_fingerprint(&[
            ("local:build".into(), "build-key".into()),
            ("workspace:@test/core#build".into(), "core-key".into()),
        ]);
        let second = compute_dependency_fingerprint(&[
            ("workspace:@test/core#build".into(), "core-key".into()),
            ("local:build".into(), "build-key".into()),
        ]);

        assert_eq!(first, second);
    }

    #[test]
    fn dependency_identity_change_alters_the_fingerprint() {
        let first =
            compute_dependency_fingerprint(&[("local:build".into(), "build-key-v1".into())]);
        let second =
            compute_dependency_fingerprint(&[("local:build".into(), "build-key-v2".into())]);

        assert_ne!(first, second);
    }

    #[test]
    fn input_hashing_handles_glob_metacharacters_in_project_path() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project[abc]");
        fs::create_dir_all(project.join("src")).unwrap();
        fs::write(project.join("src/index.js"), "input").unwrap();

        let files = collect_input_files(&project, &["src/**".into()]);

        assert_eq!(files.len(), 1);
        assert_eq!(files[0].0, Path::new("src/index.js"));
    }

    #[test]
    fn input_hashing_keeps_single_level_globs_shallow() {
        let project = tempfile::tempdir().unwrap();
        fs::create_dir_all(project.path().join("src/nested")).unwrap();
        fs::write(project.path().join("src/direct.js"), "direct").unwrap();
        fs::write(project.path().join("src/nested/deep.js"), "deep").unwrap();

        let files = collect_input_files(project.path(), &["src/*.js".into()]);

        assert_eq!(files.len(), 1);
        assert_eq!(files[0].0, Path::new("src/direct.js"));
    }

    #[test]
    fn input_hashing_accepts_dot_relative_globs() {
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("src")).unwrap();
        fs::write(project.path().join("src/index.js"), "input").unwrap();

        let files = collect_input_files(project.path(), &["./src/**".into()]);

        assert_eq!(files.len(), 1);
        assert_eq!(files[0].0, Path::new("src/index.js"));
    }

    #[test]
    fn input_hashing_skips_directory_only_and_root_curdir_globs() {
        let project = tempfile::tempdir().unwrap();
        fs::create_dir_all(project.path().join("dist/sub")).unwrap();
        fs::write(project.path().join("dist/a.js"), "a").unwrap();
        fs::write(project.path().join("dist/.file"), "dot").unwrap();

        assert!(collect_input_files(project.path(), &[".".into(), "./".into()]).is_empty());
        assert!(collect_input_files(project.path(), &["dist/*/.".into()]).is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn input_hashing_accepts_windows_backslash_dot_relative_recursive_globs() {
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("src")).unwrap();
        fs::write(project.path().join("src/index.js"), "input").unwrap();

        let files = collect_input_files(project.path(), &[r".\src\**".into()]);

        assert_eq!(files.len(), 1);
        assert_eq!(files[0].0, Path::new("src/index.js"));
    }

    #[test]
    fn input_hashing_treats_braces_as_literal_path_characters() {
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("{src,lib}")).unwrap();
        fs::write(project.path().join("{src,lib}/index.js"), "input").unwrap();

        let files = collect_input_files(project.path(), &["{src,lib}/**".into()]);

        assert_eq!(files.len(), 1);
        assert_eq!(files[0].0, Path::new("{src,lib}/index.js"));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn input_hashing_keeps_distinct_non_utf8_paths() {
        use std::os::unix::ffi::OsStringExt as _;

        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("src")).unwrap();
        fs::write(
            project
                .path()
                .join("src")
                .join(std::ffi::OsString::from_vec(vec![0x80])),
            "first",
        )
        .unwrap();
        fs::write(
            project
                .path()
                .join("src")
                .join(std::ffi::OsString::from_vec(vec![0x81])),
            "second",
        )
        .unwrap();

        let files = collect_input_files(project.path(), &["src/**".into()]);

        assert_eq!(files.len(), 2);
    }

    #[test]
    fn validation_reports_the_first_input_that_is_also_a_declared_output() {
        let project = tempfile::tempdir().unwrap();
        fs::create_dir_all(project.path().join("src/gen")).unwrap();
        fs::write(project.path().join("src/index.ts"), "source").unwrap();
        fs::write(project.path().join("src/gen/b.js"), "generated").unwrap();
        fs::write(project.path().join("src/gen/a.js"), "generated").unwrap();
        let validation =
            capture_filesystem_validation(project.path(), Vec::new(), vec!["src/**".into()])
                .unwrap();

        let overlap = validation
            .first_file_also_matched_by_outputs(&["src/gen/**".into()])
            .unwrap();

        assert_eq!(overlap, Some(PathBuf::from("src/gen/a.js")));
    }

    #[test]
    fn validation_reports_no_overlap_when_outputs_sit_outside_inputs() {
        let project = tempfile::tempdir().unwrap();
        fs::create_dir_all(project.path().join("src")).unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("src/index.ts"), "source").unwrap();
        fs::write(project.path().join("dist/index.js"), "generated").unwrap();
        let validation =
            capture_filesystem_validation(project.path(), Vec::new(), vec!["src/**".into()])
                .unwrap();

        let overlap = validation
            .first_file_also_matched_by_outputs(&["dist/**".into()])
            .unwrap();

        assert_eq!(overlap, None);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn filesystem_validation_tracks_non_utf8_inputs() {
        use std::os::unix::ffi::OsStringExt as _;

        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("src")).unwrap();
        let input = project
            .path()
            .join("src")
            .join(std::ffi::OsString::from_vec(vec![0x80]));
        fs::write(&input, "first").unwrap();
        let first =
            compute_validation_fingerprint(project.path(), &[], &["src/**".into()]).unwrap();

        fs::write(&input, "second-longer").unwrap();
        let second =
            compute_validation_fingerprint(project.path(), &[], &["src/**".into()]).unwrap();

        assert_ne!(first, second);
    }

    #[cfg(unix)]
    #[test]
    fn input_hashing_rejects_files_reached_through_an_external_directory_symlink() {
        use std::os::unix::fs::symlink;

        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret.txt"), "secret").unwrap();
        symlink(outside.path(), project.path().join("linked")).unwrap();

        let error = super::collect_input_files(project.path(), &["linked/**".into()])
            .expect_err("external symlink target was accepted as a cache input");

        assert!(
            error.to_string().contains("resolves outside project"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn unlinked_input_identity_matches_the_component_walk() {
        let project = tempfile::tempdir().unwrap();
        fs::create_dir_all(project.path().join("src/nested/deeper")).unwrap();
        fs::write(project.path().join("src/top.txt"), "top").unwrap();
        fs::write(project.path().join("src/nested/middle.txt"), "middle").unwrap();
        fs::write(project.path().join("src/nested/deeper/leaf.txt"), "leaf").unwrap();
        let canonical = project.path().canonicalize().unwrap();

        let files = super::collect_input_files(project.path(), &["src/**".into()]).unwrap();

        assert_eq!(files.len(), 3);
        for (relative, identity) in files {
            let path = canonical.join(&relative);
            let content_hash = file_content_hash(&mut fs::File::open(&path).unwrap()).unwrap();
            let expected = hash_input_path_identity(
                &canonical,
                &relative,
                &fs::metadata(&path).unwrap(),
                &content_hash,
            )
            .unwrap();
            assert_eq!(identity, expected, "{}", relative.display());
        }
    }

    #[test]
    fn an_input_that_vanished_after_the_walk_is_named_in_the_error() {
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("src")).unwrap();
        let canonical = project.path().canonicalize().unwrap();

        let error = ComponentLinks::default()
            .unlinked_metadata(&canonical, Path::new("src/gone.ts"))
            .unwrap_err()
            .to_string();

        assert!(
            error.contains("failed to resolve task cache input")
                && error.contains(&canonical.join("src/gone.ts").display().to_string()),
            "{error}"
        );
    }

    #[test]
    fn inputs_without_links_are_hashed_and_validated_without_resolving_them() {
        let project = tempfile::tempdir().unwrap();
        for index in 0..12 {
            let directory = project.path().join(format!("src/pkg{}/lib", index % 3));
            fs::create_dir_all(&directory).unwrap();
            fs::write(directory.join(format!("f{index}.ts")), "x").unwrap();
        }
        let resolved_before = INPUT_CANONICALIZATIONS.with(std::cell::Cell::get);

        let files = super::collect_input_files(project.path(), &["src/**".into()]).unwrap();
        compute_validation_fingerprint(project.path(), &[], &["src/**".into()]).unwrap();

        assert_eq!(files.len(), 12);
        assert_eq!(
            INPUT_CANONICALIZATIONS.with(std::cell::Cell::get) - resolved_before,
            0,
            "a path with no link component is already canonical"
        );
    }

    #[cfg(unix)]
    #[test]
    fn input_identity_records_a_directory_link_inside_the_project() {
        use std::os::unix::fs::symlink;

        let project = tempfile::tempdir().unwrap();
        fs::create_dir_all(project.path().join("real")).unwrap();
        fs::write(project.path().join("real/value.txt"), "value").unwrap();
        symlink("real", project.path().join("alias")).unwrap();
        let canonical = project.path().canonicalize().unwrap();
        let real = canonical.join("real/value.txt");
        let content_hash = file_content_hash(&mut fs::File::open(&real).unwrap()).unwrap();
        let unlinked = hash_unlinked_input_identity(&fs::metadata(&real).unwrap(), &content_hash);

        let linked = super::collect_input_files(project.path(), &["alias/**".into()]).unwrap();
        let direct = super::collect_input_files(project.path(), &["real/**".into()]).unwrap();

        assert_eq!(
            direct,
            vec![(PathBuf::from("real/value.txt"), unlinked.clone())]
        );
        assert_eq!(linked.len(), 1);
        assert_eq!(linked[0].0, PathBuf::from("alias/value.txt"));
        assert_ne!(
            linked[0].1, unlinked,
            "an input reached through a directory link must record the link"
        );
    }

    #[cfg(unix)]
    #[test]
    fn validation_fingerprint_follows_a_retargeted_directory_link() {
        use std::os::unix::fs::symlink;

        let project = tempfile::tempdir().unwrap();
        for name in ["first", "second"] {
            fs::create_dir(project.path().join(name)).unwrap();
            fs::write(project.path().join(name).join("value.txt"), "same").unwrap();
        }
        symlink("first", project.path().join("alias")).unwrap();
        let before =
            compute_validation_fingerprint(project.path(), &[], &["alias/**".into()]).unwrap();
        fs::remove_file(project.path().join("alias")).unwrap();
        symlink("second", project.path().join("alias")).unwrap();

        let after =
            compute_validation_fingerprint(project.path(), &[], &["alias/**".into()]).unwrap();

        assert_ne!(before, after);
    }

    #[cfg(unix)]
    #[test]
    fn input_path_encoding_keeps_distinct_non_utf8_components() {
        use std::os::unix::ffi::OsStringExt as _;

        let first = PathBuf::from(std::ffi::OsString::from_vec(vec![0x80]));
        let second = PathBuf::from(std::ffi::OsString::from_vec(vec![0x81]));

        assert_ne!(
            encode_relative_path(&first).unwrap(),
            encode_relative_path(&second).unwrap()
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_file_identity_matches_for_hard_links() {
        let project = tempfile::tempdir().unwrap();
        let first = project.path().join("first.txt");
        let second = project.path().join("second.txt");
        fs::write(&first, "same object").unwrap();
        fs::hard_link(&first, &second).unwrap();

        let first_identity = windows_path_identity(&first, true, false).unwrap();
        let second_identity = windows_path_identity(&second, true, false).unwrap();

        assert_eq!(first_identity, second_identity);
    }

    #[cfg(windows)]
    #[test]
    fn windows_file_identity_differs_for_distinct_live_files() {
        let project = tempfile::tempdir().unwrap();
        let first = project.path().join("first.txt");
        let second = project.path().join("second.txt");
        fs::write(&first, "same content").unwrap();
        fs::write(&second, "same content").unwrap();

        let first_identity = windows_path_identity(&first, true, false).unwrap();
        let second_identity = windows_path_identity(&second, true, false).unwrap();

        assert_ne!(first_identity, second_identity);
    }

    #[cfg(unix)]
    #[test]
    fn executable_permission_change_alters_the_cache_key() {
        use std::os::unix::fs::PermissionsExt as _;

        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("src")).unwrap();
        let input = project.path().join("src/tool");
        fs::write(&input, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&input, fs::Permissions::from_mode(0o644)).unwrap();
        let first = compute_cache_key(
            project.path(),
            "build",
            &[],
            &[],
            &["src/**".into()],
            &HashMap::new(),
            "{}",
        );

        fs::set_permissions(&input, fs::Permissions::from_mode(0o755)).unwrap();
        let second = compute_cache_key(
            project.path(),
            "build",
            &[],
            &[],
            &["src/**".into()],
            &HashMap::new(),
            "{}",
        );

        assert_ne!(first, second);
    }

    #[cfg(windows)]
    #[test]
    fn junction_retarget_alters_the_cache_key() {
        let project = tempfile::tempdir().unwrap();
        let first_target = project.path().join("first");
        let second_target = project.path().join("second");
        fs::create_dir(&first_target).unwrap();
        fs::create_dir(&second_target).unwrap();
        fs::write(first_target.join("value.txt"), "same").unwrap();
        fs::write(second_target.join("value.txt"), "same").unwrap();
        let input = project.path().join("src");
        lpm_common::create_dir_symlink_or_junction(&first_target, &input).unwrap();
        let first = compute_cache_key(
            project.path(),
            "build",
            &[],
            &[],
            &["src/**".into()],
            &HashMap::new(),
            "{}",
        );

        lpm_common::remove_symlink_or_junction_entry(&input).unwrap();
        lpm_common::create_dir_symlink_or_junction(&second_target, &input).unwrap();
        let second = compute_cache_key(
            project.path(),
            "build",
            &[],
            &[],
            &["src/**".into()],
            &HashMap::new(),
            "{}",
        );

        assert_ne!(first, second);
    }

    #[test]
    fn input_validation_ignores_unmatched_project_entries() {
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("src")).unwrap();
        fs::write(project.path().join("src/input.js"), "input").unwrap();
        let validation =
            capture_cache_input_validation(project.path(), &["src/**".into()]).unwrap();

        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/output.js"), "output").unwrap();

        assert!(validation.is_unchanged().unwrap());
    }

    // -- canonicalize_value sorts keys explicitly --

    #[test]
    fn canonicalize_value_sorts_nested_keys() {
        use serde_json::json;
        let a = json!({"z": 1, "a": {"c": 3, "b": 2}});
        let b = json!({"a": {"b": 2, "c": 3}, "z": 1});
        let ca = serde_json::to_string(&canonicalize_value(&a)).unwrap();
        let cb = serde_json::to_string(&canonicalize_value(&b)).unwrap();
        assert_eq!(ca, cb);
    }

    #[test]
    fn canonicalize_value_handles_arrays() {
        use serde_json::json;
        let val = json!([{"b": 2, "a": 1}, {"d": 4, "c": 3}]);
        let canonical = canonicalize_value(&val);
        let s = serde_json::to_string(&canonical).unwrap();
        assert_eq!(s, r#"[{"a":1,"b":2},{"c":3,"d":4}]"#);
    }

    // -- streaming file hash --

    #[test]
    fn sha256_hex_file_correct_hash() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.txt");
        fs::write(&path, "hello world").unwrap();

        let hash = sha256_hex_file(&path).unwrap();
        // SHA-256 of "hello world"
        assert_eq!(
            hash,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }

    // -- hex encoding --

    #[test]
    fn hex_encode_correct() {
        assert_eq!(hex::encode([0x00, 0xff, 0x0a, 0xab]), "00ff0aab");
        assert_eq!(hex::encode([]), "");
        assert_eq!(hex::encode([0xde, 0xad, 0xbe, 0xef]), "deadbeef");
    }

    /// A regular file under project_dir is accepted by the containment helper.
    #[test]
    fn target_stays_in_project_accepts_regular_file_under_root() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        let file = dir.path().join("src/index.js");
        fs::write(&file, "ok").unwrap();
        assert!(target_stays_in_project(&file, dir.path()));
    }

    /// A committed symlink outside the project must not enter the cache key.
    #[cfg(unix)]
    #[test]
    fn target_stays_in_project_rejects_symlink_pointing_outside() {
        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.env");
        fs::write(&secret, "API_KEY=hunter2").unwrap();

        let link = project.path().join("escape");
        std::os::unix::fs::symlink(&secret, &link).unwrap();

        assert!(
            !target_stays_in_project(&link, project.path()),
            "symlink to a file outside project_dir must be refused"
        );
    }

    /// A broken symlink also fails closed because canonicalization fails.
    /// Without this we'd silently swallow the entry instead of
    /// flagging it.
    #[cfg(unix)]
    #[test]
    fn target_stays_in_project_rejects_broken_symlink() {
        let project = tempfile::tempdir().unwrap();
        let link = project.path().join("dangling");
        std::os::unix::fs::symlink(project.path().join("does-not-exist"), &link).unwrap();
        assert!(!target_stays_in_project(&link, project.path()));
    }

    #[test]
    fn collect_input_files_parallel_path_returns_sorted_deterministic_hashes() {
        let project = tempfile::tempdir().unwrap();
        let src = project.path().join("src");
        fs::create_dir_all(&src).unwrap();
        for idx in (0..12).rev() {
            fs::write(
                src.join(format!("file_{idx:02}.ts")),
                format!("export const v = {idx};\n"),
            )
            .unwrap();
        }
        let globs = vec!["src/**".to_string()];
        let first = super::collect_input_files(project.path(), &globs).unwrap();
        let second = super::collect_input_files(project.path(), &globs).unwrap();
        assert_eq!(first.len(), 12);
        assert_eq!(first, second);
        let paths: Vec<_> = first.iter().map(|(path, _)| path.clone()).collect();
        let mut sorted = paths.clone();
        sorted.sort();
        assert_eq!(paths, sorted);
    }

    #[test]
    fn captured_input_collection_matches_direct_collection_for_plain_and_linked_inputs() {
        let project = tempfile::tempdir().unwrap();
        let src = project.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.ts"), "export const a = 1;\n").unwrap();
        fs::write(src.join("b.ts"), "export const b = 2;\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(src.join("a.ts"), src.join("alias.ts")).unwrap();

        let globs = vec!["src/**".to_string()];
        let mut buf = Vec::new();
        let direct = super::collect_input_files_with_buf(project.path(), &globs, &mut buf).unwrap();
        let from_captured = super::collect_input_files(project.path(), &globs).unwrap();
        assert_eq!(from_captured, direct);
    }

    #[test]
    fn unsettled_input_is_not_persisted_until_outside_racily_clean_window() {
        let root_dir = tempfile::tempdir().unwrap();
        let root = lpm_common::LpmRoot::from_dir(root_dir.path());
        let project = tempfile::tempdir().unwrap();
        let src = project.path().join("src");
        fs::create_dir_all(&src).unwrap();
        let file = src.join("a.ts");
        fs::write(&file, "export const x = 42;\n").unwrap();

        let globs = vec!["src/**".to_string()];
        let cold_disabled = super::compute_cache_key(
            project.path(),
            "build",
            &[],
            &[],
            &globs,
            &HashMap::new(),
            r#"{"name":"pkg"}"#,
        )
        .unwrap();

        crate::hash_cache::with_test_hash_cache_root(&root, || {
            let _ = crate::hash_cache::take_hash_cache_hits();
            let r1 = super::compute_cache_key(
                project.path(),
                "build",
                &[],
                &[],
                &globs,
                &HashMap::new(),
                r#"{"name":"pkg"}"#,
            )
            .unwrap();
            let r2 = super::compute_cache_key(
                project.path(),
                "build",
                &[],
                &[],
                &globs,
                &HashMap::new(),
                r#"{"name":"pkg"}"#,
            )
            .unwrap();
            assert_eq!(r1, cold_disabled);
            assert_eq!(r2, cold_disabled);
            assert_eq!(
                crate::hash_cache::take_hash_cache_hits(),
                0,
                "unsettled file must not be persisted or hit"
            );

            std::thread::sleep(std::time::Duration::from_millis(2200));

            let settled_write = super::compute_cache_key(
                project.path(),
                "build",
                &[],
                &[],
                &globs,
                &HashMap::new(),
                r#"{"name":"pkg"}"#,
            )
            .unwrap();
            assert_eq!(settled_write, cold_disabled);
            assert_eq!(crate::hash_cache::take_hash_cache_hits(), 0);

            let settled_hit = super::compute_cache_key(
                project.path(),
                "build",
                &[],
                &[],
                &globs,
                &HashMap::new(),
                r#"{"name":"pkg"}"#,
            )
            .unwrap();
            assert_eq!(settled_hit, cold_disabled);
            #[cfg(unix)]
            assert_eq!(crate::hash_cache::take_hash_cache_hits(), 1);
            #[cfg(windows)]
            {
                let expected_hits = usize::from(super::windows_path_has_active_usn(&file));
                assert_eq!(crate::hash_cache::take_hash_cache_hits(), expected_hits);
            }
        });
    }

    #[test]
    fn workspace_contract_ignores_root_tasks_edits_and_tracks_non_task_fields() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"mono","private":true}"#,
        )
        .unwrap();

        fs::write(
            dir.path().join("lpm.json"),
            r#"{"runtime":{"node":"22"},"tasks":{"build":{"cache":true,"outputs":["dist/**"]}}}"#,
        )
        .unwrap();
        let fp_initial = compute_workspace_contract_fingerprint(dir.path()).unwrap();

        fs::write(
            dir.path().join("lpm.json"),
            r#"{"runtime":{"node":"22"},"tasks":{"build":{"cache":true,"outputs":["dist/**"]},"test":{"cache":true,"outputs":["coverage/**"]}}}"#,
        )
        .unwrap();
        let fp_after_task_edit = compute_workspace_contract_fingerprint(dir.path()).unwrap();
        assert_eq!(
            fp_initial, fp_after_task_edit,
            "editing root lpm.json > tasks must not invalidate unrelated workspace contract hashes"
        );

        fs::write(
            dir.path().join("lpm.json"),
            r#"{"runtime":{"node":"24"},"tasks":{"build":{"cache":true,"outputs":["dist/**"]}}}"#,
        )
        .unwrap();
        let fp_after_runtime_edit = compute_workspace_contract_fingerprint(dir.path()).unwrap();
        assert_ne!(
            fp_initial, fp_after_runtime_edit,
            "editing non-task fields in root lpm.json must still invalidate workspace contract"
        );
    }

    #[test]
    fn identical_projects_at_distinct_worktree_paths_produce_identical_cache_keys() {
        let wt_a = tempfile::tempdir().unwrap();
        let wt_b = tempfile::tempdir().unwrap();
        for dir in [wt_a.path(), wt_b.path()] {
            fs::create_dir_all(dir.join("src")).unwrap();
            fs::write(
                dir.join("package.json"),
                r#"{"name":"@mono/ui","version":"1.0.0"}"#,
            )
            .unwrap();
            fs::write(dir.join("src/index.ts"), "export const x = 1;\n").unwrap();
        }
        let globs = vec!["src/**".to_string()];
        let env = HashMap::new();
        let key_a = super::compute_cache_key(
            wt_a.path(),
            "tsc",
            &[],
            &[("node".into(), "22.0.0".into())],
            &globs,
            &env,
            r#"{"name":"@mono/ui","version":"1.0.0"}"#,
        )
        .unwrap();
        let key_b = super::compute_cache_key(
            wt_b.path(),
            "tsc",
            &[],
            &[("node".into(), "22.0.0".into())],
            &globs,
            &env,
            r#"{"name":"@mono/ui","version":"1.0.0"}"#,
        )
        .unwrap();
        assert_eq!(
            key_a, key_b,
            "task cache key must be independent of worktree checkout path"
        );
    }
}
