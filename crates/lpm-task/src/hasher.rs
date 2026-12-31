//! Cache key computation for task caching.
//!
//! A cache key is a SHA-256 hash of everything that affects a task's output:
//! - Source files matching input globs
//! - The complete package.json contract
//! - The command string
//! - Environment variables
//! - Node.js version

use crate::package_files::{
    TaskInputs, is_dotenv_file, is_state_directory, is_tool_residue, may_hold_secrets,
    package_files, package_source_files, root_dotenv_files,
};
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
use cap_fs_ext::DirExt;
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt, OpenOptionsSyncExt};
use cap_std::fs::Dir;
use lpm_common::LpmError;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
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

const CACHE_INPUT_FIXED_NAMES: &[&str] = &[
    ".yarnrc.yml",
    "bun.lock",
    "bun.lockb",
    "deno.lock",
    "lpm.json",
    "lpm.lock",
    "npm-shrinkwrap.json",
    "package-lock.json",
    "package.json",
    "pnpm-lock.yaml",
    "pnpm-workspace.yaml",
    "yarn.lock",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkspaceContractFingerprint([u8; 32]);

#[derive(Clone, Debug)]
pub struct FilesystemValidation {
    root: PathBuf,
    fixed_names: &'static [&'static str],
    inputs: TaskInputs,
    workspace_shared_configs: bool,
    local_dep_names: Vec<String>,
    fingerprint: [u8; 32],
}

impl FilesystemValidation {
    /// Whether nothing wrote the files since. One written with the contents it
    /// had counts as changed: a task may have read it in between.
    pub fn is_unchanged(&self) -> Result<bool, LpmError> {
        Ok(compute_validation_fingerprint_canonical(
            &self.root,
            self.fixed_names,
            &self.inputs,
            self.workspace_shared_configs,
            &self.local_dep_names,
        )? == self.fingerprint)
    }

    /// The first file of the package, in path order, changed at or after
    /// `since` that these validation inputs cover because Git doesn't ignore
    /// it: a task that writes it changes its own inputs.
    pub fn first_package_file_changed_since(
        &self,
        since: std::time::SystemTime,
    ) -> Result<Option<PathBuf>, LpmError> {
        let Some(outputs) = &self.inputs.package_files_except else {
            return Ok(None);
        };
        let found = package_files(&self.root, outputs)?;
        let mut files = found.files;
        files.extend(found.dotenv);
        files.sort_unstable();
        Ok(files.into_iter().find(|relative| {
            std::fs::metadata(self.root.join(relative))
                .and_then(|metadata| metadata.modified())
                .is_ok_and(|modified| modified >= since)
        }))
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
        for pattern in &self.inputs.globs {
            for_each_input_pattern_match(&self.root, pattern, |relative| {
                if outputs.contains(&relative)
                    && first.as_ref().is_none_or(|current| relative < *current)
                {
                    first = Some(relative);
                }
                Ok(())
            })?;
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
    /// Whether the key covers `.env` files Git doesn't track.
    pub has_private_dotenv_files: bool,
    /// Whether a file was saved so recently, on a filesystem that keeps whole
    /// seconds, that saving it again may not show in `validation`.
    pub may_change_unseen: bool,
    /// Package-relative `.env` files covered by the key.
    pub dotenv_files: Vec<PathBuf>,
    /// Explicit `inputs` patterns that matched zero files.
    pub unmatched_input_globs: Vec<String>,
}

/// The names of a package's `.env` files and a digest of each one's contents.
pub struct DotenvListing<'a> {
    pub bytes: &'a [u8],
    /// Git doesn't track one of them, so what it holds may be secret.
    pub private: bool,
}

/// Turns a package's `.env` files into what a key holds of them.
pub type DotenvDigest<'a> = &'a dyn Fn(DotenvListing<'_>) -> Result<String, LpmError>;

/// A digest anyone can compute, and so test guesses at the values with.
pub fn plain_dotenv_digest(listing: DotenvListing<'_>) -> Result<String, LpmError> {
    Ok(hex::encode(Sha256::digest(listing.bytes)))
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
    let inputs: TaskInputs = input_globs.into();
    for _ in 0..3 {
        let snapshot = compute_cache_key_snapshot_with_workspace_contract(
            project_dir,
            workspace_contract,
            dependency_identities,
            command,
            extra_args,
            runtime_identities,
            &inputs,
            env_vars,
            package_json,
            &plain_dotenv_digest,
        )?;
        if snapshot.validation.is_unchanged()? {
            return Ok(snapshot.key);
        }
    }
    Err(LpmError::Task(
        "task cache inputs changed while their identity was captured".into(),
    ))
}

/// Computes a cache key and pre-read validation snapshot. Callers that restore
/// or store under `snapshot.key` must verify `snapshot.validation.is_unchanged()`
/// before acting so concurrent writes during hashing cannot serve or publish a
/// torn key.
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
    inputs: &TaskInputs,
    env_vars: &HashMap<OsString, OsString>,
    package_json: &str,
    dotenv_digest: DotenvDigest<'_>,
) -> Result<CacheKeySnapshot, LpmError> {
    let local_dep_names = local_dependency_names_from_package_json_str(package_json);
    for _ in 0..3 {
        let (before, mut captured) =
            capture_cache_input_validation_with_entries(project_dir, inputs, &local_dep_names)?;
        let has_private_dotenv_files = captured.has_private_dotenv_files;
        let may_change_unseen = captured.may_change_unseen;
        let unmatched_input_globs = std::mem::take(&mut captured.unmatched_input_globs);
        let Some(key) = compute_cache_key_inner(
            workspace_contract,
            dependency_identities,
            command,
            extra_args,
            runtime_identities,
            env_vars,
            package_json,
            &before.root,
            &mut captured,
            dotenv_digest,
        )?
        else {
            continue;
        };
        return Ok(CacheKeySnapshot {
            key,
            validation: before,
            has_private_dotenv_files,
            may_change_unseen,
            dotenv_files: captured.dotenv,
            unmatched_input_globs,
        });
    }
    Err(LpmError::Task(
        "task cache inputs changed while their identity was captured".into(),
    ))
}

/// The version of what a key stands for. It moves whenever an entry an
/// earlier version stored can't stand for one this version stores: an
/// earlier entry may stand for a package whose `.env.*` files, or files outside
/// the source folders it looked in, have changed since.
const KEY_VERSION: &[u8] = b"cache-v14";

#[expect(
    clippy::too_many_arguments,
    reason = "cache identity inputs are separate typed domains"
)]
fn compute_cache_key_inner(
    workspace_contract: Option<&WorkspaceContractFingerprint>,
    dependency_identities: &[(String, String)],
    command: &str,
    extra_args: &[String],
    runtime_identities: &[(String, String)],
    env_vars: &HashMap<OsString, OsString>,
    package_json: &str,
    canonical_project: &Path,
    captured: &mut CapturedInputs,
    dotenv_digest: DotenvDigest<'_>,
) -> Result<Option<String>, LpmError> {
    let mut hasher = Sha256::new();

    hash_record(&mut hasher, 0, &[KEY_VERSION]);

    hash_record(&mut hasher, 1, &[command.as_bytes()]);

    // The task contract itself affects cache validity even when callers use
    // custom input globs. Hash the project config independently so changes to
    // outputs, environments, or dependency edges cannot reuse an older entry.
    let project = Dir::open_ambient_dir(canonical_project, cap_std::ambient_authority()).map_err(
        |error| {
            LpmError::Task(format!(
                "failed to open task cache project directory {}: {error}",
                canonical_project.display()
            ))
        },
    )?;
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
    if !hash_captured_inputs(
        &mut hasher,
        canonical_project,
        captured,
        dotenv_digest,
        &mut read_buf,
    )? {
        return Ok(None);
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

fn is_shared_workspace_config_file(name: &str) -> bool {
    if name.starts_with(".env") || CACHE_INPUT_FIXED_NAMES.contains(&name) {
        return false;
    }
    if name == "tsconfig.json"
        || (name.starts_with("tsconfig.") && name.ends_with(".json"))
        || name == "jsconfig.json"
        || (name.starts_with("jsconfig.") && name.ends_with(".json"))
        || name.starts_with("vitest.workspace.")
        || name.starts_with(".eslintrc")
        || name.starts_with(".babelrc")
        || name.starts_with(".prettierrc")
        || name.starts_with(".oxlintrc")
        || name.starts_with(".oxfmtrc")
    {
        return true;
    }
    if matches!(
        name,
        ".swcrc"
            | ".nvmrc"
            | ".node-version"
            | ".tool-versions"
            | "biome.json"
            | "biome.jsonc"
            | "oxlint.json"
            | "oxfmt.json"
            | "lpm.toml"
            | "turbo.json"
            | "nx.json"
    ) {
        return true;
    }
    if name.contains(".config.") {
        return matches!(
            Path::new(name).extension().and_then(OsStr::to_str),
            Some("js" | "cjs" | "mjs" | "ts" | "cts" | "mts" | "json" | "yaml" | "yml")
        );
    }
    false
}

fn workspace_root_shared_config_files(workspace_root: &Path) -> Result<Vec<String>, LpmError> {
    let entries = std::fs::read_dir(workspace_root).map_err(|error| {
        LpmError::Task(format!(
            "failed to read workspace root {}: {error}",
            workspace_root.display()
        ))
    })?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            LpmError::Task(format!(
                "failed to read workspace root {}: {error}",
                workspace_root.display()
            ))
        })?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !is_shared_workspace_config_file(name) {
            continue;
        }
        if std::fs::symlink_metadata(entry.path()).is_ok_and(|meta| meta.is_file()) {
            names.push(name.to_owned());
        }
    }
    names.sort_unstable();
    Ok(names)
}

fn compute_workspace_contract_fingerprint_inner(
    workspace_root: &Path,
) -> Result<WorkspaceContractFingerprint, LpmError> {
    let mut hasher = Sha256::new();
    hash_record(&mut hasher, 0, &[b"workspace-contract-v3"]);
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
    for name in workspace_root_shared_config_files(workspace_root)? {
        hash_implicit_project_file(
            &mut hasher,
            &workspace,
            "workspace-shared-config",
            &name,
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
    capture_filesystem_validation(project_dir, &[], output_globs.into())
}

/// Capture a content fingerprint and validation handle for every file in a
/// workspace package directory (used when an inherited `^task` skips over a
/// scriptless source-only upstream package). What Git ignores counts too: a
/// package without a task of its own may keep what its dependents import there.
pub fn capture_package_source_validation(
    project_dir: &Path,
    dotenv_digest: DotenvDigest<'_>,
) -> Result<CacheKeySnapshot, LpmError> {
    let inputs = TaskInputs {
        globs: Vec::new(),
        package_files_except: Some(Vec::new()),
        include_gitignored_package_files: true,
        dotenv_files: true,
        env_files: Vec::new(),
    };
    let local_dep_names = local_dependency_names_from_root(project_dir);
    let (validation, mut captured) =
        capture_cache_input_validation_with_entries(project_dir, &inputs, &local_dep_names)?;
    let has_private_dotenv_files = captured.has_private_dotenv_files;
    let may_change_unseen = captured.may_change_unseen;
    let mut hasher = Sha256::new();
    hash_record(&mut hasher, 0, &[b"package-source-v3"]);
    if !hash_captured_inputs(
        &mut hasher,
        &validation.root,
        &mut captured,
        dotenv_digest,
        &mut Vec::new(),
    )? {
        return Err(LpmError::Task(
            "package source changed while its identity was captured".into(),
        ));
    }
    Ok(CacheKeySnapshot {
        key: hex::encode(hasher.finalize()),
        validation,
        has_private_dotenv_files,
        may_change_unseen,
        dotenv_files: captured.dotenv,
        unmatched_input_globs: Vec::new(),
    })
}

/// Hashes the captured inputs' contents, or returns `false` when one vanished.
fn hash_captured_inputs(
    hasher: &mut Sha256,
    canonical_project: &Path,
    captured: &mut CapturedInputs,
    dotenv_digest: DotenvDigest<'_>,
    read_buf: &mut Vec<u8>,
) -> Result<bool, LpmError> {
    let mut hash_cache = if !captured.entries.is_empty() || !captured.behind_links.is_empty() {
        crate::hash_cache::InputHashCache::load_for_project(canonical_project)
    } else {
        crate::hash_cache::InputHashCache::disabled()
    };

    let entries = std::mem::take(&mut captured.entries);
    let Some(files) =
        collect_input_files_from_captured(canonical_project, entries, &mut hash_cache, read_buf)?
    else {
        return Ok(false);
    };
    let mut path_buf = Vec::with_capacity(64);
    for (path, content_hash) in &files {
        encode_relative_path_into(path, &mut path_buf)?;
        hash_record(hasher, 6, &[&path_buf, content_hash]);
    }
    for (path, target) in &captured.links {
        encode_relative_path_into(path, &mut path_buf)?;
        let target_bytes = os_str_bytes_ref(target.as_os_str());
        hash_record(hasher, 10, &[&path_buf, &target_bytes]);
    }
    let behind_links = std::mem::take(&mut captured.behind_links);
    if !behind_links.is_empty() {
        let Some(hashed_links) = hash_files_behind_links(behind_links, &mut hash_cache, read_buf)?
        else {
            return Ok(false);
        };
        for (path, identity_hex) in &hashed_links {
            encode_relative_path_into(path, &mut path_buf)?;
            hash_record(hasher, 11, &[&path_buf, identity_hex]);
        }
    }
    let local_dep_entries = std::mem::take(&mut captured.local_dep_entries);
    if !local_dep_entries.is_empty() {
        let cache_enabled = hash_cache.is_enabled();
        let mut local_key_buf = Vec::with_capacity(64);
        for entry in local_dep_entries {
            match entry {
                CapturedLocalDepEntry::Missing(dep_name) => {
                    hash_record(hasher, 13, &[dep_name.as_bytes(), b"missing"]);
                }
                CapturedLocalDepEntry::RootSymlink {
                    dep_name,
                    target_bytes,
                } => {
                    hash_record(
                        hasher,
                        13,
                        &[dep_name.as_bytes(), b"root-symlink", &target_bytes],
                    );
                }
                CapturedLocalDepEntry::Symlink {
                    dep_name,
                    relative,
                    target_bytes,
                } => {
                    encode_relative_path_into(&relative, &mut path_buf)?;
                    hash_record(
                        hasher,
                        13,
                        &[dep_name.as_bytes(), b"symlink", &path_buf, &target_bytes],
                    );
                }
                CapturedLocalDepEntry::File {
                    dep_name,
                    relative,
                    resolved,
                } => {
                    let read_started = std::time::SystemTime::now();
                    let allow_cache = cache_enabled
                        && !may_hold_secrets(&relative)
                        && !may_hold_secrets(&resolved);
                    let digest = if allow_cache {
                        let pre_meta = match std::fs::metadata(&resolved) {
                            Ok(meta) if meta.is_file() => meta,
                            Ok(_) => continue,
                            Err(error) if is_vanished_input_error(&error) => return Ok(false),
                            Err(error) => {
                                return Err(LpmError::Task(format!(
                                    "failed to inspect local dependency file {}: {error}",
                                    resolved.display()
                                )));
                            }
                        };
                        let pre_identity =
                            validation_metadata_identity_bytes(&resolved, true, &pre_meta, false);
                        local_key_buf.clear();
                        local_key_buf.extend_from_slice(b"\0localdep\0");
                        local_key_buf.extend_from_slice(dep_name.as_bytes());
                        local_key_buf.push(0);
                        local_key_buf.extend_from_slice(&os_str_bytes_ref(relative.as_os_str()));
                        if let Some(cached) =
                            hash_cache.lookup(&local_key_buf, pre_identity.as_slice())
                        {
                            cached
                        } else {
                            let mut file = match std::fs::File::open(&resolved) {
                                Ok(file) => file,
                                Err(error) if is_vanished_input_error(&error) => return Ok(false),
                                Err(error) => {
                                    return Err(LpmError::Task(format!(
                                        "failed to open local dependency file {}: {error}",
                                        resolved.display()
                                    )));
                                }
                            };
                            let file_meta = file.metadata()?;
                            if !file_meta.is_file() {
                                continue;
                            }
                            let digest = file_content_sha256_with_metadata(
                                &mut file,
                                &file_meta,
                                read_started,
                                read_buf,
                            )?;
                            if let Some((k, id, d)) = maybe_build_cache_update(
                                &file,
                                &file_meta,
                                read_started,
                                local_key_buf.clone(),
                                pre_identity.to_vec(),
                                digest,
                            ) {
                                hash_cache.insert_settled(k, id, d);
                            }
                            digest
                        }
                    } else {
                        let mut file = match std::fs::File::open(&resolved) {
                            Ok(file) => file,
                            Err(error) if is_vanished_input_error(&error) => return Ok(false),
                            Err(error) => {
                                return Err(LpmError::Task(format!(
                                    "failed to open local dependency file {}: {error}",
                                    resolved.display()
                                )));
                            }
                        };
                        let file_meta = file.metadata()?;
                        if !file_meta.is_file() {
                            continue;
                        }
                        file_content_sha256_with_metadata(
                            &mut file,
                            &file_meta,
                            read_started,
                            read_buf,
                        )?
                    };
                    let content_hex = encode_sha256_hex(&digest);
                    encode_relative_path_into(&relative, &mut path_buf)?;
                    hash_record(hasher, 13, &[dep_name.as_bytes(), &path_buf, &content_hex]);
                }
            }
        }
    }
    hash_cache.save_if_dirty();

    if !captured.dotenv.is_empty() {
        let mut listing = Vec::new();
        for path in &captured.dotenv {
            let resolved = canonical_project.join(path);
            let Some((_, content_hash)) = hash_file_behind_link(path, &resolved, read_buf)? else {
                return Ok(false);
            };
            if encode_relative_path_into(path, &mut path_buf).is_err() {
                path_buf.clear();
                path_buf.push(2);
                path_buf.extend_from_slice(path.to_string_lossy().replace('\\', "/").as_bytes());
            }
            for part in [path_buf.as_slice(), content_hash.as_bytes()] {
                listing.extend_from_slice(&(part.len() as u64).to_le_bytes());
                listing.extend_from_slice(part);
            }
        }
        let digest = dotenv_digest(DotenvListing {
            bytes: &listing,
            private: captured.has_private_dotenv_files,
        })?;
        hash_record(hasher, 12, &[digest.as_bytes()]);
    }
    Ok(true)
}

/// The file at `resolved`, which the package knows as `path`, or `None` when
/// it is gone. Its digest stays in this process.
fn hash_file_behind_link(
    path: &Path,
    resolved: &Path,
    read_buf: &mut Vec<u8>,
) -> Result<Option<(std::fs::Metadata, String)>, LpmError> {
    let unreadable = |error: std::io::Error| {
        LpmError::Task(format!(
            "failed to read task cache input {}: {error}",
            path.display()
        ))
    };
    let mut file = match std::fs::File::open(resolved) {
        Ok(file) => file,
        Err(error) if is_vanished_input_error(&error) => return Ok(None),
        Err(error) => return Err(unreadable(error)),
    };
    let metadata = file.metadata().map_err(unreadable)?;
    let content_hash =
        file_content_hash_with_metadata(&mut file, &metadata, read_buf).map_err(unreadable)?;
    Ok(Some((metadata, content_hash)))
}

type HashedInputList = Vec<(PathBuf, [u8; 64])>;
type HashedBehindLinkItem = (usize, PathBuf, [u8; 64], Option<CacheUpdateEntry>);

struct InspectedBehindLink {
    relative: PathBuf,
    resolved: PathBuf,
    summary: FileMetaSummary,
    identity: MetadataIdentityBytes,
    target_bytes: Option<Vec<u8>>,
}

fn hash_files_behind_links(
    behind_links: Vec<CapturedBehindLink>,
    hash_cache: &mut crate::hash_cache::InputHashCache,
    read_buf: &mut Vec<u8>,
) -> Result<Option<HashedInputList>, LpmError> {
    let cache_enabled = hash_cache.is_enabled();
    let count = behind_links.len();
    let mut results: Vec<Option<(PathBuf, [u8; 64])>> = (0..count).map(|_| None).collect();
    let mut misses: Vec<(usize, CapturedBehindLink, Option<CacheLookupKey>)> = Vec::new();
    let mut key_buf = Vec::with_capacity(64);
    let mut total_miss_bytes: u64 = 0;

    for (idx, item) in behind_links.into_iter().enumerate() {
        let allow_cache =
            cache_enabled && !may_hold_secrets(&item.relative) && !may_hold_secrets(&item.resolved);
        if allow_cache {
            key_buf.clear();
            key_buf.extend_from_slice(b"\0link\0");
            key_buf.extend_from_slice(&os_str_bytes_ref(item.relative.as_os_str()));
            if let Some(sha256) = hash_cache.lookup(&key_buf, item.identity.as_slice()) {
                let content_hex = encode_sha256_hex(&sha256);
                let identity_hex = hash_unlinked_input_identity_summary(item.summary, &content_hex);
                results[idx] = Some((item.relative, identity_hex));
                continue;
            }
            total_miss_bytes = total_miss_bytes.saturating_add(item.summary.len);
            let cache_key = (key_buf.clone(), item.identity.to_vec());
            misses.push((idx, item, Some(cache_key)));
        } else {
            total_miss_bytes = total_miss_bytes.saturating_add(item.summary.len);
            misses.push((idx, item, None));
        }
    }

    if !misses.is_empty() {
        let hash_one = |buf: &mut Vec<u8>,
                        idx: usize,
                        item: CapturedBehindLink,
                        cache_key: Option<CacheLookupKey>|
         -> Result<Option<HashedBehindLinkItem>, LpmError> {
            let unreadable = |error: std::io::Error| {
                LpmError::Task(format!(
                    "failed to read task cache input {}: {error}",
                    item.relative.display()
                ))
            };
            let read_started = std::time::SystemTime::now();
            let mut file = match std::fs::File::open(&item.resolved) {
                Ok(file) => file,
                Err(error) if is_vanished_input_error(&error) => return Ok(None),
                Err(error) => return Err(unreadable(error)),
            };
            let file_metadata = file.metadata().map_err(unreadable)?;
            let digest =
                file_content_sha256_with_metadata(&mut file, &file_metadata, read_started, buf)
                    .map_err(unreadable)?;
            let cache_update = if let Some((cache_path_key, pre_identity)) = cache_key {
                maybe_build_cache_update(
                    &file,
                    &file_metadata,
                    read_started,
                    cache_path_key,
                    pre_identity,
                    digest,
                )
            } else {
                None
            };
            let content_hex = encode_sha256_hex(&digest);
            let identity_hex = hash_unlinked_input_identity_bytes(&file_metadata, &content_hex);
            Ok(Some((idx, item.relative, identity_hex, cache_update)))
        };

        let use_parallel = misses.len() >= PARALLEL_HASH_THRESHOLD
            || (misses.len() >= 2 && total_miss_bytes >= PARALLEL_HASH_BYTES_THRESHOLD);
        let hashed = if use_parallel {
            lpm_common::file_pool::map_files(
                misses,
                |(_, item, _)| item.summary.len,
                Vec::new,
                |buf, (idx, item, cache_key)| hash_one(buf, idx, item, cache_key),
            )?
        } else {
            misses
                .into_iter()
                .map(|(idx, item, cache_key)| hash_one(read_buf, idx, item, cache_key))
                .collect::<Result<Vec<_>, LpmError>>()?
        };

        for entry in hashed {
            let Some((idx, relative, identity_hex, cache_update)) = entry else {
                return Ok(None);
            };
            if let Some((key_bytes, identity, digest)) = cache_update {
                hash_cache.insert_settled(key_bytes, identity, digest);
            }
            results[idx] = Some((relative, identity_hex));
        }
    }

    Ok(Some(
        results
            .into_iter()
            .map(|slot| slot.expect("every behind-link entry was populated"))
            .collect(),
    ))
}

/// What a task's inputs selected.
#[derive(Default)]
struct CapturedInputs {
    entries: Vec<CapturedInputEntry>,
    links: Vec<(PathBuf, PathBuf)>,
    behind_links: Vec<CapturedBehindLink>,
    dotenv: Vec<PathBuf>,
    has_private_dotenv_files: bool,
    may_change_unseen: bool,
    local_dep_entries: Vec<CapturedLocalDepEntry>,
    unmatched_input_globs: Vec<String>,
}

enum CapturedLocalDepEntry {
    Missing(String),
    RootSymlink {
        dep_name: String,
        target_bytes: Vec<u8>,
    },
    Symlink {
        dep_name: String,
        relative: PathBuf,
        target_bytes: Vec<u8>,
    },
    File {
        dep_name: String,
        relative: PathBuf,
        resolved: PathBuf,
    },
}

#[derive(Clone, Copy, Debug)]
struct FileMetaSummary {
    is_file: bool,
    len: u64,
    #[cfg(unix)]
    exec_bits: u32,
}

impl FileMetaSummary {
    fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt as _;

        Self {
            is_file: metadata.is_file(),
            len: metadata.len(),
            #[cfg(unix)]
            exec_bits: metadata.mode() & 0o111,
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn from_stat(st: &rustix::fs::Stat) -> Self {
        let ftype = rustix::fs::FileType::from_raw_mode(st.st_mode as _);
        Self {
            is_file: ftype == rustix::fs::FileType::RegularFile,
            len: st.st_size as u64,
            exec_bits: (st.st_mode & 0o111) as _,
        }
    }

    #[cfg(target_os = "macos")]
    fn from_bulk(st: &crate::package_files::BulkStat) -> Self {
        Self {
            is_file: st.is_file,
            len: st.size,
            exec_bits: st.mode & 0o111,
        }
    }

    #[cfg(unix)]
    fn semantic_metadata_bytes(&self) -> [u8; 4] {
        self.exec_bits.to_le_bytes()
    }

    #[cfg(not(unix))]
    fn semantic_metadata_bytes(&self) -> [u8; 0] {
        []
    }
}

struct CapturedInputEntry {
    relative: PathBuf,
    unlinked_summary: Option<FileMetaSummary>,
    unlinked_identity: Option<MetadataIdentityBytes>,
}

struct CapturedBehindLink {
    relative: PathBuf,
    resolved: PathBuf,
    summary: FileMetaSummary,
    identity: MetadataIdentityBytes,
}

fn capture_cache_input_validation_with_entries(
    project_dir: &Path,
    inputs: &TaskInputs,
    local_dep_names: &[String],
) -> Result<(FilesystemValidation, CapturedInputs), LpmError> {
    let root = project_dir.canonicalize().map_err(|error| {
        LpmError::Task(format!(
            "failed to resolve task cache validation root {}: {error}",
            project_dir.display()
        ))
    })?;
    let (fingerprint, entries) = compute_validation_fingerprint_canonical_with_entries(
        &root,
        CACHE_INPUT_FIXED_NAMES,
        inputs,
        false,
        local_dep_names,
        true,
    )?;
    Ok((
        FilesystemValidation {
            root,
            fixed_names: CACHE_INPUT_FIXED_NAMES,
            inputs: inputs.clone(),
            workspace_shared_configs: false,
            local_dep_names: local_dep_names.to_vec(),
            fingerprint,
        },
        entries,
    ))
}

fn capture_workspace_contract_validation(
    workspace_root: &Path,
) -> Result<FilesystemValidation, LpmError> {
    let root = workspace_root.canonicalize().map_err(|error| {
        LpmError::Task(format!(
            "failed to resolve task cache validation root {}: {error}",
            workspace_root.display()
        ))
    })?;
    let inputs = TaskInputs::default();
    let fingerprint = compute_validation_fingerprint_canonical(
        &root,
        CACHE_INPUT_FIXED_NAMES,
        &inputs,
        true,
        &[],
    )?;
    Ok(FilesystemValidation {
        root,
        fixed_names: CACHE_INPUT_FIXED_NAMES,
        inputs,
        workspace_shared_configs: true,
        local_dep_names: Vec::new(),
        fingerprint,
    })
}

fn capture_filesystem_validation(
    root: &Path,
    fixed_names: &'static [&'static str],
    inputs: TaskInputs,
) -> Result<FilesystemValidation, LpmError> {
    let root = root.canonicalize().map_err(|error| {
        LpmError::Task(format!(
            "failed to resolve task cache validation root {}: {error}",
            root.display()
        ))
    })?;
    let fingerprint =
        compute_validation_fingerprint_canonical(&root, fixed_names, &inputs, false, &[])?;
    Ok(FilesystemValidation {
        root,
        fixed_names,
        inputs,
        workspace_shared_configs: false,
        local_dep_names: Vec::new(),
        fingerprint,
    })
}

#[cfg(test)]
fn compute_validation_fingerprint(
    root: &Path,
    fixed_names: &[&str],
    inputs: &TaskInputs,
    workspace_shared_configs: bool,
) -> Result<[u8; 32], LpmError> {
    let canonical_root = root.canonicalize().map_err(|error| {
        LpmError::Task(format!(
            "failed to resolve task cache validation root {}: {error}",
            root.display()
        ))
    })?;
    compute_validation_fingerprint_canonical(
        &canonical_root,
        fixed_names,
        inputs,
        workspace_shared_configs,
        &[],
    )
}

const PARALLEL_STAT_THRESHOLD: usize = 256;
const PARALLEL_HASH_THRESHOLD: usize = 16;
const PARALLEL_HASH_BYTES_THRESHOLD: u64 = 512 * 1024;

/// Where a file's identity has its modification time.
#[cfg(unix)]
const MODIFIED_SECONDS_AT: usize = 32;
#[cfg(unix)]
const MODIFIED_NANOS_AT: usize = 40;

#[derive(Clone, Debug)]
enum MetadataIdentityBytes {
    Inline {
        buf: [u8; 80],
        len: u8,
    },
    #[cfg(not(unix))]
    Heap(Vec<u8>),
}

impl MetadataIdentityBytes {
    fn from_inline(buf: [u8; 80], len: usize) -> Self {
        debug_assert!(len <= 80);
        Self::Inline {
            buf,
            len: len as u8,
        }
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline { buf, len } => &buf[..usize::from(*len)],
            #[cfg(not(unix))]
            Self::Heap(vec) => vec.as_slice(),
        }
    }

    fn to_vec(&self) -> Vec<u8> {
        self.as_slice().to_vec()
    }
}

/// Compares two normalized relative paths (normal components only, single
/// separator, no leading/trailing separators) identically to `Path::cmp`
/// without walking `std::path::Components`.
#[cfg(unix)]
#[inline]
fn cmp_normal_relative_paths(a: &Path, b: &Path) -> Ordering {
    use std::os::unix::ffi::OsStrExt as _;

    let a_bytes = a.as_os_str().as_bytes();
    let b_bytes = b.as_os_str().as_bytes();
    let common = a_bytes.len().min(b_bytes.len());
    let mut i = 0usize;
    while i + 8 <= common {
        let aw = u64::from_ne_bytes(a_bytes[i..i + 8].try_into().unwrap());
        let bw = u64::from_ne_bytes(b_bytes[i..i + 8].try_into().unwrap());
        if aw != bw {
            break;
        }
        i += 8;
    }
    while i < common {
        let ab = a_bytes[i];
        let bb = b_bytes[i];
        if ab != bb {
            return if ab == b'/' {
                Ordering::Less
            } else if bb == b'/' {
                Ordering::Greater
            } else {
                ab.cmp(&bb)
            };
        }
        i += 1;
    }
    a_bytes.len().cmp(&b_bytes.len())
}

#[cfg(not(unix))]
#[inline]
fn cmp_normal_relative_paths(a: &Path, b: &Path) -> Ordering {
    a.cmp(b)
}

#[cfg(unix)]
#[inline]
fn is_normalized_normal_relative(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes[0] == b'/' || bytes[bytes.len() - 1] == b'/' {
        return false;
    }
    let mut start = 0usize;
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte == b'/' {
            let segment = &bytes[start..idx];
            if segment.is_empty() || segment == b"." || segment == b".." {
                return false;
            }
            start = idx + 1;
        }
    }
    let segment = &bytes[start..];
    !segment.is_empty() && segment != b"." && segment != b".."
}

fn validate_and_normalize_entries(entries: &mut [PathBuf]) -> Result<(), LpmError> {
    for relative in entries.iter_mut() {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;
            if is_normalized_normal_relative(relative.as_os_str().as_bytes()) {
                continue;
            }
        }
        let mut normalized = PathBuf::with_capacity(relative.as_os_str().len());
        for component in relative.components() {
            let Component::Normal(name) = component else {
                return Err(LpmError::Task(format!(
                    "invalid task cache validation path: {}",
                    relative.display()
                )));
            };
            normalized.push(name);
        }
        if normalized.as_os_str().is_empty() {
            return Err(LpmError::Task(format!(
                "invalid task cache validation path: {}",
                relative.display()
            )));
        }
        *relative = normalized;
    }
    Ok(())
}

struct InspectedValidationEntry {
    relative: PathBuf,
    is_link: bool,
    metadata_bytes: MetadataIdentityBytes,
    link_target: Option<Vec<u8>>,
    summary: Option<FileMetaSummary>,
}

#[cfg(target_os = "macos")]
fn bulk_object_identity_bytes(st: &crate::package_files::BulkStat) -> MetadataIdentityBytes {
    let mut buf = [0u8; 80];
    buf[0..8].copy_from_slice(&(st.dev as u64).to_le_bytes());
    buf[8..16].copy_from_slice(&st.ino.to_le_bytes());
    buf[16..24].copy_from_slice(&(st.mode as u64).to_le_bytes());
    MetadataIdentityBytes::from_inline(buf, 24)
}

#[cfg(target_os = "macos")]
fn bulk_metadata_identity_bytes(st: &crate::package_files::BulkStat) -> MetadataIdentityBytes {
    let mut buf = [0u8; 80];
    buf[0..8].copy_from_slice(&(st.dev as u64).to_le_bytes());
    buf[8..16].copy_from_slice(&st.ino.to_le_bytes());
    buf[16..24].copy_from_slice(&(st.mode as u64).to_le_bytes());
    buf[24..32].copy_from_slice(&st.size.to_le_bytes());
    buf[32..40].copy_from_slice(&(st.mtime_sec as u64).to_le_bytes());
    buf[40..48].copy_from_slice(&(st.mtime_nsec as u64).to_le_bytes());
    buf[48..56].copy_from_slice(&(st.ctime_sec as u64).to_le_bytes());
    buf[56..64].copy_from_slice(&(st.ctime_nsec as u64).to_le_bytes());
    MetadataIdentityBytes::from_inline(buf, 64)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[allow(clippy::unnecessary_cast)]
fn stat_object_identity_bytes(st: &rustix::fs::Stat) -> MetadataIdentityBytes {
    let mut buf = [0u8; 80];
    buf[0..8].copy_from_slice(&(st.st_dev as u64).to_le_bytes());
    buf[8..16].copy_from_slice(&(st.st_ino as u64).to_le_bytes());
    buf[16..24].copy_from_slice(&(st.st_mode as u64).to_le_bytes());
    MetadataIdentityBytes::from_inline(buf, 24)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[allow(clippy::unnecessary_cast)]
fn stat_metadata_identity_bytes(st: &rustix::fs::Stat) -> MetadataIdentityBytes {
    let mut buf = [0u8; 80];
    buf[0..8].copy_from_slice(&(st.st_dev as u64).to_le_bytes());
    buf[8..16].copy_from_slice(&(st.st_ino as u64).to_le_bytes());
    buf[16..24].copy_from_slice(&(st.st_mode as u64).to_le_bytes());
    buf[24..32].copy_from_slice(&(st.st_size as u64).to_le_bytes());
    buf[32..40].copy_from_slice(&(st.st_mtime as u64).to_le_bytes());
    buf[40..48].copy_from_slice(&(st.st_mtime_nsec as u64).to_le_bytes());
    buf[48..56].copy_from_slice(&(st.st_ctime as u64).to_le_bytes());
    buf[56..64].copy_from_slice(&(st.st_ctime_nsec as u64).to_le_bytes());
    MetadataIdentityBytes::from_inline(buf, 64)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn inspect_validation_entry_at(
    root_fd: &rustix::fd::OwnedFd,
    canonical_root: &Path,
    relative: PathBuf,
    keep_metadata: bool,
) -> Result<InspectedValidationEntry, LpmError> {
    let st = rustix::fs::statat(root_fd, &relative, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|errno| {
            let error = std::io::Error::from_raw_os_error(errno.raw_os_error());
            LpmError::Task(format!(
                "failed to inspect task cache validation path {}: {error}",
                canonical_root.join(&relative).display()
            ))
        })?;
    let ftype = rustix::fs::FileType::from_raw_mode(st.st_mode as _);
    let is_link = ftype == rustix::fs::FileType::Symlink;
    let is_dir = ftype == rustix::fs::FileType::Directory;
    let metadata_bytes = if is_dir && !is_link {
        stat_object_identity_bytes(&st)
    } else {
        stat_metadata_identity_bytes(&st)
    };
    let link_target = if is_link {
        let path = canonical_root.join(&relative);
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
        summary: keep_metadata.then(|| FileMetaSummary::from_stat(&st)),
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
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
        summary: keep_metadata.then(|| FileMetaSummary::from_metadata(&metadata)),
    })
}

fn compute_validation_fingerprint_canonical(
    canonical_root: &Path,
    fixed_names: &[&str],
    inputs: &TaskInputs,
    workspace_shared_configs: bool,
    local_dep_names: &[String],
) -> Result<[u8; 32], LpmError> {
    let (fingerprint, _) = compute_validation_fingerprint_canonical_with_entries(
        canonical_root,
        fixed_names,
        inputs,
        workspace_shared_configs,
        local_dep_names,
        false,
    )?;
    Ok(fingerprint)
}

fn path_to_glob_prefix(path: &Path) -> String {
    path.components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn for_each_input_pattern_match(
    canonical_root: &Path,
    pattern: &str,
    mut visit: impl FnMut(PathBuf) -> Result<(), LpmError>,
) -> Result<(), LpmError> {
    let expand_dirs = crate::cache::pattern_targets_directory_tree(pattern);
    let mut literal_matched = false;
    let mut has_brackets = false;
    if let Some((root_prefix, dir_only)) = crate::cache::literal_glob_root_prefix(pattern) {
        has_brackets = root_prefix.contains(['[', ']']);
        let full = canonical_root.join(root_prefix);
        if let Ok(meta) = std::fs::symlink_metadata(&full) {
            if meta.is_dir()
                || (dir_only && std::fs::metadata(&full).is_ok_and(|target| target.is_dir()))
            {
                let escaped = glob::Pattern::escape(root_prefix);
                for child_pattern in expand_glob(&format!("{escaped}/**")) {
                    for_each_cache_glob_match(canonical_root, &child_pattern, &mut visit)?;
                }
                literal_matched = true;
            } else if !dir_only {
                visit(PathBuf::from(root_prefix))?;
                literal_matched = true;
            } else if !has_brackets {
                return Ok(());
            }
        } else if !has_brackets {
            return Ok(());
        }
    }
    if literal_matched && !has_brackets {
        return Ok(());
    }
    for expanded in expand_glob(pattern) {
        for_each_cache_glob_match(canonical_root, &expanded, |relative| {
            if expand_dirs
                && std::fs::symlink_metadata(canonical_root.join(&relative))
                    .is_ok_and(|meta| meta.is_dir())
            {
                let escaped = glob::Pattern::escape(&path_to_glob_prefix(&relative));
                for child_pattern in expand_glob(&format!("{escaped}/**")) {
                    for_each_cache_glob_match(canonical_root, &child_pattern, &mut visit)?;
                }
            } else {
                visit(relative)?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

fn local_dependency_names_from_package_json_str(content: &str) -> Vec<String> {
    let Ok(value) =
        serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(content))
    else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for section in ["dependencies", "devDependencies", "optionalDependencies"] {
        let Some(deps) = value.get(section).and_then(serde_json::Value::as_object) else {
            continue;
        };
        for (name, spec) in deps {
            let Some(spec) = spec.as_str() else {
                continue;
            };
            let trimmed = spec.trim();
            if !trimmed.starts_with("file:")
                && !trimmed.starts_with("link:")
                && !trimmed.starts_with("./")
                && !trimmed.starts_with("../")
                && !trimmed.starts_with('/')
            {
                continue;
            }
            if is_safe_node_modules_dep_name(name) {
                names.push(name.clone());
            }
        }
    }
    names.sort_unstable();
    names.dedup();
    names
}

fn local_dependency_names_from_root(canonical_root: &Path) -> Vec<String> {
    let pkg_path = canonical_root.join("package.json");
    let Ok(content) =
        lpm_common::read_text_file_capped(&pkg_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    else {
        return Vec::new();
    };
    local_dependency_names_from_package_json_str(&content)
}

fn resolve_installed_local_dep_dir(canonical_root: &Path, dep_name: &str) -> Option<PathBuf> {
    for ancestor in canonical_root.ancestors() {
        let candidate = ancestor.join("node_modules").join(dep_name);
        if std::fs::metadata(&candidate).is_ok_and(|meta| meta.is_dir()) {
            return Some(candidate);
        }
    }
    None
}

fn is_safe_node_modules_dep_name(name: &str) -> bool {
    if name.is_empty() || name.contains('\\') || name.contains('\0') {
        return false;
    }
    let parts: Vec<&str> = name.split('/').collect();
    if parts.len() > 2
        || parts
            .iter()
            .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        return false;
    }
    if parts.len() == 2 && !parts[0].starts_with('@') {
        return false;
    }
    true
}

enum WalkedLocalDepEntry {
    Symlink {
        relative: PathBuf,
        link_path: PathBuf,
        target_bytes: Vec<u8>,
    },
    File {
        relative: PathBuf,
        full_path: PathBuf,
    },
}

const MAX_LOCAL_DEP_ENTRIES: usize = 5_000;

fn bump_local_dep_entry_count(entry_count: &mut usize, dir: &Path) -> Result<(), LpmError> {
    if *entry_count >= MAX_LOCAL_DEP_ENTRIES {
        return Err(LpmError::Task(format!(
            "local dependency directory {} exceeds entry limit ({MAX_LOCAL_DEP_ENTRIES} entries); caching disabled",
            dir.display()
        )));
    }
    *entry_count += 1;
    Ok(())
}

fn is_lpm_store_wrapper_path(path: &Path) -> bool {
    let mut prev_node_modules = false;
    let mut seen_normal = false;
    for component in path.components() {
        match component {
            std::path::Component::Normal(name) => {
                if name == ".lpm" && (prev_node_modules || !seen_normal) {
                    return true;
                }
                seen_normal = true;
                prev_node_modules = name == "node_modules";
            }
            std::path::Component::ParentDir | std::path::Component::CurDir => {
                prev_node_modules = false;
            }
            _ => {
                seen_normal = true;
                prev_node_modules = false;
            }
        }
    }
    false
}

fn relative_slash_path_between(base: &Path, target: &Path) -> Option<String> {
    use std::path::Component;
    let base_parts: Vec<Component<'_>> = base.components().collect();
    let target_parts: Vec<Component<'_>> = target.components().collect();
    let mut common = 0usize;
    while common < base_parts.len()
        && common < target_parts.len()
        && base_parts[common] == target_parts[common]
    {
        common += 1;
    }
    if common == 0 {
        return None;
    }
    let mut segments = Vec::with_capacity(base_parts.len() - common + target_parts.len() - common);
    for part in &base_parts[common..] {
        if matches!(part, Component::Normal(_)) {
            segments.push("..".to_string());
        }
    }
    for part in &target_parts[common..] {
        match part {
            Component::Normal(name) => segments.push(name.to_string_lossy().into_owned()),
            Component::ParentDir => segments.push("..".to_string()),
            _ => {}
        }
    }
    if segments.is_empty() {
        Some(".".to_string())
    } else {
        Some(segments.join("/"))
    }
}

fn portable_local_dep_root_symlink_bytes(
    dep_root: &Path,
    canonical_root: &Path,
    raw_target: &Path,
) -> Option<Vec<u8>> {
    if is_lpm_store_wrapper_path(raw_target) {
        return None;
    }
    if let Ok(canonical_target) = std::fs::canonicalize(dep_root) {
        if is_lpm_store_wrapper_path(&canonical_target) {
            return None;
        }
        if let Some(rel) = relative_slash_path_between(canonical_root, &canonical_target) {
            return Some(rel.into_bytes());
        }
    }
    let normalized = raw_target
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
            std::path::Component::ParentDir => Some("..".to_string()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");
    Some(normalized.into_bytes())
}

fn walk_local_dependency_dir(
    dir: &Path,
    relative: &mut PathBuf,
    visited_dirs: &mut HashSet<PathBuf>,
    entry_count: &mut usize,
    out: &mut Vec<WalkedLocalDepEntry>,
) -> Result<(), LpmError> {
    let canonical = match std::fs::canonicalize(dir) {
        Ok(canonical) => canonical,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(LpmError::Task(format!(
                "failed to resolve local dependency directory {}: {error}",
                dir.display()
            )));
        }
    };
    if !visited_dirs.insert(canonical) {
        return Ok(());
    }
    let read_dir = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(LpmError::Task(format!(
                "failed to read local dependency directory {}: {error}",
                dir.display()
            )));
        }
    };
    let mut entries = Vec::new();
    for entry in read_dir {
        bump_local_dep_entry_count(entry_count, dir)?;
        let entry = entry.map_err(|error| {
            LpmError::Task(format!(
                "failed to read local dependency directory {}: {error}",
                dir.display()
            ))
        })?;
        entries.push(entry);
    }
    entries.sort_unstable_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name();
        if is_state_directory(&name) || is_tool_residue(&name) {
            continue;
        }
        let path = entry.path();
        let sym_meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(LpmError::Task(format!(
                    "failed to inspect local dependency entry {}: {error}",
                    path.display()
                )));
            }
        };
        relative.push(&name);
        if lpm_common::is_symlink_or_junction(&sym_meta) {
            let target_bytes = match std::fs::read_link(&path) {
                Ok(target) => os_str_bytes(target.as_os_str()),
                Err(_) => Vec::new(),
            };
            out.push(WalkedLocalDepEntry::Symlink {
                relative: relative.clone(),
                link_path: path.clone(),
                target_bytes,
            });
        }
        let meta = match std::fs::metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                relative.pop();
                continue;
            }
            Err(error) => {
                relative.pop();
                return Err(LpmError::Task(format!(
                    "failed to inspect local dependency entry {}: {error}",
                    path.display()
                )));
            }
        };
        if meta.is_dir() {
            walk_local_dependency_dir(&path, relative, visited_dirs, entry_count, out)?;
        } else if meta.is_file() {
            out.push(WalkedLocalDepEntry::File {
                relative: relative.clone(),
                full_path: path,
            });
        }
        relative.pop();
    }
    Ok(())
}

fn compute_validation_fingerprint_canonical_with_entries(
    canonical_root: &Path,
    fixed_names: &[&str],
    inputs: &TaskInputs,
    workspace_shared_configs: bool,
    local_dep_names: &[String],
    collect_entries: bool,
) -> Result<([u8; 32], CapturedInputs), LpmError> {
    use rayon::prelude::*;

    let mut hasher = Sha256::new();
    hash_record(&mut hasher, 0, &[b"task-filesystem-validation-v1"]);
    hash_validation_path(&mut hasher, b"root", canonical_root, true)?;

    for name in fixed_names {
        let path = canonical_root.join(name);
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) => {
                hash_validation_metadata(&mut hasher, name.as_bytes(), &path, false, &metadata)?;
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

    if workspace_shared_configs {
        for name in workspace_root_shared_config_files(canonical_root)? {
            let path = canonical_root.join(&name);
            if let Ok(metadata) = std::fs::symlink_metadata(&path) {
                hash_validation_metadata(&mut hasher, name.as_bytes(), &path, false, &metadata)?;
            }
        }
    }

    let mut local_dep_entries = Vec::new();
    if !workspace_shared_configs && !local_dep_names.is_empty() {
        for dep_name in local_dep_names {
            if let Some(dep_root) = resolve_installed_local_dep_dir(canonical_root, dep_name) {
                if let Ok(root_sym_meta) = std::fs::symlink_metadata(&dep_root) {
                    let root_key = format!("local-dep-root:{dep_name}");
                    hash_validation_metadata(
                        &mut hasher,
                        root_key.as_bytes(),
                        &dep_root,
                        false,
                        &root_sym_meta,
                    )?;
                    if lpm_common::is_symlink_or_junction(&root_sym_meta)
                        && collect_entries
                        && let Ok(raw_target) = std::fs::read_link(&dep_root)
                        && let Some(target_bytes) = portable_local_dep_root_symlink_bytes(
                            &dep_root,
                            canonical_root,
                            &raw_target,
                        )
                    {
                        local_dep_entries.push(CapturedLocalDepEntry::RootSymlink {
                            dep_name: dep_name.clone(),
                            target_bytes,
                        });
                    }
                }
                let mut walked = Vec::new();
                let mut rel = PathBuf::new();
                let mut visited_dirs = HashSet::new();
                let mut entry_count = 0usize;
                walk_local_dependency_dir(
                    &dep_root,
                    &mut rel,
                    &mut visited_dirs,
                    &mut entry_count,
                    &mut walked,
                )?;
                for entry in walked {
                    match entry {
                        WalkedLocalDepEntry::Symlink {
                            relative,
                            link_path,
                            target_bytes,
                        } => {
                            let key = format!(
                                "local-dep-link:{dep_name}:{}",
                                path_to_glob_prefix(&relative)
                            );
                            hash_validation_path(&mut hasher, key.as_bytes(), &link_path, false)?;
                            hash_record(&mut hasher, 24, &[key.as_bytes(), &target_bytes]);
                            if collect_entries {
                                local_dep_entries.push(CapturedLocalDepEntry::Symlink {
                                    dep_name: dep_name.clone(),
                                    relative,
                                    target_bytes,
                                });
                            }
                        }
                        WalkedLocalDepEntry::File {
                            relative,
                            full_path,
                        } => {
                            let key =
                                format!("local-dep:{dep_name}:{}", path_to_glob_prefix(&relative));
                            hash_validation_path(&mut hasher, key.as_bytes(), &full_path, true)?;
                            if collect_entries {
                                local_dep_entries.push(CapturedLocalDepEntry::File {
                                    dep_name: dep_name.clone(),
                                    relative,
                                    resolved: full_path,
                                });
                            }
                        }
                    }
                }
            } else {
                hash_record(&mut hasher, 23, &[dep_name.as_bytes(), b"missing"]);
                if collect_entries {
                    local_dep_entries.push(CapturedLocalDepEntry::Missing(dep_name.clone()));
                }
            }
        }
    }

    let mut entries = Vec::new();
    let mut unmatched_input_globs = Vec::new();
    for pattern in &inputs.globs {
        if !crate::cache::validate_glob_pattern(pattern) {
            return Err(LpmError::Task(format!(
                "invalid task cache validation glob: {pattern}"
            )));
        }
        let before_len = entries.len();
        for_each_input_pattern_match(canonical_root, pattern, |relative| {
            entries.push(relative);
            Ok(())
        })?;
        if collect_entries && entries.len() == before_len {
            unmatched_input_globs.push(pattern.clone());
        }
    }

    let mut links = Vec::new();
    let mut behind_links = Vec::new();
    let mut dotenv = Vec::new();
    let mut package_dotenv_private: Option<bool> = None;
    let mut dotenv_from_globs = false;
    #[cfg(target_os = "macos")]
    let mut pre_statted: Vec<(PathBuf, crate::package_files::BulkStat)> = Vec::new();
    if inputs.dotenv_files {
        let mut kept = Vec::with_capacity(entries.len());
        for relative in entries {
            if is_dotenv_file(&relative) {
                dotenv.push(relative);
                dotenv_from_globs = true;
            } else {
                kept.push(relative);
            }
        }
        entries = kept;
        if inputs.package_files_except.is_none() {
            dotenv.extend(root_dotenv_files(canonical_root)?);
        }
    }
    if let Some(outputs) = &inputs.package_files_except {
        let found = if inputs.include_gitignored_package_files {
            package_source_files(canonical_root)?
        } else {
            package_files(canonical_root, outputs)?
        };
        entries.extend(found.files);
        dotenv.extend(found.dotenv);
        #[cfg(target_os = "macos")]
        {
            pre_statted = found.pre_statted;
        }
        if !dotenv_from_globs {
            package_dotenv_private = Some(found.has_private_dotenv_files);
        }
        links = found.links;
        let mut raw_behind_links = found.behind_links;
        links.sort_unstable_by(|a, b| {
            cmp_normal_relative_paths(&a.0, &b.0).then_with(|| a.1.cmp(&b.1))
        });
        raw_behind_links.sort_unstable_by(|a, b| {
            cmp_normal_relative_paths(&a.0, &b.0).then_with(|| a.1.cmp(&b.1))
        });
        for (relative, target) in &links {
            hash_record(
                &mut hasher,
                22,
                &[
                    &os_str_bytes_ref(relative.as_os_str()),
                    &os_str_bytes_ref(target.as_os_str()),
                ],
            );
        }
        if !raw_behind_links.is_empty() {
            #[cfg(target_os = "macos")]
            let mut behind_stats = {
                let mut stats = found.behind_link_stats;
                stats.sort_unstable_by(|a, b| cmp_normal_relative_paths(&a.0, &b.0));
                stats.dedup_by(|a, b| a.0 == b.0);
                stats
            };
            let inspect_behind =
                |(relative, resolved): (PathBuf, PathBuf)| -> Result<InspectedBehindLink, LpmError> {
                    let metadata = std::fs::metadata(&resolved).map_err(|error| {
                        LpmError::Task(format!(
                            "failed to inspect task cache validation path {}: {error}",
                            resolved.display()
                        ))
                    })?;
                    let is_link = lpm_common::is_symlink_or_junction(&metadata);
                    let identity = validation_metadata_identity_bytes(
                        &resolved,
                        true,
                        &metadata,
                        metadata.is_dir() && !is_link,
                    );
                    let target_bytes = if is_link {
                        let target = std::fs::read_link(&resolved).map_err(|error| {
                            LpmError::Task(format!(
                                "failed to read task cache validation link {}: {error}",
                                resolved.display()
                            ))
                        })?;
                        Some(os_str_bytes(target.as_os_str()))
                    } else {
                        None
                    };
                    Ok(InspectedBehindLink {
                        relative,
                        resolved,
                        summary: FileMetaSummary::from_metadata(&metadata),
                        identity,
                        target_bytes,
                    })
                };
            #[cfg(target_os = "macos")]
            let inspected_behind = {
                let mut slots: Vec<Option<InspectedBehindLink>> =
                    (0..raw_behind_links.len()).map(|_| None).collect();
                let mut missing_behind: Vec<(usize, (PathBuf, PathBuf))> = Vec::new();
                let mut stat_idx = 0usize;
                for (idx, (relative, resolved)) in raw_behind_links.into_iter().enumerate() {
                    while stat_idx < behind_stats.len()
                        && cmp_normal_relative_paths(&behind_stats[stat_idx].0, &relative)
                            == Ordering::Less
                    {
                        stat_idx += 1;
                    }
                    if stat_idx < behind_stats.len() && behind_stats[stat_idx].0 == relative {
                        let st = behind_stats[stat_idx].1;
                        let identity = if st.is_dir {
                            bulk_object_identity_bytes(&st)
                        } else {
                            bulk_metadata_identity_bytes(&st)
                        };
                        slots[idx] = Some(InspectedBehindLink {
                            relative,
                            resolved,
                            summary: FileMetaSummary::from_bulk(&st),
                            identity,
                            target_bytes: None,
                        });
                        stat_idx += 1;
                    } else {
                        missing_behind.push((idx, (relative, resolved)));
                    }
                }
                behind_stats.clear();
                if !missing_behind.is_empty() {
                    let filled = if missing_behind.len() >= PARALLEL_STAT_THRESHOLD {
                        missing_behind
                            .into_par_iter()
                            .map(|(idx, pair)| Ok((idx, inspect_behind(pair)?)))
                            .collect::<Result<Vec<_>, LpmError>>()?
                    } else {
                        missing_behind
                            .into_iter()
                            .map(|(idx, pair)| Ok((idx, inspect_behind(pair)?)))
                            .collect::<Result<Vec<_>, LpmError>>()?
                    };
                    for (idx, item) in filled {
                        slots[idx] = Some(item);
                    }
                }
                slots
                    .into_iter()
                    .map(|item| item.expect("all behind-link slots populated"))
                    .collect::<Vec<_>>()
            };
            #[cfg(not(target_os = "macos"))]
            let inspected_behind = if raw_behind_links.len() >= PARALLEL_STAT_THRESHOLD {
                raw_behind_links
                    .into_par_iter()
                    .map(inspect_behind)
                    .collect::<Result<Vec<_>, LpmError>>()?
            } else {
                raw_behind_links
                    .into_iter()
                    .map(inspect_behind)
                    .collect::<Result<Vec<_>, LpmError>>()?
            };
            if collect_entries {
                behind_links.reserve(inspected_behind.len());
            }
            for item in inspected_behind {
                let key = os_str_bytes_ref(item.relative.as_os_str());
                if let Some(target_bytes) = item.target_bytes.as_deref() {
                    hash_record(
                        &mut hasher,
                        21,
                        &[&key, item.identity.as_slice(), target_bytes],
                    );
                } else {
                    hash_record(&mut hasher, 21, &[&key, item.identity.as_slice()]);
                }
                if collect_entries {
                    behind_links.push(CapturedBehindLink {
                        relative: item.relative,
                        resolved: item.resolved,
                        summary: item.summary,
                        identity: item.identity,
                    });
                }
            }
        }
    }
    let mut own_env_files = HashSet::new();
    for file in &inputs.env_files {
        if let Ok(resolved) = canonical_root.join(file).canonicalize()
            && resolved.is_file()
        {
            dotenv.push(file.clone());
            package_dotenv_private = None;
            behind_links.retain(|item| item.resolved != resolved);
            own_env_files.insert(file.clone());
            if let Ok(relative) = resolved.strip_prefix(canonical_root) {
                own_env_files.insert(relative.to_path_buf());
            }
        }
    }
    if !own_env_files.is_empty() {
        entries.retain(|entry| !own_env_files.contains(entry));
    }
    if !dotenv.is_empty() {
        dotenv.sort_unstable();
        dotenv.dedup();
        for relative in &dotenv {
            hash_validation_path(
                &mut hasher,
                &os_str_bytes_ref(relative.as_os_str()),
                &canonical_root.join(relative),
                true,
            )?;
        }
    }

    validate_and_normalize_entries(&mut entries)?;
    entries.sort_unstable_by(|a, b| cmp_normal_relative_paths(a, b));
    entries.dedup();

    // Collect every unique ancestor directory of `entries` without a BTreeSet,
    // then merge with sorted `entries` to produce `lexical_vec` in `Path::cmp` order.
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut prev_parent: Option<&Path> = None;
    for relative in &entries {
        let parent = relative.parent().filter(|p| !p.as_os_str().is_empty());
        if parent != prev_parent {
            let mut cur = parent;
            while let Some(dir) = cur {
                if dir.as_os_str().is_empty() {
                    break;
                }
                dirs.push(dir.to_path_buf());
                cur = dir.parent();
            }
            prev_parent = parent;
        }
    }
    dirs.sort_unstable_by(|a, b| cmp_normal_relative_paths(a, b));
    dirs.dedup();

    let mut lexical_vec = Vec::with_capacity(entries.len() + dirs.len());
    let (mut ei, mut di) = (0usize, 0usize);
    while ei < entries.len() && di < dirs.len() {
        match cmp_normal_relative_paths(&entries[ei], &dirs[di]) {
            Ordering::Less => {
                lexical_vec.push(entries[ei].clone());
                ei += 1;
            }
            Ordering::Greater => {
                lexical_vec.push(std::mem::take(&mut dirs[di]));
                di += 1;
            }
            Ordering::Equal => {
                lexical_vec.push(std::mem::take(&mut dirs[di]));
                ei += 1;
                di += 1;
            }
        }
    }
    while ei < entries.len() {
        lexical_vec.push(entries[ei].clone());
        ei += 1;
    }
    while di < dirs.len() {
        lexical_vec.push(std::mem::take(&mut dirs[di]));
        di += 1;
    }

    #[cfg(target_os = "macos")]
    let inspected: Vec<InspectedValidationEntry> = if lexical_vec.is_empty() {
        Vec::new()
    } else if !pre_statted.is_empty() {
        pre_statted.sort_unstable_by(|a, b| cmp_normal_relative_paths(&a.0, &b.0));
        pre_statted.dedup_by(|a, b| a.0 == b.0);
        let mut slots: Vec<Option<InspectedValidationEntry>> =
            (0..lexical_vec.len()).map(|_| None).collect();
        let mut missing: Vec<(usize, PathBuf)> = Vec::new();
        let mut pre_idx = 0usize;
        for (idx, relative) in lexical_vec.into_iter().enumerate() {
            while pre_idx < pre_statted.len()
                && cmp_normal_relative_paths(&pre_statted[pre_idx].0, &relative) == Ordering::Less
            {
                pre_idx += 1;
            }
            if pre_idx < pre_statted.len() && pre_statted[pre_idx].0 == relative {
                let st = pre_statted[pre_idx].1;
                let metadata_bytes = if st.is_dir {
                    bulk_object_identity_bytes(&st)
                } else {
                    bulk_metadata_identity_bytes(&st)
                };
                slots[idx] = Some(InspectedValidationEntry {
                    relative,
                    is_link: false,
                    metadata_bytes,
                    link_target: None,
                    summary: collect_entries.then(|| FileMetaSummary::from_bulk(&st)),
                });
                pre_idx += 1;
            } else {
                missing.push((idx, relative));
            }
        }
        if !missing.is_empty() {
            let root_fd = rustix::fs::openat(
                rustix::fs::CWD,
                canonical_root,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|errno| {
                let error = std::io::Error::from_raw_os_error(errno.raw_os_error());
                LpmError::Task(format!(
                    "failed to open task cache validation root {}: {error}",
                    canonical_root.display()
                ))
            })?;
            let filled = if missing.len() >= PARALLEL_STAT_THRESHOLD {
                missing
                    .into_par_iter()
                    .map(|(idx, relative)| {
                        Ok((
                            idx,
                            inspect_validation_entry_at(
                                &root_fd,
                                canonical_root,
                                relative,
                                collect_entries,
                            )?,
                        ))
                    })
                    .collect::<Result<Vec<_>, LpmError>>()?
            } else {
                missing
                    .into_iter()
                    .map(|(idx, relative)| {
                        Ok((
                            idx,
                            inspect_validation_entry_at(
                                &root_fd,
                                canonical_root,
                                relative,
                                collect_entries,
                            )?,
                        ))
                    })
                    .collect::<Result<Vec<_>, LpmError>>()?
            };
            for (idx, item) in filled {
                slots[idx] = Some(item);
            }
        }
        slots
            .into_iter()
            .map(|item| item.expect("all validation slots populated"))
            .collect()
    } else {
        let root_fd = rustix::fs::openat(
            rustix::fs::CWD,
            canonical_root,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|errno| {
            let error = std::io::Error::from_raw_os_error(errno.raw_os_error());
            LpmError::Task(format!(
                "failed to open task cache validation root {}: {error}",
                canonical_root.display()
            ))
        })?;
        if lexical_vec.len() >= PARALLEL_STAT_THRESHOLD {
            lexical_vec
                .into_par_iter()
                .map(|relative| {
                    inspect_validation_entry_at(&root_fd, canonical_root, relative, collect_entries)
                })
                .collect::<Result<Vec<_>, LpmError>>()?
        } else {
            lexical_vec
                .into_iter()
                .map(|relative| {
                    inspect_validation_entry_at(&root_fd, canonical_root, relative, collect_entries)
                })
                .collect::<Result<Vec<_>, LpmError>>()?
        }
    };
    #[cfg(target_os = "linux")]
    let inspected: Vec<InspectedValidationEntry> = if lexical_vec.is_empty() {
        Vec::new()
    } else {
        let root_fd = rustix::fs::openat(
            rustix::fs::CWD,
            canonical_root,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|errno| {
            let error = std::io::Error::from_raw_os_error(errno.raw_os_error());
            LpmError::Task(format!(
                "failed to open task cache validation root {}: {error}",
                canonical_root.display()
            ))
        })?;
        if lexical_vec.len() >= PARALLEL_STAT_THRESHOLD {
            lexical_vec
                .into_par_iter()
                .map(|relative| {
                    inspect_validation_entry_at(&root_fd, canonical_root, relative, collect_entries)
                })
                .collect::<Result<Vec<_>, LpmError>>()?
        } else {
            lexical_vec
                .into_iter()
                .map(|relative| {
                    inspect_validation_entry_at(&root_fd, canonical_root, relative, collect_entries)
                })
                .collect::<Result<Vec<_>, LpmError>>()?
        }
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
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

    let may_change_unseen =
        collect_entries && any_saved_in_a_whole_second(&inspected, std::time::SystemTime::now());

    let mut linked_components = std::collections::HashSet::new();
    for item in &inspected {
        let key = os_str_bytes_ref(item.relative.as_os_str());
        if let Some(target_bytes) = item.link_target.as_deref() {
            hash_record(
                &mut hasher,
                21,
                &[&key, item.metadata_bytes.as_slice(), target_bytes],
            );
            linked_components.insert(item.relative.clone());
        } else {
            hash_record(&mut hasher, 21, &[&key, item.metadata_bytes.as_slice()]);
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
    let mut key_buf = Vec::with_capacity(128);

    for relative in entries {
        let mut matched_inspected = None;
        while let Some(item) = current_inspected.take() {
            match cmp_normal_relative_paths(&item.relative, &relative) {
                Ordering::Less => {
                    current_inspected = inspected_iter.next();
                }
                Ordering::Equal => {
                    matched_inspected = Some(item);
                    current_inspected = inspected_iter.next();
                    break;
                }
                Ordering::Greater => {
                    current_inspected = Some(item);
                    break;
                }
            }
        }

        let crosses_link = crosses_linked_component(&relative, &linked_components);
        let rel_bytes = os_str_bytes_ref(relative.as_os_str());
        if !crosses_link {
            key_buf.clear();
            key_buf.extend_from_slice(&rel_bytes);
            key_buf.push(0);
            key_buf.extend_from_slice(&rel_bytes);

            #[cfg(unix)]
            let reused_bytes = matched_inspected
                .as_ref()
                .filter(|item| !item.is_link)
                .map(|item| item.metadata_bytes.as_slice());
            #[cfg(not(unix))]
            let reused_bytes: Option<&[u8]> = None;

            if let Some(metadata_bytes) = reused_bytes {
                hash_record(&mut hasher, 21, &[&key_buf, metadata_bytes]);
            } else {
                let path = canonical_root.join(&relative);
                hash_validation_path(&mut hasher, &key_buf, &path, true)?;
            }
        } else {
            let path = canonical_root.join(&relative);
            let resolved = canonicalize_input(&path).map_err(|error| {
                LpmError::Task(format!(
                    "failed to resolve task cache validation path {}: {error}",
                    path.display()
                ))
            })?;
            let resolved_relative = resolved.strip_prefix(canonical_root).map_err(|_| {
                LpmError::Task(format!(
                    "task cache validation path resolves outside project: {}",
                    path.display()
                ))
            })?;
            key_buf.clear();
            key_buf.extend_from_slice(&rel_bytes);
            key_buf.push(0);
            key_buf.extend_from_slice(&os_str_bytes_ref(resolved_relative.as_os_str()));
            hash_validation_path(&mut hasher, &key_buf, &resolved, true)?;
        }

        if collect_entries {
            let (unlinked_summary, unlinked_identity) = if !crosses_link {
                match matched_inspected.filter(|item| !item.is_link) {
                    Some(item) => (item.summary, Some(item.metadata_bytes)),
                    None => (None, None),
                }
            } else {
                (None, None)
            };
            captured.push(CapturedInputEntry {
                relative,
                unlinked_summary,
                unlinked_identity,
            });
        }
    }
    let has_private_dotenv_files = if collect_entries && !dotenv.is_empty() {
        package_dotenv_private.unwrap_or_else(|| {
            crate::package_files::has_private_dotenv_files(canonical_root, &dotenv)
        })
    } else {
        false
    };
    Ok((
        hasher.finalize().into(),
        CapturedInputs {
            entries: captured,
            links,
            behind_links,
            has_private_dotenv_files,
            may_change_unseen,
            dotenv,
            local_dep_entries,
            unmatched_input_globs,
        },
    ))
}

/// Where a filesystem keeps whole seconds only, a second save within one looks
/// like the first.
fn any_saved_in_a_whole_second(
    entries: &[InspectedValidationEntry],
    now: std::time::SystemTime,
) -> bool {
    #[cfg(unix)]
    {
        let now = now
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |now| i64::try_from(now.as_secs()).unwrap_or(i64::MAX));
        entries.iter().any(|entry| {
            let number_at = |at: usize| {
                let bytes = entry.metadata_bytes.as_slice().get(at..at + 8)?;
                Some(i64::from_le_bytes(bytes.try_into().ok()?))
            };
            number_at(MODIFIED_NANOS_AT) == Some(0)
                && number_at(MODIFIED_SECONDS_AT)
                    .is_some_and(|modified| modified.saturating_add(2) >= now)
        })
    }
    #[cfg(not(unix))]
    {
        let _ = (entries, now);
        false
    }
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
    hash_validation_metadata(hasher, key, path, follow, &metadata)
}

fn hash_validation_metadata(
    hasher: &mut Sha256,
    key: &[u8],
    path: &Path,
    follow: bool,
    metadata: &std::fs::Metadata,
) -> Result<bool, LpmError> {
    let is_link = lpm_common::is_symlink_or_junction(metadata);
    let metadata_bytes =
        validation_metadata_identity_bytes(path, follow, metadata, metadata.is_dir() && !is_link);
    if is_link {
        let target = std::fs::read_link(path).map_err(|error| {
            LpmError::Task(format!(
                "failed to read task cache validation link {}: {error}",
                path.display()
            ))
        })?;
        let target_bytes = os_str_bytes_ref(target.as_os_str());
        hash_record(hasher, 21, &[key, metadata_bytes.as_slice(), &target_bytes]);
    } else {
        hash_record(hasher, 21, &[key, metadata_bytes.as_slice()]);
    }
    Ok(is_link)
}

#[cfg(unix)]
fn metadata_object_identity_bytes(metadata: &std::fs::Metadata) -> MetadataIdentityBytes {
    use std::os::unix::fs::MetadataExt as _;

    let mut buf = [0u8; 80];
    buf[0..8].copy_from_slice(&metadata.dev().to_le_bytes());
    buf[8..16].copy_from_slice(&metadata.ino().to_le_bytes());
    buf[16..24].copy_from_slice(&(metadata.mode() as u64).to_le_bytes());
    MetadataIdentityBytes::from_inline(buf, 24)
}

#[cfg(windows)]
fn metadata_object_identity_bytes(metadata: &std::fs::Metadata) -> MetadataIdentityBytes {
    use std::os::windows::fs::MetadataExt as _;

    let mut buf = [0u8; 80];
    buf[0..8].copy_from_slice(&(metadata.file_attributes() as u64).to_le_bytes());
    buf[8..16].copy_from_slice(&metadata.creation_time().to_le_bytes());
    MetadataIdentityBytes::from_inline(buf, 16)
}

#[cfg(not(any(unix, windows)))]
fn metadata_object_identity_bytes(metadata: &std::fs::Metadata) -> MetadataIdentityBytes {
    MetadataIdentityBytes::Heap(format!("{:?}", metadata.file_type()).into_bytes())
}

#[cfg(unix)]
fn metadata_identity_bytes_from_metadata(metadata: &std::fs::Metadata) -> MetadataIdentityBytes {
    use std::os::unix::fs::MetadataExt as _;

    let mut buf = [0u8; 80];
    buf[0..8].copy_from_slice(&metadata.dev().to_le_bytes());
    buf[8..16].copy_from_slice(&metadata.ino().to_le_bytes());
    buf[16..24].copy_from_slice(&(metadata.mode() as u64).to_le_bytes());
    buf[24..32].copy_from_slice(&metadata.size().to_le_bytes());
    buf[32..40].copy_from_slice(&(metadata.mtime() as u64).to_le_bytes());
    buf[40..48].copy_from_slice(&(metadata.mtime_nsec() as u64).to_le_bytes());
    buf[48..56].copy_from_slice(&(metadata.ctime() as u64).to_le_bytes());
    buf[56..64].copy_from_slice(&(metadata.ctime_nsec() as u64).to_le_bytes());
    MetadataIdentityBytes::from_inline(buf, 64)
}

#[cfg(windows)]
fn metadata_identity_bytes_from_metadata(metadata: &std::fs::Metadata) -> MetadataIdentityBytes {
    use std::os::windows::fs::MetadataExt as _;

    let mut buf = [0u8; 80];
    buf[0..8].copy_from_slice(&(metadata.file_attributes() as u64).to_le_bytes());
    buf[8..16].copy_from_slice(&metadata.creation_time().to_le_bytes());
    buf[16..24].copy_from_slice(&metadata.last_write_time().to_le_bytes());
    buf[24..32].copy_from_slice(&metadata.file_size().to_le_bytes());
    MetadataIdentityBytes::from_inline(buf, 32)
}

#[cfg(not(any(unix, windows)))]
fn metadata_identity_bytes_from_metadata(metadata: &std::fs::Metadata) -> MetadataIdentityBytes {
    MetadataIdentityBytes::Heap(format!("{metadata:?}").into_bytes())
}

fn validation_metadata_identity_bytes(
    path: &Path,
    follow: bool,
    metadata: &std::fs::Metadata,
    object_only: bool,
) -> MetadataIdentityBytes {
    let bytes = if object_only {
        metadata_object_identity_bytes(metadata)
    } else {
        metadata_identity_bytes_from_metadata(metadata)
    };
    #[cfg(windows)]
    let bytes = {
        let mut vec = bytes.to_vec();
        append_windows_file_identity(&mut vec, windows_path_identity(path, follow, !object_only));
        if vec.len() <= 80 {
            let mut buf = [0u8; 80];
            buf[..vec.len()].copy_from_slice(&vec);
            MetadataIdentityBytes::from_inline(buf, vec.len())
        } else {
            MetadataIdentityBytes::Heap(vec)
        }
    };
    #[cfg(not(windows))]
    let _ = (path, follow);
    bytes
}

pub(crate) fn archive_metadata_identity_bytes(
    file: &std::fs::File,
    metadata: &std::fs::Metadata,
) -> Vec<u8> {
    archive_metadata_identity_bytes_with_usn(file, metadata)
        .0
        .to_vec()
}

fn archive_metadata_identity_bytes_with_usn(
    file: &std::fs::File,
    metadata: &std::fs::Metadata,
) -> (MetadataIdentityBytes, bool) {
    let bytes = metadata_identity_bytes_from_metadata(metadata);
    #[cfg(windows)]
    let (bytes, has_usn) = {
        let mut vec = bytes.to_vec();
        let identity = windows_handle_identity(file, true);
        let has_usn = identity.and_then(|id| id.usn).is_some_and(|usn| usn > 0);
        append_windows_file_identity(&mut vec, identity);
        let packed = if vec.len() <= 80 {
            let mut buf = [0u8; 80];
            buf[..vec.len()].copy_from_slice(&vec);
            MetadataIdentityBytes::from_inline(buf, vec.len())
        } else {
            MetadataIdentityBytes::Heap(vec)
        };
        (packed, has_usn)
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
    let (validation, captured) =
        capture_cache_input_validation_with_entries(project_dir, &globs.into(), &[])?;
    let mut read_buf = Vec::new();
    let mut hash_cache = crate::hash_cache::InputHashCache::load_for_project(&validation.root);
    let files = collect_input_files_from_captured(
        &validation.root,
        captured.entries,
        &mut hash_cache,
        &mut read_buf,
    )?
    .ok_or_else(|| LpmError::Task("task cache input vanished while hashing".into()))?;
    hash_cache.save_if_dirty();
    Ok(files
        .into_iter()
        .map(|(path, hex)| (path, String::from_utf8(hex.to_vec()).expect("valid hex")))
        .collect())
}

struct InputHashCandidate {
    relative: PathBuf,
    /// `None` when the entry is unlinked, meaning it resolves to `relative`.
    resolved_relative: Option<PathBuf>,
    summary: FileMetaSummary,
    unlinked: bool,
    precomputed_identity: Option<MetadataIdentityBytes>,
}

fn input_cache_identity_bytes(entry: &Path) -> Result<MetadataIdentityBytes, LpmError> {
    let metadata = std::fs::symlink_metadata(entry).map_err(|error| {
        LpmError::Task(format!(
            "failed to inspect task cache input {}: {error}",
            entry.display()
        ))
    })?;
    Ok(validation_metadata_identity_bytes(
        entry, false, &metadata, false,
    ))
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

fn maybe_build_cache_update(
    file: &std::fs::File,
    pre_open_metadata: &std::fs::Metadata,
    read_started: std::time::SystemTime,
    rel_bytes: Vec<u8>,
    pre_identity: Vec<u8>,
    digest: [u8; 32],
) -> Option<CacheUpdateEntry> {
    // On Unix `ctime` only moves forward, so a file unsettled at open time
    // cannot be settled after reading; skip the extra `fstat`.
    #[cfg(unix)]
    if !crate::hash_cache::is_settled_unix(pre_open_metadata, read_started) {
        return None;
    }
    #[cfg(not(unix))]
    let _ = pre_open_metadata;

    let post_metadata = file.metadata().ok()?;
    let (post_id, has_usn) = archive_metadata_identity_bytes_with_usn(file, &post_metadata);
    if post_id.as_slice() == pre_identity.as_slice()
        && open_file_is_settled_for_persistent_cache(file, &post_metadata, has_usn, read_started)
    {
        Some((rel_bytes, pre_identity, digest))
    } else {
        None
    }
}

type CacheLookupKey = (Vec<u8>, Vec<u8>);
type CacheUpdateEntry = (Vec<u8>, Vec<u8>, [u8; 32]);
type HashedCandidateResult = (PathBuf, [u8; 64], Option<CacheUpdateEntry>);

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
    already_sorted: bool,
    hash_cache: &mut crate::hash_cache::InputHashCache,
    read_buf: &mut Vec<u8>,
) -> Result<Option<HashedInputList>, LpmError> {
    if candidates.is_empty() {
        return Ok(Some(Vec::new()));
    }

    let cache_enabled = hash_cache.is_enabled();
    let mut files = Vec::with_capacity(candidates.len());
    let mut misses: Vec<(InputHashCandidate, Option<CacheLookupKey>)> = Vec::new();
    let mut total_miss_bytes: u64 = 0;

    for mut candidate in candidates {
        if cache_enabled && candidate.unlinked && !may_hold_secrets(&candidate.relative) {
            let rel_bytes = os_str_bytes_ref(candidate.relative.as_os_str());
            let identity = match candidate.precomputed_identity.take() {
                Some(identity) => identity,
                None => {
                    let entry = canonical_project.join(&candidate.relative);
                    input_cache_identity_bytes(&entry)?
                }
            };
            if let Some(sha256) = hash_cache.lookup(&rel_bytes, identity.as_slice()) {
                let content_hex = encode_sha256_hex(&sha256);
                let identity_hex =
                    hash_unlinked_input_identity_summary(candidate.summary, &content_hex);
                files.push((candidate.relative, identity_hex));
                continue;
            }
            total_miss_bytes = total_miss_bytes.saturating_add(candidate.summary.len);
            let cache_key = (rel_bytes.into_owned(), identity.to_vec());
            misses.push((candidate, Some(cache_key)));
        } else {
            total_miss_bytes = total_miss_bytes.saturating_add(candidate.summary.len);
            misses.push((candidate, None));
        }
    }

    let had_misses = !misses.is_empty();
    if had_misses {
        let project = ProjectInputRoot::open(canonical_project)?;
        let hash_one = |directories: &mut InputDirectories,
                        buf: &mut Vec<u8>,
                        candidate: InputHashCandidate,
                        cache_key: Option<CacheLookupKey>|
         -> Result<Option<HashedCandidateResult>, LpmError> {
            let read_started = std::time::SystemTime::now();
            let open_rel = candidate
                .resolved_relative
                .as_deref()
                .unwrap_or(candidate.relative.as_path());
            let (mut file, file_metadata) =
                match directories.open_file_or_vanished(&project, open_rel)? {
                    OpenInputOutcome::Opened(file, metadata) => (file, metadata),
                    OpenInputOutcome::Vanished => return Ok(None),
                };
            let digest =
                file_content_sha256_with_metadata(&mut file, &file_metadata, read_started, buf)
                    .map_err(|error| {
                        LpmError::Task(format!(
                            "failed to hash task cache input {}: {error}",
                            canonical_project.join(&candidate.relative).display()
                        ))
                    })?;
            let cache_update = if let Some((rel_bytes, pre_identity)) = cache_key {
                maybe_build_cache_update(
                    &file,
                    &file_metadata,
                    read_started,
                    rel_bytes,
                    pre_identity,
                    digest,
                )
            } else {
                None
            };
            let content_hex = encode_sha256_hex(&digest);
            let identity_hex = if candidate.unlinked {
                hash_unlinked_input_identity_summary(candidate.summary, &content_hex)
            } else {
                hash_input_path_identity_summary(
                    canonical_project,
                    &candidate.relative,
                    candidate.summary,
                    &content_hex,
                )?
            };
            Ok(Some((candidate.relative, identity_hex, cache_update)))
        };

        let use_parallel = misses.len() >= PARALLEL_HASH_THRESHOLD
            || (misses.len() >= 2 && total_miss_bytes >= PARALLEL_HASH_BYTES_THRESHOLD);
        let hashed: Vec<Option<HashedCandidateResult>> = if use_parallel {
            lpm_common::file_pool::map_files(
                misses,
                |(candidate, _)| candidate.summary.len,
                || (InputDirectories::default(), Vec::new()),
                |(directories, buf), (candidate, cache_key)| {
                    hash_one(directories, buf, candidate, cache_key)
                },
            )?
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
            let Some((relative, identity_hex, cache_update)) = item else {
                return Ok(None);
            };
            if let Some((rel_bytes, identity, digest)) = cache_update {
                hash_cache.insert_settled(rel_bytes, identity, digest);
            }
            files.push((relative, identity_hex));
        }
    }

    if !already_sorted || (had_misses && files.len() > 1) {
        files.sort_unstable_by(|a, b| cmp_normal_relative_paths(&a.0, &b.0));
    }
    Ok(Some(files))
}

fn collect_input_files_from_captured(
    canonical_project: &Path,
    captured: Vec<CapturedInputEntry>,
    hash_cache: &mut crate::hash_cache::InputHashCache,
    read_buf: &mut Vec<u8>,
) -> Result<Option<HashedInputList>, LpmError> {
    let mut candidates = Vec::with_capacity(captured.len());
    for item in captured {
        if let Some(summary) = item.unlinked_summary {
            if !summary.is_file {
                continue;
            }
            candidates.push(InputHashCandidate {
                relative: item.relative,
                resolved_relative: None,
                summary,
                unlinked: true,
                precomputed_identity: item.unlinked_identity,
            });
            continue;
        }
        let entry = canonical_project.join(&item.relative);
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
        if !resolved.starts_with(canonical_project) {
            return Err(LpmError::Task(format!(
                "task cache input resolves outside project: {}",
                entry.display()
            )));
        }
        let summary = FileMetaSummary::from_metadata(&metadata);
        if !summary.is_file {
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
            relative: item.relative,
            resolved_relative: Some(resolved_relative),
            summary,
            unlinked: false,
            precomputed_identity: None,
        });
    }
    hash_input_candidates(canonical_project, candidates, true, hash_cache, read_buf)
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
                    let resolved_relative = if unlinked {
                        None
                    } else {
                        Some(
                            resolved
                                .strip_prefix(&canonical_project)
                                .map_err(|_| {
                                    LpmError::Task(format!(
                                        "task cache input resolves outside project: {}",
                                        entry.display()
                                    ))
                                })?
                                .to_path_buf(),
                        )
                    };
                    candidates.push(InputHashCandidate {
                        relative,
                        resolved_relative,
                        summary: FileMetaSummary::from_metadata(&metadata),
                        unlinked,
                        precomputed_identity: None,
                    });
                }
                Ok(())
            })?;
        }
    }

    let mut hash_cache = crate::hash_cache::InputHashCache::load_for_project(&canonical_project);
    let files = hash_input_candidates(
        &canonical_project,
        candidates,
        false,
        &mut hash_cache,
        read_buf,
    )?
    .ok_or_else(|| LpmError::Task("task cache input vanished while hashing".into()))?;
    hash_cache.save_if_dirty();
    Ok(files
        .into_iter()
        .map(|(path, hex)| (path, String::from_utf8(hex.to_vec()).expect("valid hex")))
        .collect())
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

#[cfg(any(target_os = "macos", target_os = "linux"))]
struct ProjectInputRoot(rustix::fd::OwnedFd);

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl ProjectInputRoot {
    fn open(canonical_project: &Path) -> Result<Self, LpmError> {
        let fd = rustix::fs::openat(
            rustix::fs::CWD,
            canonical_project,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|errno| std::io::Error::from_raw_os_error(errno.raw_os_error()))?;
        Ok(Self(fd))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
struct ProjectInputRoot(Dir);

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
impl ProjectInputRoot {
    fn open(canonical_project: &Path) -> Result<Self, LpmError> {
        Ok(Self(Dir::open_ambient_dir(
            canonical_project,
            cap_std::ambient_authority(),
        )?))
    }
}

/// Opens task inputs without following links, keeping the ancestor directory
/// chain open across inputs that share a directory prefix.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Default)]
struct InputDirectories {
    stack: Vec<(OsString, rustix::fd::OwnedFd)>,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl InputDirectories {
    fn open_file_or_vanished(
        &mut self,
        project: &ProjectInputRoot,
        relative: &Path,
    ) -> Result<OpenInputOutcome, LpmError> {
        use rustix::fd::AsFd as _;
        use rustix::fs::{Mode, OFlags, openat};
        use rustix::io::Errno;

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
        let mut common = 0usize;
        for (idx, component) in parent_path.components().enumerate() {
            let Component::Normal(part) = component else {
                return Err(invalid_path());
            };
            if idx < self.stack.len() && self.stack[idx].0.as_os_str() == part {
                common = idx + 1;
            } else {
                break;
            }
        }
        self.stack.truncate(common);
        for component in parent_path.components().skip(common) {
            let Component::Normal(part) = component else {
                return Err(invalid_path());
            };
            let parent_fd = self
                .stack
                .last()
                .map_or_else(|| project.0.as_fd(), |(_, fd)| fd.as_fd());
            let dir_fd = match openat(
                parent_fd,
                part,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => return Ok(OpenInputOutcome::Vanished),
                Err(errno) => {
                    let error = std::io::Error::from_raw_os_error(errno.raw_os_error());
                    return Err(LpmError::Task(format!(
                        "task cache input parent is unsafe at {}: {error}",
                        relative.display()
                    )));
                }
            };
            self.stack.push((part.to_os_string(), dir_fd));
        }

        let parent_fd = self
            .stack
            .last()
            .map_or_else(|| project.0.as_fd(), |(_, fd)| fd.as_fd());
        let file_fd = match openat(
            parent_fd,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(OpenInputOutcome::Vanished),
            Err(errno) => {
                let error = std::io::Error::from_raw_os_error(errno.raw_os_error());
                return Err(LpmError::Task(format!(
                    "failed to open task cache input {} without following links: {error}",
                    relative.display()
                )));
            }
        };
        let file = std::fs::File::from(file_fd);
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

/// Opens task inputs without following links, reusing the parent directory
/// of the last input while inputs come from the same directory, which is
/// how the glob walk yields them.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
#[derive(Default)]
struct InputDirectories {
    last_parent: Option<(PathBuf, Dir)>,
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
impl InputDirectories {
    fn open_file_or_vanished(
        &mut self,
        project: &ProjectInputRoot,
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
            let mut parent = project.0.try_clone()?;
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

#[inline]
fn encode_sha256_hex(digest: &[u8; 32]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (idx, &byte) in digest.iter().enumerate() {
        out[idx * 2] = HEX[(byte >> 4) as usize];
        out[idx * 2 + 1] = HEX[(byte & 0x0f) as usize];
    }
    out
}

fn hash_unlinked_input_identity_summary(
    summary: FileMetaSummary,
    content_hash_hex: &[u8; 64],
) -> [u8; 64] {
    let mut hasher = Sha256::new();
    hash_record(&mut hasher, 0, &[b"task-input-v3"]);
    let semantic_metadata = summary.semantic_metadata_bytes();
    hash_record(&mut hasher, 2, &[&semantic_metadata, content_hash_hex]);
    let digest: [u8; 32] = hasher.finalize().into();
    encode_sha256_hex(&digest)
}

/// [`hash_input_path_identity_bytes`] for a path none of whose components is a
/// link: no component record applies.
fn hash_unlinked_input_identity_bytes(
    resolved_metadata: &std::fs::Metadata,
    content_hash_hex: &[u8; 64],
) -> [u8; 64] {
    hash_unlinked_input_identity_summary(
        FileMetaSummary::from_metadata(resolved_metadata),
        content_hash_hex,
    )
}

fn hash_input_path_identity_summary(
    project_dir: &Path,
    relative: &Path,
    summary: FileMetaSummary,
    content_hash_hex: &[u8; 64],
) -> Result<[u8; 64], LpmError> {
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
            let component_bytes = os_str_bytes_ref(relative_component.as_os_str());
            let target_bytes = os_str_bytes_ref(target.as_os_str());
            hash_record(&mut hasher, 1, &[&component_bytes, &target_bytes]);
        }
    }
    let semantic_metadata = summary.semantic_metadata_bytes();
    hash_record(&mut hasher, 2, &[&semantic_metadata, content_hash_hex]);
    let digest: [u8; 32] = hasher.finalize().into();
    Ok(encode_sha256_hex(&digest))
}

#[cfg(test)]
fn hash_input_path_identity_bytes(
    project_dir: &Path,
    relative: &Path,
    resolved_metadata: &std::fs::Metadata,
    content_hash_hex: &[u8; 64],
) -> Result<[u8; 64], LpmError> {
    hash_input_path_identity_summary(
        project_dir,
        relative,
        FileMetaSummary::from_metadata(resolved_metadata),
        content_hash_hex,
    )
}

fn encode_relative_path_into(path: &Path, encoded: &mut Vec<u8>) -> Result<(), LpmError> {
    encoded.clear();
    for component in path.components() {
        let Component::Normal(name) = component else {
            return Err(LpmError::Task(format!(
                "invalid task cache input path: {}",
                path.display()
            )));
        };
        if let Some(text) = name.to_str() {
            let bytes = text.as_bytes();
            encoded.push(0u8);
            encoded.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            encoded.extend_from_slice(bytes);
        } else {
            let bytes = os_str_bytes_ref(name);
            encoded.push(1u8);
            encoded.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            encoded.extend_from_slice(&bytes);
        }
    }
    Ok(())
}

#[cfg(unix)]
#[inline]
fn os_str_bytes_ref(value: &OsStr) -> Cow<'_, [u8]> {
    use std::os::unix::ffi::OsStrExt as _;
    Cow::Borrowed(value.as_bytes())
}

#[cfg(not(unix))]
#[inline]
fn os_str_bytes_ref(value: &OsStr) -> Cow<'_, [u8]> {
    Cow::Owned(os_str_bytes(value))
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

const HASH_READ_BUF_SIZE: usize = 128 * 1024;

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

fn file_content_sha256_with_metadata(
    file: &mut std::fs::File,
    metadata: &std::fs::Metadata,
    read_started: std::time::SystemTime,
    buf: &mut Vec<u8>,
) -> std::io::Result<[u8; 32]> {
    let size_hint = metadata.len();
    #[cfg(unix)]
    {
        // Unsettled files are never memoized, so stream straight to SHA-256
        // without locking a memo shard or running a post-read `fstat`.
        if !crate::hash_cache::is_settled_unix(metadata, read_started) {
            return sha256_bytes_reader_with_buf_hint(file, buf, size_hint);
        }
        let hex = content_memo::hash_with_metadata(file, metadata, read_started, buf)?;
        let mut digest = [0u8; 32];
        if hex::decode_to_slice(&hex, &mut digest).is_ok() {
            return Ok(digest);
        }
        sha256_bytes_reader_with_buf_hint(file, buf, size_hint)
    }
    #[cfg(not(unix))]
    {
        let _ = read_started;
        sha256_bytes_reader_with_buf_hint(file, buf, size_hint)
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
        if !identity.settled_at(now) {
            return super::sha256_hex_reader_with_buf(file, buf);
        }
        let shard = shard_for(identity);
        if let Some(hash) = shard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&identity)
        {
            return Ok(hash.clone());
        }
        let hash = super::sha256_hex_reader_with_buf(file, buf)?;
        if ContentIdentity::of(&file.metadata()?) == identity {
            let mut memo = shard.lock().unwrap_or_else(PoisonError::into_inner);
            if memo.len() >= MAX_ENTRIES_PER_SHARD {
                memo.clear();
            }
            memo.insert(identity, hash.clone());
        }
        Ok(hash)
    }
}

/// Compute raw SHA-256 digest of a file using streaming reads into a lazily-allocated `buf`.
fn sha256_bytes_reader_with_buf_hint(
    reader: &mut impl std::io::Read,
    buf: &mut Vec<u8>,
    size_hint: u64,
) -> std::io::Result<[u8; 32]> {
    let target = usize::try_from(size_hint)
        .unwrap_or(HASH_READ_BUF_SIZE)
        .clamp(8 * 1024, HASH_READ_BUF_SIZE);
    if buf.len() < target {
        buf.resize(target, 0);
    }
    let slice = &mut buf[..target];
    let mut hasher = Sha256::new();
    loop {
        let n = reader.read(slice)?;
        if n == 0 {
            break;
        }
        hasher.update(&slice[..n]);
    }
    Ok(hasher.finalize().into())
}

/// Compute SHA-256 hex string of a file using streaming reads into a lazily-allocated `buf`.
fn sha256_hex_reader_with_buf(
    reader: &mut impl std::io::Read,
    buf: &mut Vec<u8>,
) -> std::io::Result<String> {
    Ok(hex::encode(sha256_bytes_reader_with_buf_hint(
        reader,
        buf,
        HASH_READ_BUF_SIZE as u64,
    )?))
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

    fn globs(patterns: &[&str]) -> TaskInputs {
        TaskInputs {
            globs: patterns.iter().map(|pattern| (*pattern).into()).collect(),
            ..TaskInputs::default()
        }
    }

    fn package_key(project_dir: &Path, dotenv_digest: DotenvDigest<'_>) -> CacheKeySnapshot {
        let inputs = TaskInputs {
            globs: Vec::new(),
            package_files_except: Some(Vec::new()),
            include_gitignored_package_files: false,
            dotenv_files: true,
            env_files: Vec::new(),
        };
        compute_cache_key_snapshot_with_workspace_contract(
            project_dir,
            None,
            &[],
            "",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            "{}",
            dotenv_digest,
        )
        .unwrap()
    }

    #[test]
    fn an_input_written_again_with_its_contents_counts_as_changed() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("in.txt");
        std::fs::write(&file, "first").unwrap();
        let captured = package_key(directory.path(), &plain_dotenv_digest);
        assert!(captured.validation.is_unchanged().unwrap());

        std::fs::write(&file, "temporary").unwrap();
        std::fs::write(&file, "first").unwrap();

        assert!(!captured.validation.is_unchanged().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_a_file_outside_the_package_is_keyed_by_its_target_and_permissions() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let directory = tempfile::tempdir().unwrap();
        let app = directory.path().join("app");
        std::fs::create_dir(&app).unwrap();
        for name in ["one", "two"] {
            std::fs::write(directory.path().join(name), "same").unwrap();
        }
        let key = || package_key(&app, &plain_dotenv_digest).key;
        symlink("../one", app.join("target")).unwrap();
        let first = key();

        std::fs::set_permissions(
            directory.path().join("one"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let executable = key();
        std::fs::remove_file(app.join("target")).unwrap();
        symlink("../two", app.join("target")).unwrap();
        let retargeted = key();

        assert_ne!(first, executable);
        assert_ne!(first, retargeted);
    }

    #[test]
    fn dotenv_files_reach_a_key_only_through_their_digest() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join(".env.production");
        std::fs::write(&file, "KEY=one").unwrap();
        let hidden = |_: DotenvListing<'_>| Ok("hidden".to_string());

        let plain = package_key(directory.path(), &plain_dotenv_digest);
        let keyed = package_key(directory.path(), &hidden).key;
        std::fs::write(&file, "KEY=two").unwrap();

        assert!(plain.has_private_dotenv_files);
        assert_ne!(
            package_key(directory.path(), &plain_dotenv_digest).key,
            plain.key
        );
        assert_eq!(package_key(directory.path(), &hidden).key, keyed);
        assert!(!plain.validation.is_unchanged().unwrap());
    }

    fn collect_input_files(project_dir: &Path, globs: &[String]) -> Vec<(PathBuf, String)> {
        super::collect_input_files(project_dir, globs).unwrap()
    }

    /// What an empty project's key is. It moves with what a key hashes, and
    /// with [`KEY_VERSION`], which moves whenever an entry an earlier version
    /// stored can't stand for one this version stores: as an entry whose
    /// inputs left out files that have changed since.
    #[test]
    fn an_entry_stored_by_an_earlier_key_version_is_never_found() {
        let dir = tempfile::tempdir().unwrap();
        let key = compute_cache_key(dir.path(), "build", &[], &[], &[], &HashMap::new(), "{}");
        assert_eq!(
            key,
            "8f649f5569da17693e8f3d6e89ea16db2284cfb961ec38e7a4607d9a1428803f"
        );
        // The keys earlier cache versions (v13, v12, v11, v10, v9) computed for the same empty project.
        assert_ne!(
            key,
            "c8af99746430efb3c9da3960aa80b418644688f03647ccbc8200968c8dbc274c"
        );
        assert_ne!(
            key,
            "2ea1b10cbe082f400dd1cc96e9c6610555dc8f9a380cd314c80756598b008df0"
        );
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
            capture_filesystem_validation(project.path(), &[], globs(&["src/**"])).unwrap();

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
            capture_filesystem_validation(project.path(), &[], globs(&["src/**"])).unwrap();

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
        let first = compute_validation_fingerprint(project.path(), &[], &globs(&["src/**"]), false)
            .unwrap();

        fs::write(&input, "second-longer").unwrap();
        let second =
            compute_validation_fingerprint(project.path(), &[], &globs(&["src/**"]), false)
                .unwrap();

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
            let content_bytes: [u8; 64] = content_hash.as_bytes().try_into().unwrap();
            let expected = hash_input_path_identity_bytes(
                &canonical,
                &relative,
                &fs::metadata(&path).unwrap(),
                &content_bytes,
            )
            .unwrap();
            assert_eq!(identity.as_bytes(), &expected, "{}", relative.display());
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
        compute_validation_fingerprint(project.path(), &[], &globs(&["src/**"]), false).unwrap();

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
        let content_bytes: [u8; 64] = content_hash.as_bytes().try_into().unwrap();
        let unlinked = String::from_utf8(
            hash_unlinked_input_identity_bytes(&fs::metadata(&real).unwrap(), &content_bytes)
                .to_vec(),
        )
        .unwrap();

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
            compute_validation_fingerprint(project.path(), &[], &globs(&["alias/**"]), false)
                .unwrap();
        fs::remove_file(project.path().join("alias")).unwrap();
        symlink("second", project.path().join("alias")).unwrap();

        let after =
            compute_validation_fingerprint(project.path(), &[], &globs(&["alias/**"]), false)
                .unwrap();

        assert_ne!(before, after);
    }

    #[cfg(unix)]
    #[test]
    fn input_path_encoding_keeps_distinct_non_utf8_components() {
        use std::os::unix::ffi::OsStringExt as _;

        let first = PathBuf::from(std::ffi::OsString::from_vec(vec![0x80]));
        let second = PathBuf::from(std::ffi::OsString::from_vec(vec![0x81]));

        let mut first_buf = Vec::new();
        let mut second_buf = Vec::new();
        encode_relative_path_into(&first, &mut first_buf).unwrap();
        encode_relative_path_into(&second, &mut second_buf).unwrap();

        assert_ne!(first_buf, second_buf);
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
        let validation = capture_filesystem_validation(
            project.path(),
            CACHE_INPUT_FIXED_NAMES,
            globs(&["src/**"]),
        )
        .unwrap();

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

    #[test]
    fn fast_normal_relative_path_comparator_matches_std_path_cmp() {
        let samples = [
            "a",
            "a/b",
            "a/b-c",
            "a/b/c",
            "a/x",
            "a-b/x",
            "a.b/x",
            "a 1/x",
            "a!b/c",
            "a_b/c",
            "src/f_1.ts",
            "src/f_10.ts",
            "src/f_2.ts",
            "z",
        ];
        for left in samples {
            for right in samples {
                let l = Path::new(left);
                let r = Path::new(right);
                assert_eq!(
                    cmp_normal_relative_paths(l, r),
                    l.cmp(r),
                    "mismatch comparing {left:?} vs {right:?}"
                );
            }
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn statat_identity_bytes_match_std_metadata_identity_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sample.ts");
        fs::write(&file, "export const n = 42;\n").unwrap();
        let subdir = dir.path().join("sub");
        fs::create_dir(&subdir).unwrap();

        let root_fd = rustix::fs::openat(
            rustix::fs::CWD,
            dir.path(),
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        let file_st = rustix::fs::statat(
            &root_fd,
            Path::new("sample.ts"),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )
        .unwrap();
        let file_meta = fs::symlink_metadata(&file).unwrap();
        assert_eq!(
            stat_metadata_identity_bytes(&file_st).as_slice(),
            metadata_identity_bytes_from_metadata(&file_meta).as_slice()
        );

        let dir_st = rustix::fs::statat(
            &root_fd,
            Path::new("sub"),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )
        .unwrap();
        let dir_meta = fs::symlink_metadata(&subdir).unwrap();
        assert_eq!(
            stat_object_identity_bytes(&dir_st).as_slice(),
            metadata_object_identity_bytes(&dir_meta).as_slice()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_getattrlistbulk_matches_std_metadata_identity_bytes() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let canonical = dir.path().canonicalize().unwrap();
        fs::create_dir_all(canonical.join("src")).unwrap();
        fs::write(canonical.join("src/index.ts"), "export const a = 1;\n").unwrap();
        fs::write(canonical.join("src/empty.txt"), "").unwrap();
        let script = canonical.join("src/tool.sh");
        fs::write(&script, "#!/bin/sh\necho hi\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let found = crate::package_files::package_files(&canonical, &[]).unwrap();
        assert!(
            !found.pre_statted.is_empty(),
            "macOS walk should populate pre_statted entries via getattrlistbulk"
        );
        for (rel, bulk) in &found.pre_statted {
            let meta = fs::symlink_metadata(canonical.join(rel)).unwrap();
            if bulk.is_dir {
                assert_eq!(
                    bulk_object_identity_bytes(bulk).as_slice(),
                    metadata_object_identity_bytes(&meta).as_slice(),
                    "dir identity mismatch for {}",
                    rel.display()
                );
            } else {
                assert_eq!(
                    bulk_metadata_identity_bytes(bulk).as_slice(),
                    metadata_identity_bytes_from_metadata(&meta).as_slice(),
                    "file identity mismatch for {}",
                    rel.display()
                );
                let summary = FileMetaSummary::from_bulk(bulk);
                let std_summary = FileMetaSummary::from_metadata(&meta);
                assert_eq!(summary.is_file, std_summary.is_file);
                assert_eq!(summary.len, std_summary.len);
                assert_eq!(summary.exec_bits, std_summary.exec_bits);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_file_saved_on_a_recent_whole_second_may_change_unseen() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let file = root.join("a.txt");
        fs::write(&file, "x").unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let inputs = TaskInputs::from(&["a.txt".to_string()][..]);
        for (seconds, nanos, expected) in [(now, 0, true), (now, 1, false), (now - 60, 0, false)] {
            let modified = std::time::UNIX_EPOCH + std::time::Duration::new(seconds, nanos);
            fs::File::options()
                .write(true)
                .open(&file)
                .unwrap()
                .set_modified(modified)
                .unwrap();

            let (_, captured) =
                capture_cache_input_validation_with_entries(&root, &inputs, &[]).unwrap();

            assert_eq!(captured.may_change_unseen, expected, "{seconds}.{nanos}");
        }

        let before_the_epoch = std::time::UNIX_EPOCH - std::time::Duration::from_secs(1);
        fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(before_the_epoch)
            .unwrap();
        let (_, captured) =
            capture_cache_input_validation_with_entries(&root, &inputs, &[]).unwrap();
        assert!(!captured.may_change_unseen);
    }

    #[cfg(unix)]
    #[test]
    fn settled_files_behind_directory_link_reuse_persisted_hash_cache_and_never_persist_dotenv() {
        use std::os::unix::fs::symlink;

        let root_dir = tempfile::tempdir().unwrap();
        let cache_root = lpm_common::LpmRoot::from_dir(root_dir.path());
        let workspace = tempfile::tempdir().unwrap();
        let outside = workspace.path().join("shared");
        let app = workspace.path().join("app");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(app.join(".git")).unwrap();
        fs::write(app.join("package.json"), r#"{"name":"app"}"#).unwrap();
        fs::write(outside.join("data.txt"), "shared-data").unwrap();
        fs::write(outside.join(".env"), "SECRET=super-secret-value\n").unwrap();
        symlink(&outside, app.join("linked")).unwrap();

        let settled = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
        for path in [
            app.join("package.json"),
            outside.join("data.txt"),
            outside.join(".env"),
        ] {
            let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
            file.set_times(std::fs::FileTimes::new().set_modified(settled))
                .unwrap();
        }
        // On POSIX `set_times` updates `ctime`, so wait past the 2-second guard
        // before testing settled persistence.
        std::thread::sleep(std::time::Duration::from_millis(2200));

        let inputs = TaskInputs {
            globs: Vec::new(),
            package_files_except: Some(vec!["dist/**".into()]),
            include_gitignored_package_files: false,
            dotenv_files: true,
            env_files: Vec::new(),
        };
        crate::hash_cache::with_test_hash_cache_root(&cache_root, || {
            let first = compute_cache_key_snapshot_with_workspace_contract(
                &app,
                None,
                &[],
                "build",
                &[],
                &[],
                &inputs,
                &HashMap::new(),
                r#"{"name":"app"}"#,
                &plain_dotenv_digest,
            )
            .unwrap();
            let _ = crate::hash_cache::take_hash_cache_hits();

            let second = compute_cache_key_snapshot_with_workspace_contract(
                &app,
                None,
                &[],
                "build",
                &[],
                &[],
                &inputs,
                &HashMap::new(),
                r#"{"name":"app"}"#,
                &plain_dotenv_digest,
            )
            .unwrap();
            assert_eq!(first.key, second.key);
            assert!(
                crate::hash_cache::take_hash_cache_hits() >= 2,
                "both package files and settled behind-link files must hit persisted cache"
            );

            // Persisted `.input-hashes` must never contain `.env` entries.
            let cache_dir = cache_root
                .cache_tasks()
                .join(crate::hash_cache::INPUT_HASH_CACHE_DIR_NAME);
            for entry in fs::read_dir(&cache_dir).unwrap() {
                let bytes = fs::read(entry.unwrap().path()).unwrap();
                assert!(
                    !bytes.windows(4).any(|w| w == b".env"),
                    "dotenv path leaked into persisted input hash cache"
                );
            }

            // Mutating either the linked regular file or the linked `.env` invalidates validation & key.
            fs::write(outside.join("data.txt"), "shared-data-v2").unwrap();
            assert!(!second.validation.is_unchanged().unwrap());
            let third = compute_cache_key_snapshot_with_workspace_contract(
                &app,
                None,
                &[],
                "build",
                &[],
                &[],
                &inputs,
                &HashMap::new(),
                r#"{"name":"app"}"#,
                &plain_dotenv_digest,
            )
            .unwrap();
            assert_ne!(second.key, third.key);

            fs::write(outside.join(".env"), "SECRET=rotated\n").unwrap();
            assert!(!third.validation.is_unchanged().unwrap());
        });
    }

    #[test]
    fn deferred_validation_detects_input_mutation_after_key_capture() {
        let project = tempfile::tempdir().unwrap();
        fs::create_dir_all(project.path().join("src")).unwrap();
        fs::write(project.path().join("src/index.ts"), "export const a = 1;").unwrap();
        let inputs = globs(&["src/**"]);
        let snapshot = compute_cache_key_snapshot_with_workspace_contract(
            project.path(),
            None,
            &[],
            "build",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            "{}",
            &plain_dotenv_digest,
        )
        .unwrap();
        assert!(snapshot.validation.is_unchanged().unwrap());

        fs::write(project.path().join("src/index.ts"), "export const a = 22;").unwrap();
        assert!(!snapshot.validation.is_unchanged().unwrap());
    }

    #[test]
    fn bare_folder_name_in_inputs_hashes_descendant_files() {
        let project = tempfile::tempdir().unwrap();
        fs::create_dir_all(project.path().join("src/nested")).unwrap();
        fs::write(project.path().join("src/a.txt"), "one").unwrap();
        fs::write(project.path().join("src/nested/b.txt"), "x").unwrap();

        let key_before = compute_cache_key(
            project.path(),
            "build",
            &[],
            &[],
            &["src".to_string()],
            &HashMap::new(),
            "{}",
        );
        fs::write(project.path().join("src/a.txt"), "two").unwrap();
        let key_after = compute_cache_key(
            project.path(),
            "build",
            &[],
            &[],
            &["src".to_string()],
            &HashMap::new(),
            "{}",
        );
        assert_ne!(
            key_before, key_after,
            "editing src/a.txt must invalidate a task with inputs: [\"src\"]"
        );

        let slash_before = compute_cache_key(
            project.path(),
            "build",
            &[],
            &[],
            &["src/".to_string()],
            &HashMap::new(),
            "{}",
        );
        fs::write(project.path().join("src/nested/b.txt"), "y").unwrap();
        let slash_after = compute_cache_key(
            project.path(),
            "build",
            &[],
            &[],
            &["src/".to_string()],
            &HashMap::new(),
            "{}",
        );
        assert_ne!(
            slash_before, slash_after,
            "editing src/nested/b.txt must invalidate a task with inputs: [\"src/\"]"
        );
    }

    #[test]
    fn shared_root_tsconfig_change_invalidates_workspace_contract_fingerprint() {
        let ws = tempfile::tempdir().unwrap();
        fs::write(
            ws.path().join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        fs::write(
            ws.path().join("tsconfig.base.json"),
            r#"{"compilerOptions":{"strict":false}}"#,
        )
        .unwrap();

        let snap_before = compute_workspace_contract_snapshot(ws.path()).unwrap();
        fs::write(
            ws.path().join("tsconfig.base.json"),
            r#"{"compilerOptions":{"strict":true}}"#,
        )
        .unwrap();
        assert!(
            !snap_before.validation.is_unchanged().unwrap(),
            "editing root tsconfig.base.json must invalidate workspace contract validation"
        );
        let snap_after = compute_workspace_contract_snapshot(ws.path()).unwrap();
        assert_ne!(
            snap_before.fingerprint, snap_after.fingerprint,
            "editing root tsconfig.base.json must change workspace contract fingerprint"
        );
    }

    #[test]
    fn file_dependency_content_change_invalidates_cache_key() {
        let project = tempfile::tempdir().unwrap();
        fs::create_dir_all(project.path().join("node_modules/lib")).unwrap();
        fs::write(
            project.path().join("node_modules/lib/package.json"),
            r#"{"name":"lib","version":"1.0.0","main":"i.js"}"#,
        )
        .unwrap();
        fs::write(
            project.path().join("node_modules/lib/i.js"),
            "module.exports='old'",
        )
        .unwrap();
        let pkg_json = r#"{"name":"p","version":"1.0.0","dependencies":{"lib":"file:../lib"}}"#;
        fs::write(project.path().join("package.json"), pkg_json).unwrap();

        let inputs = TaskInputs {
            globs: vec![],
            package_files_except: Some(vec!["dist/**".to_string()]),
            include_gitignored_package_files: false,
            dotenv_files: true,
            env_files: vec![],
        };
        let snap_before = compute_cache_key_snapshot_with_workspace_contract(
            project.path(),
            None,
            &[],
            "node b.js",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .unwrap();
        fs::write(
            project.path().join("node_modules/lib/i.js"),
            "module.exports='new'",
        )
        .unwrap();
        assert!(
            !snap_before.validation.is_unchanged().unwrap(),
            "editing installed file: dependency must invalidate filesystem validation"
        );
        let snap_after = compute_cache_key_snapshot_with_workspace_contract(
            project.path(),
            None,
            &[],
            "node b.js",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .unwrap();
        assert_ne!(
            snap_before.key, snap_after.key,
            "editing installed file: dependency must change the cache key"
        );
    }

    #[cfg(unix)]
    #[test]
    fn source_only_package_with_external_and_broken_symlinks_captures_identity() {
        let ws = tempfile::tempdir().unwrap();
        let pkg = ws.path().join("packages/lib");
        fs::create_dir_all(pkg.join("src")).unwrap();
        fs::write(ws.path().join("LICENSE"), "MIT v1").unwrap();
        fs::write(
            pkg.join("package.json"),
            r#"{"name":"lib","version":"1.0.0"}"#,
        )
        .unwrap();
        fs::write(pkg.join("src/a.js"), "export const x = 1;").unwrap();
        std::os::unix::fs::symlink("../../LICENSE", pkg.join("LICENSE")).unwrap();
        std::os::unix::fs::symlink("does-not-exist", pkg.join("BROKEN")).unwrap();

        let snap_before = capture_package_source_validation(&pkg, &plain_dotenv_digest)
            .expect("source-only package with external and broken symlinks must remain cacheable");
        fs::write(ws.path().join("LICENSE"), "MIT v2").unwrap();
        assert!(
            !snap_before.validation.is_unchanged().unwrap(),
            "changing file behind external symlink must invalidate source-only package validation"
        );
        let snap_after = capture_package_source_validation(&pkg, &plain_dotenv_digest).unwrap();
        assert_ne!(
            snap_before.key, snap_after.key,
            "changing file behind external symlink must change source-only package identity"
        );
    }

    #[test]
    fn bracketed_directory_input_paths_hash_descendants() {
        let project = tempfile::tempdir().unwrap();
        fs::create_dir_all(project.path().join("src/app/[id]")).unwrap();
        fs::write(
            project.path().join("package.json"),
            r#"{"name":"next-app","version":"1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            project.path().join("src/app/[id]/page.tsx"),
            "export default function Page() { return 1; }\n",
        )
        .unwrap();

        let inputs = TaskInputs {
            globs: vec!["src/app/[id]".to_string()],
            package_files_except: None,
            include_gitignored_package_files: false,
            dotenv_files: false,
            env_files: vec![],
        };
        let snap_before = compute_cache_key_snapshot_with_workspace_contract(
            project.path(),
            None,
            &[],
            "next build",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            r#"{"name":"next-app","version":"1.0.0"}"#,
            &plain_dotenv_digest,
        )
        .unwrap();
        assert!(
            snap_before.unmatched_input_globs.is_empty(),
            "literal bracketed directory must match its descendants without warning: {:?}",
            snap_before.unmatched_input_globs
        );

        fs::write(
            project.path().join("src/app/[id]/page.tsx"),
            "export default function Page() { return 2; }\n",
        )
        .unwrap();
        assert!(!snap_before.validation.is_unchanged().unwrap());
        let snap_after = compute_cache_key_snapshot_with_workspace_contract(
            project.path(),
            None,
            &[],
            "next build",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            r#"{"name":"next-app","version":"1.0.0"}"#,
            &plain_dotenv_digest,
        )
        .unwrap();
        assert_ne!(snap_before.key, snap_after.key);
    }

    #[test]
    fn hoisted_workspace_root_file_dependency_invalidates_member_cache_key() {
        let ws = tempfile::tempdir().unwrap();
        let member = ws.path().join("packages/app");
        fs::create_dir_all(&member).unwrap();
        fs::create_dir_all(ws.path().join("node_modules/@local/util")).unwrap();
        fs::write(
            ws.path().join("node_modules/@local/util/package.json"),
            r#"{"name":"@local/util","version":"1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            ws.path().join("node_modules/@local/util/index.js"),
            "module.exports = 'v1';\n",
        )
        .unwrap();
        let pkg_json = r#"{"name":"app","version":"1.0.0","dependencies":{"@local/util":"file:../../vendor/util"}}"#;
        fs::write(member.join("package.json"), pkg_json).unwrap();

        let inputs = TaskInputs {
            globs: vec![],
            package_files_except: Some(vec!["dist/**".to_string()]),
            include_gitignored_package_files: false,
            dotenv_files: false,
            env_files: vec![],
        };
        let snap_before = compute_cache_key_snapshot_with_workspace_contract(
            &member,
            None,
            &[],
            "node build.js",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .unwrap();

        fs::write(
            ws.path().join("node_modules/@local/util/index.js"),
            "module.exports = 'v2';\n",
        )
        .unwrap();
        assert!(
            !snap_before.validation.is_unchanged().unwrap(),
            "editing workspace-root hoisted file: dependency must invalidate validation"
        );
        let snap_after = compute_cache_key_snapshot_with_workspace_contract(
            &member,
            None,
            &[],
            "node build.js",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .unwrap();
        assert_ne!(snap_before.key, snap_after.key);
    }

    #[test]
    fn npmrc_edit_does_not_invalidate_workspace_cache_contract() {
        let ws = tempfile::tempdir().unwrap();
        fs::write(
            ws.path().join("package.json"),
            r#"{"name":"ws","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        fs::write(
            ws.path().join(".npmrc"),
            "//registry.npmjs.org/:_authToken=token1\n",
        )
        .unwrap();
        let before = capture_workspace_contract_validation(ws.path()).unwrap();
        fs::write(
            ws.path().join(".npmrc"),
            "//registry.npmjs.org/:_authToken=token2\n",
        )
        .unwrap();
        assert!(
            before.is_unchanged().unwrap(),
            "rotating .npmrc auth token must not invalidate workspace cache contract"
        );
        let after = capture_workspace_contract_validation(ws.path()).unwrap();
        assert_eq!(before.fingerprint, after.fingerprint);
    }

    #[cfg(unix)]
    #[test]
    fn retargeting_local_dependency_symlink_invalidates_cache_key_and_validation() {
        let project = tempfile::tempdir().unwrap();
        let dep_root = project.path().join("node_modules/lib");
        fs::create_dir_all(dep_root.join("a")).unwrap();
        fs::create_dir_all(dep_root.join("b")).unwrap();
        fs::write(
            dep_root.join("package.json"),
            r#"{"name":"lib","version":"1.0.0"}"#,
        )
        .unwrap();
        fs::write(dep_root.join("a/val.js"), "module.exports = 'from-a';\n").unwrap();
        fs::write(dep_root.join("b/val.js"), "module.exports = 'from-b';\n").unwrap();
        std::os::unix::fs::symlink("a", dep_root.join("current")).unwrap();

        let pkg_json = r#"{"name":"app","version":"1.0.0","dependencies":{"lib":"file:../lib"}}"#;
        fs::write(project.path().join("package.json"), pkg_json).unwrap();

        let inputs = TaskInputs {
            globs: vec![],
            package_files_except: Some(vec!["dist/**".to_string()]),
            include_gitignored_package_files: false,
            dotenv_files: false,
            env_files: vec![],
        };
        let snap_a = compute_cache_key_snapshot_with_workspace_contract(
            project.path(),
            None,
            &[],
            "node build.js",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .unwrap();

        fs::remove_file(dep_root.join("current")).unwrap();
        std::os::unix::fs::symlink("b", dep_root.join("current")).unwrap();

        assert!(
            !snap_a.validation.is_unchanged().unwrap(),
            "retargeting local dependency symlink from a to b must invalidate filesystem validation"
        );
        let snap_b = compute_cache_key_snapshot_with_workspace_contract(
            project.path(),
            None,
            &[],
            "node build.js",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .unwrap();
        assert_ne!(
            snap_a.key, snap_b.key,
            "retargeting local dependency symlink from a to b must change the cache key"
        );
    }

    #[test]
    fn literal_bracketed_input_globs_hash_matching_files_with_no_unmatched_warnings() {
        let project = tempfile::tempdir().unwrap();
        let pkg_json = r#"{"name":"next-app","version":"1.0.0"}"#;
        fs::write(project.path().join("package.json"), pkg_json).unwrap();
        fs::create_dir_all(project.path().join("app/[id]")).unwrap();
        fs::write(
            project.path().join("app/[id]/page.tsx"),
            "export default function Page() { return 1; }\n",
        )
        .unwrap();

        let inputs = TaskInputs {
            globs: vec!["app/[id]/**".to_string()],
            package_files_except: None,
            include_gitignored_package_files: false,
            dotenv_files: false,
            env_files: vec![],
        };
        let snap1 = compute_cache_key_snapshot_with_workspace_contract(
            project.path(),
            None,
            &[],
            "next build",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .unwrap();
        assert!(
            snap1.unmatched_input_globs.is_empty(),
            "app/[id]/** must match app/[id]/page.tsx without unmatched warning: {:?}",
            snap1.unmatched_input_globs
        );

        fs::write(
            project.path().join("app/[id]/page.tsx"),
            "export default function Page() { return 2; }\n",
        )
        .unwrap();
        assert!(
            !snap1.validation.is_unchanged().unwrap(),
            "editing app/[id]/page.tsx must invalidate filesystem validation"
        );
        let snap2 = compute_cache_key_snapshot_with_workspace_contract(
            project.path(),
            None,
            &[],
            "next build",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .unwrap();
        assert_ne!(
            snap1.key, snap2.key,
            "editing app/[id]/page.tsx must change cache key"
        );
    }

    #[cfg(unix)]
    #[test]
    fn double_symlink_fanout_in_local_dependency_is_bounded_and_completes_quickly() {
        let project = tempfile::tempdir().unwrap();
        let dep_root = project.path().join("node_modules/fanout");
        let depth = 17usize;
        for level in 0..=depth {
            fs::create_dir_all(dep_root.join(format!("d{level}"))).unwrap();
        }
        fs::write(
            dep_root.join("package.json"),
            r#"{"name":"fanout","version":"1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            dep_root.join(format!("d{depth}/leaf.js")),
            "module.exports = 42;\n",
        )
        .unwrap();
        for level in 0..depth {
            let next_target = format!("../d{}", level + 1);
            std::os::unix::fs::symlink(&next_target, dep_root.join(format!("d{level}/left")))
                .unwrap();
            std::os::unix::fs::symlink(&next_target, dep_root.join(format!("d{level}/right")))
                .unwrap();
        }

        let pkg_json =
            r#"{"name":"app","version":"1.0.0","dependencies":{"fanout":"file:../fanout"}}"#;
        fs::write(project.path().join("package.json"), pkg_json).unwrap();

        let inputs = TaskInputs {
            globs: vec![],
            package_files_except: Some(vec!["dist/**".to_string()]),
            include_gitignored_package_files: false,
            dotenv_files: false,
            env_files: vec![],
        };
        let started = std::time::Instant::now();
        let snap = compute_cache_key_snapshot_with_workspace_contract(
            project.path(),
            None,
            &[],
            "node build.js",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .unwrap();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "depth-17 double-symlink fanout must complete boundedly, took {:?}",
            started.elapsed()
        );
        assert!(snap.validation.is_unchanged().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn retargeting_local_dependency_root_symlink_invalidates_cache_key_and_validation() {
        let root = tempfile::tempdir().unwrap();
        let v1 = root.path().join("v1");
        let v2 = root.path().join("v2");
        let project = root.path().join("app");
        fs::create_dir_all(&v1).unwrap();
        fs::create_dir_all(&v2).unwrap();
        fs::create_dir_all(project.join("node_modules")).unwrap();

        for dir in [&v1, &v2] {
            fs::write(
                dir.join("package.json"),
                r#"{"name":"lib","version":"1.0.0"}"#,
            )
            .unwrap();
            fs::write(dir.join("index.js"), "module.exports = __dirname;\n").unwrap();
        }
        std::os::unix::fs::symlink("../../v1", project.join("node_modules/lib")).unwrap();

        let pkg_json = r#"{"name":"app","version":"1.0.0","dependencies":{"lib":"link:../v1"}}"#;
        fs::write(project.join("package.json"), pkg_json).unwrap();

        let inputs = TaskInputs {
            globs: vec![],
            package_files_except: Some(vec!["dist/**".to_string()]),
            include_gitignored_package_files: false,
            dotenv_files: false,
            env_files: vec![],
        };
        let snap_v1 = compute_cache_key_snapshot_with_workspace_contract(
            &project,
            None,
            &[],
            "node build.js",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .unwrap();

        fs::remove_file(project.join("node_modules/lib")).unwrap();
        std::os::unix::fs::symlink("../../v2", project.join("node_modules/lib")).unwrap();

        assert!(
            !snap_v1.validation.is_unchanged().unwrap(),
            "retargeting node_modules/lib symlink from ../v1 to ../v2 must invalidate validation"
        );
        let snap_v2 = compute_cache_key_snapshot_with_workspace_contract(
            &project,
            None,
            &[],
            "node build.js",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .unwrap();
        assert_ne!(
            snap_v1.key, snap_v2.key,
            "retargeting node_modules/lib symlink from ../v1 to ../v2 must change cache key"
        );
    }

    #[cfg(unix)]
    #[test]
    fn identical_lpm_store_file_and_link_dependencies_share_cache_key_across_different_checkouts() {
        let checkout_a = tempfile::tempdir().unwrap();
        let checkout_b = tempfile::tempdir().unwrap();

        let pkg_json = r#"{"name":"app","version":"1.0.0","dependencies":{"lib":"file:../lib","ext":"link:../ext"}}"#;
        let inputs = TaskInputs {
            globs: vec![],
            package_files_except: Some(vec!["dist/**".to_string()]),
            include_gitignored_package_files: false,
            dotenv_files: false,
            env_files: vec![],
        };

        for (root, suffix) in [
            (checkout_a.path(), "aaaa1111bbbb2222"),
            (checkout_b.path(), "cccc3333dddd4444"),
        ] {
            let app = root.join("app");
            let store_pkg = app
                .join("node_modules/.lpm")
                .join(format!("lib@1.0.0+{suffix}"))
                .join("node_modules/lib");
            let ext_pkg = root.join("ext");
            fs::create_dir_all(&store_pkg).unwrap();
            fs::create_dir_all(&ext_pkg).unwrap();
            fs::write(app.join("package.json"), pkg_json).unwrap();
            fs::write(
                store_pkg.join("package.json"),
                r#"{"name":"lib","version":"1.0.0"}"#,
            )
            .unwrap();
            fs::write(store_pkg.join("index.js"), "module.exports = 'same';\n").unwrap();
            fs::write(
                ext_pkg.join("package.json"),
                r#"{"name":"ext","version":"1.0.0"}"#,
            )
            .unwrap();
            fs::write(ext_pkg.join("index.js"), "module.exports = 'ext';\n").unwrap();

            // Store wrapper symlink uses a checkout-specific +<hash> suffix.
            std::os::unix::fs::symlink(
                format!(".lpm/lib@1.0.0+{suffix}/node_modules/lib"),
                app.join("node_modules/lib"),
            )
            .unwrap();
            // Non-store link uses an absolute target (like Windows junctions).
            std::os::unix::fs::symlink(&ext_pkg, app.join("node_modules/ext")).unwrap();
        }

        let snap_a = compute_cache_key_snapshot_with_workspace_contract(
            &checkout_a.path().join("app"),
            None,
            &[],
            "node build.js",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .unwrap();
        let snap_b = compute_cache_key_snapshot_with_workspace_contract(
            &checkout_b.path().join("app"),
            None,
            &[],
            "node build.js",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .unwrap();
        assert_eq!(
            snap_a.key, snap_b.key,
            "two checkouts with identical file:/link: deps must share the exact same cache key"
        );
    }

    #[test]
    fn bracketed_output_pattern_keeps_lookalike_implicit_input_before_after_creation_and_after_deletion()
     {
        let project = tempfile::tempdir().unwrap();
        let pkg_json = r#"{"name":"next-app","version":"1.0.0"}"#;
        fs::write(project.path().join("package.json"), pkg_json).unwrap();
        fs::create_dir_all(project.path().join("app/i")).unwrap();
        fs::write(
            project.path().join("app/i/source.js"),
            "export const value = 1;\n",
        )
        .unwrap();

        let outputs = vec!["././app/[id]/**".to_string()];
        let inputs = TaskInputs {
            globs: vec![],
            package_files_except: Some(outputs.clone()),
            include_gitignored_package_files: false,
            dotenv_files: false,
            env_files: vec![],
        };

        // 1. Before `app/[id]` exists on disk.
        let files_before = crate::package_files::package_files(project.path(), &outputs).unwrap();
        assert!(
            files_before
                .files
                .iter()
                .any(|p| p == Path::new("app/i/source.js")),
            "before creation: app/i/source.js must stay an implicit input: {:?}",
            files_before.files
        );
        let snap_before = compute_cache_key_snapshot_with_workspace_contract(
            project.path(),
            None,
            &[],
            "next build",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .unwrap();

        // 2. After `app/[id]/out.js` is created.
        fs::create_dir_all(project.path().join("app/[id]")).unwrap();
        fs::write(
            project.path().join("app/[id]/out.js"),
            "export const generated = true;\n",
        )
        .unwrap();
        let files_after = crate::package_files::package_files(project.path(), &outputs).unwrap();
        assert!(
            files_after
                .files
                .iter()
                .any(|p| p == Path::new("app/i/source.js")),
            "after creation: app/i/source.js must stay an implicit input: {:?}",
            files_after.files
        );
        assert!(
            !files_after
                .files
                .iter()
                .any(|p| p == Path::new("app/[id]/out.js")),
            "after creation: app/[id]/out.js must be excluded as an output: {:?}",
            files_after.files
        );
        let snap_after = compute_cache_key_snapshot_with_workspace_contract(
            project.path(),
            None,
            &[],
            "next build",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .unwrap();

        // 3. After `app/[id]` is deleted.
        fs::remove_dir_all(project.path().join("app/[id]")).unwrap();
        let files_deleted = crate::package_files::package_files(project.path(), &outputs).unwrap();
        assert!(
            files_deleted
                .files
                .iter()
                .any(|p| p == Path::new("app/i/source.js")),
            "after deletion: app/i/source.js must stay an implicit input: {:?}",
            files_deleted.files
        );
        let snap_deleted = compute_cache_key_snapshot_with_workspace_contract(
            project.path(),
            None,
            &[],
            "next build",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .unwrap();

        assert_eq!(snap_before.key, snap_after.key);
        assert_eq!(snap_after.key, snap_deleted.key);
    }

    #[test]
    fn oversized_local_dependency_with_ordinary_files_fails_closed_at_entry_limit() {
        let project = tempfile::tempdir().unwrap();
        let dep_root = project.path().join("node_modules/huge");
        fs::create_dir_all(&dep_root).unwrap();
        for idx in 0..=MAX_LOCAL_DEP_ENTRIES {
            fs::write(dep_root.join(format!("f{idx}.js")), "").unwrap();
        }
        let pkg_json = r#"{"name":"app","version":"1.0.0","dependencies":{"huge":"file:../huge"}}"#;
        fs::write(project.path().join("package.json"), pkg_json).unwrap();

        let inputs = TaskInputs {
            globs: vec![],
            package_files_except: Some(vec!["dist/**".to_string()]),
            include_gitignored_package_files: false,
            dotenv_files: false,
            env_files: vec![],
        };
        let err = compute_cache_key_snapshot_with_workspace_contract(
            project.path(),
            None,
            &[],
            "node build.js",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .err()
        .expect("directory exceeding MAX_LOCAL_DEP_ENTRIES ordinary files must fail closed");
        assert!(
            err.to_string().contains("exceeds entry limit"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn oversized_local_dependency_with_ignored_residue_files_fails_closed_at_entry_limit() {
        let project = tempfile::tempdir().unwrap();
        let dep_root = project.path().join("node_modules/huge-ignored");
        fs::create_dir_all(&dep_root).unwrap();
        for idx in 0..=MAX_LOCAL_DEP_ENTRIES {
            fs::write(dep_root.join(format!("tmp{idx}.swp")), "").unwrap();
        }
        let pkg_json = r#"{"name":"app","version":"1.0.0","dependencies":{"huge-ignored":"file:../huge-ignored"}}"#;
        fs::write(project.path().join("package.json"), pkg_json).unwrap();

        let inputs = TaskInputs {
            globs: vec![],
            package_files_except: Some(vec!["dist/**".to_string()]),
            include_gitignored_package_files: false,
            dotenv_files: false,
            env_files: vec![],
        };
        let err = compute_cache_key_snapshot_with_workspace_contract(
            project.path(),
            None,
            &[],
            "node build.js",
            &[],
            &[],
            &inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .err()
        .expect("directory exceeding MAX_LOCAL_DEP_ENTRIES ignored entries must fail closed");
        assert!(
            err.to_string().contains("exceeds entry limit"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn character_class_input_globs_match_and_invalidate_on_edits() {
        let project = tempfile::tempdir().unwrap();
        let pkg_json = r#"{"name":"char-class-inputs","version":"1.0.0"}"#;
        fs::write(project.path().join("package.json"), pkg_json).unwrap();
        fs::create_dir_all(project.path().join("src/a")).unwrap();
        fs::write(project.path().join("src/a/foo.ts"), "export const x = 1;\n").unwrap();
        fs::write(project.path().join("src/a.js"), "module.exports = 1;\n").unwrap();

        let dir_inputs = TaskInputs {
            globs: vec!["src/[ab]/**".to_string()],
            package_files_except: None,
            include_gitignored_package_files: false,
            dotenv_files: false,
            env_files: vec![],
        };
        let snap1 = compute_cache_key_snapshot_with_workspace_contract(
            project.path(),
            None,
            &[],
            "build",
            &[],
            &[],
            &dir_inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .unwrap();
        assert!(snap1.unmatched_input_globs.is_empty());

        fs::write(project.path().join("src/a/foo.ts"), "export const x = 2;\n").unwrap();
        assert!(!snap1.validation.is_unchanged().unwrap());
        let snap2 = compute_cache_key_snapshot_with_workspace_contract(
            project.path(),
            None,
            &[],
            "build",
            &[],
            &[],
            &dir_inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .unwrap();
        assert_ne!(snap1.key, snap2.key);

        let file_inputs = TaskInputs {
            globs: vec!["src/[ab].js".to_string()],
            package_files_except: None,
            include_gitignored_package_files: false,
            dotenv_files: false,
            env_files: vec![],
        };
        let fsnap1 = compute_cache_key_snapshot_with_workspace_contract(
            project.path(),
            None,
            &[],
            "build",
            &[],
            &[],
            &file_inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .unwrap();
        assert!(fsnap1.unmatched_input_globs.is_empty());

        fs::write(project.path().join("src/a.js"), "module.exports = 2;\n").unwrap();
        assert!(!fsnap1.validation.is_unchanged().unwrap());
        let fsnap2 = compute_cache_key_snapshot_with_workspace_contract(
            project.path(),
            None,
            &[],
            "build",
            &[],
            &[],
            &file_inputs,
            &HashMap::new(),
            pkg_json,
            &plain_dotenv_digest,
        )
        .unwrap();
        assert_ne!(fsnap1.key, fsnap2.key);
    }

    #[test]
    fn local_dependency_names_include_bare_local_path_specifiers() {
        let pkg = r#"{
            "name": "app",
            "dependencies": {
                "explicit": "file:../explicit",
                "linked": "link:../linked",
                "bare-cur": "./local",
                "bare-parent": "../olocal",
                "bare-abs": "/opt/pkg",
                "registry": "^1.0.0"
            }
        }"#;
        let names = local_dependency_names_from_package_json_str(pkg);
        assert_eq!(
            names,
            vec!["bare-abs", "bare-cur", "bare-parent", "explicit", "linked"]
        );
    }
}
