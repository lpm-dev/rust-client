use lpm_common::LpmError;
use lpm_runtime::task_identity::{TaskRuntimeIdentity, TaskRuntimeScope, TaskRuntimeVersions};
use lpm_task::cache::LocalRestore;
use lpm_task::package_files::TaskInputs;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};

mod folders;

use folders::{TaskFolders, Unstood};
use lpm_runner::override_marker::Unkeyed;

/// Runtime versions probed for task-cache keys, shared by every task of this
/// process.
static TASK_RUNTIME_VERSIONS: LazyLock<TaskRuntimeVersions> = LazyLock::new(|| {
    #[cfg(test)]
    {
        TaskRuntimeVersions::new(None)
    }
    #[cfg(not(test))]
    {
        TaskRuntimeVersions::new(crate::engine_check::recorded_node_versions())
    }
});

#[derive(Clone)]
pub(crate) struct WorkspaceCacheContract {
    root: PathBuf,
    fingerprint: lpm_task::hasher::WorkspaceContractFingerprint,
    validation: lpm_task::hasher::FilesystemValidation,
}

impl WorkspaceCacheContract {
    pub(crate) fn capture(root: &Path) -> Result<Self, LpmError> {
        let snapshot = lpm_task::hasher::compute_workspace_contract_snapshot(root)?;
        Ok(Self {
            root: root.to_path_buf(),
            fingerprint: snapshot.fingerprint,
            validation: snapshot.validation,
        })
    }

    /// The contract of the workspace at `root`, for a run that caches tasks.
    /// A workspace that can't be read sets `no_cache` instead: a key without
    /// the root lockfile would reuse results across dependency changes.
    pub(crate) fn for_cached_run(root: &Path, no_cache: &mut bool) -> Option<Self> {
        match Self::capture(root) {
            Ok(contract) => Some(contract),
            Err(error) => {
                warn_unreadable_workspace(root, &error);
                *no_cache = true;
                None
            }
        }
    }

    /// [`Self::for_cached_run`] for the workspace that `project_dir` belongs
    /// to, so that a run from a member's directory keys its tasks as a
    /// `--filter` run from the root does. `None` outside a workspace.
    pub(super) fn for_cached_project_run(project_dir: &Path, no_cache: &mut bool) -> Option<Self> {
        match lpm_workspace::find_workspace_root(project_dir) {
            Ok(Some(root)) => Self::for_cached_run(&root, no_cache),
            Ok(None) => None,
            Err(error) => {
                warn_unreadable_workspace(project_dir, &error);
                *no_cache = true;
                None
            }
        }
    }
}

fn warn_unreadable_workspace(location: &Path, error: &dyn std::fmt::Display) {
    tracing::warn!(
        "could not read the workspace at {} ({error}); running without the task cache",
        location.display()
    );
}

/// The runtimes a task's key was computed with, rechecked against the task's
/// current `PATH` before a restore or an upload.
struct RuntimeCheck {
    bin_hint: lpm_runner::bin_path::ManagedRuntimeHint,
    identity: TaskRuntimeIdentity,
}

impl RuntimeCheck {
    fn is_unchanged(&self) -> Result<bool, LpmError> {
        // A `node_modules/.bin` created since the key was computed can select
        // another runtime, so the PATH is built again.
        let path = lpm_runner::bin_path::build_path_with_bins_pre_resolved(
            self.identity.cwd(),
            &self.bin_hint,
        )?;
        Ok(self
            .identity
            .is_unchanged_on_path(std::ffi::OsStr::new(&path)))
    }
}

#[derive(Clone)]
pub(crate) struct CompletedTaskCacheIdentity {
    value: String,
    output_validation: Option<lpm_task::hasher::FilesystemValidation>,
    dependencies: Vec<Arc<Self>>,
    /// The task's project has personal overrides on this computer, or a
    /// task it depends on does, so nothing built from its outputs leaves
    /// this computer.
    local_only: bool,
}

impl CompletedTaskCacheIdentity {
    /// The identity of the outputs a hit restored, from an entry naming
    /// `folders`.
    fn capture(
        project_dir: &Path,
        context: &CacheContext,
        folders: &[lpm_task::cache::FolderWithoutEnvProject],
    ) -> Result<Arc<Self>, LpmError> {
        Ok(Arc::new(Self {
            value: identity_value(&context.cache_key, folders),
            output_validation: Some(lpm_task::hasher::capture_task_output_validation(
                project_dir,
                &context.task_config.outputs,
            )?),
            dependencies: Vec::new(),
            local_only: context.local_only,
        }))
    }

    pub(crate) fn from_package_source(project_dir: &Path) -> Result<Arc<Self>, LpmError> {
        let protected = lpm_vault::read_effective_protection(project_dir)
            .map_err(LpmError::Task)?
            .is_protected();
        let source =
            lpm_task::hasher::capture_package_source_validation(project_dir, &|listing| {
                dotenv_digest(protected, None, listing).map(|(digest, _)| digest)
            })?;
        Ok(Arc::new(Self {
            value: source.key,
            output_validation: Some(source.validation),
            dependencies: Vec::new(),
            local_only: protected && source.has_private_dotenv_files,
        }))
    }

    pub(crate) fn meta(dependencies: &[TaskDependencyIdentity]) -> Arc<Self> {
        Arc::new(Self {
            value: lpm_task::hasher::compute_dependency_fingerprint(&dependency_identity_pairs(
                dependencies,
            )),
            output_validation: None,
            dependencies: dependencies
                .iter()
                .map(|dependency| Arc::clone(&dependency.node))
                .collect(),
            local_only: any_local_only(dependencies),
        })
    }
}

fn any_local_only(dependencies: &[TaskDependencyIdentity]) -> bool {
    dependencies
        .iter()
        .any(|dependency| dependency.node.local_only)
}

#[derive(Clone)]
pub(crate) struct TaskDependencyIdentity {
    pub(crate) label: String,
    pub(crate) node: Arc<CompletedTaskCacheIdentity>,
}

/// What the tasks that depend on a task key it by: its key, and the folders
/// its entry names without an env project. A run that finds other folders
/// replaces the entry under the same key with what it built, so the
/// dependents' keys move with it.
fn identity_value(key: &str, folders: &[lpm_task::cache::FolderWithoutEnvProject]) -> String {
    use sha2::Digest as _;
    if folders.is_empty() {
        return key.to_owned();
    }
    let folders = serde_json::to_vec(folders).expect("folder names serialize");
    hex::encode(
        sha2::Sha256::new()
            .chain_update(key)
            .chain_update([0])
            .chain_update(folders)
            .finalize(),
    )
}

fn dependency_identity_pairs(dependencies: &[TaskDependencyIdentity]) -> Vec<(String, String)> {
    dependencies
        .iter()
        .map(|dependency| (dependency.label.clone(), dependency.node.value.clone()))
        .collect()
}

/// Check if a task has caching enabled, using pre-read config.
pub(crate) fn is_task_cached_with_config(
    script_name: &str,
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
) -> bool {
    lpm_config
        .and_then(|c| c.tasks.get(script_name))
        .is_some_and(|tc| tc.cache && !tc.outputs.is_empty())
}

/// Pre-computed cache context to avoid re-reading lpm.json and package.json
/// multiple times per task.
pub(crate) struct CacheContext {
    pub(super) script_name: String,
    pub(super) task_config: lpm_runner::lpm_json::TaskConfig,
    pub(crate) cache_key: String,
    /// The entries of the reads a nested lpm can make that the key holds:
    /// its project's environment and its overrides (see
    /// [`lpm_vault::override_marker::Access::keyed`]); none without a project.
    pub(super) keyed_entries: Vec<String>,
    pub(super) command: String,
    pub(super) env_vars: HashMap<String, String>,
    pub(super) inherited_env: HashMap<std::ffi::OsString, std::ffi::OsString>,
    pub(super) remote_cache: Option<crate::commands::remote_cache::RemoteCacheClient>,
    workspace_validation: Option<lpm_task::hasher::FilesystemValidation>,
    input_validation: lpm_task::hasher::FilesystemValidation,
    /// When the inputs were captured, for naming one that changed since.
    captured_at: std::time::SystemTime,
    runtime: RuntimeCheck,
    schema_snapshot: Option<Arc<lpm_env_source::SchemaSnapshot>>,
    dependencies: Vec<TaskDependencyIdentity>,
    command_preference: CommandPreference,
    /// See [`CompletedTaskCacheIdentity::local_only`].
    local_only: bool,
    /// The folder the key names paths from (see [`cache_key_root`]).
    key_root: PathBuf,
    /// Active masking pattern set for this task's hidden values; `None` when
    /// unprotected or when the task receives no maskable hidden values.
    pattern_set: Option<Arc<lpm_common::secret_mask::PatternSet>>,
    /// Digest of every non-filesystem cache contract input so store verification
    /// can detect contract drift without re-walking or re-hashing package files.
    non_fs_contract_digest: [u8; 32],
    dotenv_files: Vec<PathBuf>,
    has_private_dotenv_files: bool,
    may_change_unseen: bool,
    is_protected: bool,
    dotenv_hmac_check: Option<[u8; 32]>,
    unmatched_input_globs: Vec<String>,
    missing_cache_env_warning: bool,
    declared_secret_keys: HashSet<String>,
}

impl CacheContext {
    /// Registers this task's masking pattern set into the current session (or
    /// for the lifetime of the returned guard). No-op when unprotected.
    pub(crate) fn activate_masking(&self) -> lpm_common::secret_mask::ActiveMaskGuard {
        match &self.pattern_set {
            Some(patterns) => lpm_common::secret_mask::activate_for_session(Arc::clone(patterns)),
            None => lpm_common::secret_mask::ActiveMaskGuard::inactive(),
        }
    }

    pub(crate) fn unmatched_input_warnings(&self) -> Vec<serde_json::Value> {
        let mut warnings: Vec<serde_json::Value> = self
            .unmatched_input_globs
            .iter()
            .map(|pattern| {
                serde_json::json!({
                    "code": "unmatched_input_pattern",
                    "task": self.script_name,
                    "pattern": pattern,
                })
            })
            .collect();
        if self.missing_cache_env_warning {
            warnings.push(serde_json::json!({
                "code": "missing_cache_env",
                "task": self.script_name,
                "hint": format!(
                    "list the variables it reads in tasks.{}.cacheEnv",
                    self.script_name
                ),
            }));
        }
        warnings
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "Hit is the hot-path variant returned directly by value on cache hits"
)]
pub(crate) enum CacheLookupOutcome {
    Hit(lpm_task::cache::CacheHit),
    Conflict(Vec<String>),
    Miss,
}

pub(crate) enum PreExecutionSnapshotState {
    /// Task declares no `outputs`.
    NotApplicable,
    /// Task has `cache: false` with declared `outputs`: registered in `.active/`
    /// so concurrent cached tasks do not archive its outputs, without scanning
    /// the output tree.
    UncachedWriter {
        _snapshot: lpm_task::cache::PreExecutionOutputSnapshot,
        _run_id_guard: lpm_runner::override_marker::ActiveTaskRunIdGuard,
    },
    Captured {
        snapshot: lpm_task::cache::PreExecutionOutputSnapshot,
        _run_id_guard: lpm_runner::override_marker::ActiveTaskRunIdGuard,
    },
    Failed {
        error: String,
        _active_writer: Option<lpm_task::cache::PreExecutionOutputSnapshot>,
        _run_id_guard: lpm_runner::override_marker::ActiveTaskRunIdGuard,
    },
}

pub(crate) struct CacheStoreOutcome {
    pub(crate) identity: Option<Arc<CompletedTaskCacheIdentity>>,
    pub(crate) warnings: Vec<serde_json::Value>,
}

pub(crate) fn capture_pre_execution_outputs_for_task(
    project_dir: &Path,
    script_name: &str,
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
) -> PreExecutionSnapshotState {
    let Some(outputs) = lpm_config
        .and_then(|c| c.tasks.get(script_name))
        .map(|tc| &tc.outputs)
        .filter(|outputs| !outputs.is_empty())
    else {
        return PreExecutionSnapshotState::NotApplicable;
    };
    let current_run_id = lpm_runner::override_marker::current_watched_run_id()
        .unwrap_or_else(lpm_runner::override_marker::generate_active_run_id);
    let ancestor_run_ids = lpm_runner::override_marker::inherited_run_ids();
    let run_id_guard = lpm_runner::override_marker::enter_active_task_run_id(&current_run_id);

    if !is_task_cached_with_config(script_name, lpm_config) {
        let writer = lpm_common::LpmRoot::from_env().ok().and_then(|root| {
            lpm_task::cache::PreExecutionOutputSnapshot::register_active_writer(
                &root,
                project_dir,
                script_name,
                outputs,
                Some(&current_run_id),
                &ancestor_run_ids,
            )
            .ok()
        });
        return match writer {
            Some(snapshot) => PreExecutionSnapshotState::UncachedWriter {
                _snapshot: snapshot,
                _run_id_guard: run_id_guard,
            },
            None => PreExecutionSnapshotState::NotApplicable,
        };
    }

    match lpm_common::LpmRoot::from_env() {
        Ok(root) => {
            match lpm_task::cache::PreExecutionOutputSnapshot::capture_for_task_retaining_writer(
                &root,
                project_dir,
                script_name,
                outputs,
                Some(&current_run_id),
                &ancestor_run_ids,
            ) {
                Ok(snapshot) => PreExecutionSnapshotState::Captured {
                    snapshot,
                    _run_id_guard: run_id_guard,
                },
                Err(boxed) => {
                    let (error, retained_writer) = *boxed;
                    PreExecutionSnapshotState::Failed {
                        error: error.to_string(),
                        _active_writer: Some(retained_writer),
                        _run_id_guard: run_id_guard,
                    }
                }
            }
        }
        Err(_) => {
            match lpm_task::cache::PreExecutionOutputSnapshot::capture(project_dir, outputs) {
                Ok(snapshot) => PreExecutionSnapshotState::Captured {
                    snapshot,
                    _run_id_guard: run_id_guard,
                },
                Err(error) => PreExecutionSnapshotState::Failed {
                    error: error.to_string(),
                    _active_writer: None,
                    _run_id_guard: run_id_guard,
                },
            }
        }
    }
}

pub(crate) fn record_uncached_outputs_for_task(
    project_dir: &Path,
    script_name: &str,
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    pre_outputs: &PreExecutionSnapshotState,
    task_marker: Option<&lpm_runner::override_marker::TaskMarker>,
) {
    let has_task_config = lpm_config.is_some_and(|c| c.tasks.contains_key(script_name));
    let outputs = lpm_config
        .and_then(|c| c.tasks.get(script_name))
        .map_or(&[][..], |tc| tc.outputs.as_slice());
    if outputs.is_empty() {
        if has_task_config {
            lpm_task::cache::remove_owned_manifest_if_exists_for_project(project_dir, script_name);
        }
        return;
    }
    let PreExecutionSnapshotState::Captured { snapshot, .. } = pre_outputs else {
        return;
    };
    let child_claimed = task_marker
        .and_then(lpm_runner::override_marker::TaskMarker::child_outputs_dir)
        .map(|dir| lpm_task::cache::read_child_claimed_outputs(&dir, project_dir))
        .unwrap_or_default();
    let parent_claim_dirs = lpm_runner::override_marker::inherited_child_outputs_dirs();
    let _ = lpm_task::cache::record_uncached_task_outputs(
        project_dir,
        script_name,
        outputs,
        snapshot,
        &child_claimed,
        &parent_claim_dirs,
    );
}

pub(crate) struct CacheStoreRequest<'a> {
    /// What the task's processes reported to while it ran.
    pub(crate) task: &'a lpm_runner::override_marker::TaskMarker,
    pub(crate) project_dir: &'a Path,
    pub(crate) workspace_contract: Option<&'a WorkspaceCacheContract>,
    pub(crate) script_name: &'a str,
    pub(crate) env_mode: Option<&'a str>,
    pub(crate) extra_args: &'a [String],
    pub(crate) bin_hint: &'a lpm_runner::bin_path::ManagedRuntimeHint,
    pub(crate) duration_ms: u64,
    pub(crate) stdout: &'a str,
    pub(crate) stderr: &'a str,
    pub(crate) pre_outputs: &'a PreExecutionSnapshotState,
    pub(crate) json_output: bool,
}

#[derive(Clone, Copy)]
enum CommandPreference {
    Task,
    PackageScript,
}

pub(crate) type WorkspaceDependencyIdentities =
    HashMap<String, Option<Vec<TaskDependencyIdentity>>>;

pub(crate) fn resolve_task_dependency_identities(
    script_name: &str,
    tasks: &HashMap<String, lpm_runner::lpm_json::TaskConfig>,
    workspace_dependencies: &WorkspaceDependencyIdentities,
    completed_cache_identities: &HashMap<String, Arc<CompletedTaskCacheIdentity>>,
) -> Option<Vec<TaskDependencyIdentity>> {
    let local_dependencies = tasks
        .get(script_name)
        .map(|task| {
            task.depends_on
                .iter()
                .filter(|dependency| !dependency.starts_with('^'))
        })
        .into_iter()
        .flatten();
    let mut identities = match workspace_dependencies.get(script_name) {
        Some(Some(identities)) => identities.clone(),
        Some(None) => return None,
        None => Vec::new(),
    };
    for dependency in local_dependencies {
        let node = completed_cache_identities.get(dependency)?;
        identities.push(TaskDependencyIdentity {
            label: format!("local:{dependency}"),
            node: Arc::clone(node),
        });
    }
    identities.sort_unstable_by(|left, right| {
        left.label
            .cmp(&right.label)
            .then_with(|| left.node.value.cmp(&right.node.value))
    });
    identities
        .dedup_by(|left, right| left.label == right.label && left.node.value == right.node.value);
    Some(identities)
}

fn effective_cache_inputs(
    task_config: &lpm_runner::lpm_json::TaskConfig,
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
) -> TaskInputs {
    let mut inputs = task_config.inputs.clone();
    // Another task's results aren't this one's inputs unless it depends on
    // them, and may be written while this one runs. Code generated among the
    // sources is read by whatever reads those.
    let package_files_except = inputs.is_empty().then(|| {
        let mut outputs = task_config.outputs.clone();
        if let Some(config) = lpm_config {
            outputs.extend(
                config
                    .tasks
                    .values()
                    .flat_map(|task| &task.outputs)
                    .filter(|output| !lpm_task::package_files::may_match_source(output))
                    .cloned(),
            );
        }
        outputs.sort_unstable();
        outputs.dedup();
        outputs
    });
    if let Some(config) = lpm_config {
        for dependency in task_config
            .depends_on
            .iter()
            .filter(|dependency| !dependency.starts_with('^'))
        {
            if let Some(dependency_config) = config.tasks.get(dependency) {
                inputs.extend(dependency_config.outputs.iter().cloned());
            }
        }
    }
    inputs.sort_unstable();
    inputs.dedup();
    TaskInputs {
        globs: inputs,
        package_files_except,
        include_gitignored_package_files: false,
        dotenv_files: true,
        env_files: Vec::new(),
    }
}

/// The program a project's scripts run under, by its path and contents: a
/// wrapper can change what every script does.
fn shell_identity(shell: &Path) -> Result<String, LpmError> {
    use sha2::Digest as _;
    let unreadable = |error: std::io::Error| {
        LpmError::Task(format!(
            "could not read the shell that script-shell names in .npmrc: {error}"
        ))
    };
    let mut hasher = sha2::Sha256::new();
    hasher.update(shell.as_os_str().as_encoded_bytes());
    hasher.update([0]);
    let mut file = std::fs::File::open(shell).map_err(unreadable)?;
    let mut buffer = [0; 64 * 1024];
    loop {
        match std::io::Read::read(&mut file, &mut buffer).map_err(unreadable)? {
            0 => return Ok(hex::encode(hasher.finalize())),
            read => hasher.update(&buffer[..read]),
        }
    }
}

/// What a key holds of a package's `.env` files. A protected project's secret
/// keys the digest of files only this computer has, so nobody can test guesses
/// at their values with it.
fn dotenv_digest(
    protected: bool,
    hmac_key: Option<&zeroize::Zeroizing<[u8; 32]>>,
    listing: lpm_task::hasher::DotenvListing<'_>,
) -> Result<(String, Option<[u8; 32]>), LpmError> {
    if !protected || !listing.private {
        return Ok((lpm_task::hasher::plain_dotenv_digest(listing)?, None));
    }
    let key = match hmac_key {
        Some(key) => key.clone(),
        None => lpm_vault::protection_records::get_or_create_cache_hmac_key()
            .map_err(|error| LpmError::Task(format!("could not read cache HMAC key: {error}")))?,
    };
    let check =
        lpm_vault::protection_records::fingerprint_env_files(&key, b"lpm-dotenv-hmac-check-v1");
    Ok((
        hex::encode(lpm_vault::protection_records::fingerprint_env_files(
            &key,
            listing.bytes,
        )),
        Some(check),
    ))
}

/// Build the cache context for a task: reads lpm.json (or uses provided config),
/// resolves the command, and computes the cache key. Returns `None` if caching
/// is not enabled or outputs are empty (shared helper eliminates
/// duplication between try_cache_store and try_cache_store_with_output).
#[cfg(test)]
pub(super) fn build_cache_context(
    project_dir: &Path,
    script_name: &str,
    env_mode: Option<&str>,
    extra_args: &[String],
    bin_hint: &lpm_runner::bin_path::ManagedRuntimeHint,
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
) -> Result<Option<CacheContext>, LpmError> {
    build_task_context(
        project_dir,
        None,
        &[],
        script_name,
        env_mode,
        extra_args,
        bin_hint,
        lpm_config,
        None,
        CommandPreference::Task,
        true,
        false,
    )
}

fn read_effective_lpm_json_with_workspace_root(
    project_dir: &Path,
    workspace_root: Option<&Path>,
) -> Result<Option<lpm_runner::lpm_json::LpmJsonConfig>, LpmError> {
    let member_cfg = lpm_runner::lpm_json::read_lpm_json_for_task(project_dir)?;
    let Some(ws_root) = workspace_root else {
        return lpm_runner::lpm_json::apply_workspace_env_contract(project_dir, member_cfg, None)
            .map_err(LpmError::EnvValidation);
    };
    if lpm_workspace::is_same_directory(ws_root, project_dir) {
        return lpm_runner::lpm_json::apply_workspace_env_contract(project_dir, member_cfg, None)
            .map_err(LpmError::EnvValidation);
    }
    let Some(location) = lpm_workspace::find_workspace_location(project_dir)
        .map_err(|error| LpmError::Workspace(error.to_string()))?
    else {
        return Ok(member_cfg);
    };
    if location.undeclared_project.is_some()
        || !location
            .member
            .is_some_and(|member_dir| lpm_workspace::is_same_directory(member_dir, project_dir))
    {
        return Ok(member_cfg);
    }
    let Some(root_cfg) = super::read_workspace_root_tasks_config(ws_root)? else {
        return lpm_runner::lpm_json::apply_workspace_env_contract(project_dir, member_cfg, None)
            .map_err(LpmError::EnvValidation);
    };
    let member_scripts = project_dir
        .join("package.json")
        .exists()
        .then(|| lpm_workspace::read_package_json(&project_dir.join("package.json")).ok())
        .flatten()
        .map(|pkg| pkg.scripts)
        .unwrap_or_default();
    let merged = lpm_runner::lpm_json::inherit_workspace_root_tasks(
        ws_root,
        &root_cfg,
        member_cfg,
        &member_scripts,
    );
    lpm_runner::lpm_json::apply_workspace_env_contract(project_dir, merged, None)
        .map_err(LpmError::EnvValidation)
}

struct NonFsCacheContract {
    task_config: lpm_runner::lpm_json::TaskConfig,
    keyed_entries: Vec<String>,
    command: String,
    package_json: String,
    env_vars: HashMap<String, String>,
    inherited_env: HashMap<std::ffi::OsString, std::ffi::OsString>,
    child_env: HashMap<std::ffi::OsString, std::ffi::OsString>,
    project_variables: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    child_path: String,
    cache_inputs: TaskInputs,
    schema_snapshot: Option<Arc<lpm_env_source::SchemaSnapshot>>,
    dependency_pairs: Vec<(String, String)>,
    is_protected: bool,
    cache_hmac_key: Option<zeroize::Zeroizing<[u8; 32]>>,
    personal_overrides: usize,
    has_project_overrides: bool,
    has_hidden_values: bool,
    hidden_vault_keys: std::collections::BTreeSet<String>,
    pattern_set: Option<Arc<lpm_common::secret_mask::PatternSet>>,
    key_root: PathBuf,
    non_fs_contract_digest: [u8; 32],
    owned_config: Option<lpm_runner::lpm_json::LpmJsonConfig>,
    declared_secret_keys: HashSet<String>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "digests each distinct non-filesystem cache contract input"
)]
fn compute_non_fs_contract_digest(
    command: &str,
    extra_args: &[String],
    package_json: &str,
    child_env: &HashMap<std::ffi::OsString, std::ffi::OsString>,
    project_variables: &[(std::ffi::OsString, std::ffi::OsString)],
    dependency_pairs: &[(String, String)],
    cache_inputs: &TaskInputs,
    is_protected: bool,
    cache_hmac_key: Option<&zeroize::Zeroizing<[u8; 32]>>,
) -> [u8; 32] {
    use sha2::Digest as _;

    let mut hasher = sha2::Sha256::new();
    let hash_field = |hasher: &mut sha2::Sha256, bytes: &[u8]| {
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    };
    hash_field(&mut hasher, b"non-fs-contract-v1");
    if lpm_runner::shell::active_child_env_policy()
        == lpm_common::child_env::ChildEnvPolicy::ProjectCommand
    {
        hash_field(&mut hasher, b"project-command-env");
    }
    hash_field(&mut hasher, command.as_bytes());
    hasher.update((extra_args.len() as u64).to_le_bytes());
    for arg in extra_args {
        hash_field(&mut hasher, arg.as_bytes());
    }
    hash_field(&mut hasher, package_json.as_bytes());

    let mut env_keys: Vec<&std::ffi::OsString> = child_env.keys().collect();
    env_keys.sort();
    hasher.update((env_keys.len() as u64).to_le_bytes());
    for key in env_keys {
        hash_field(&mut hasher, key.as_encoded_bytes());
        hash_field(&mut hasher, child_env[key].as_encoded_bytes());
    }

    let mut proj_vars: Vec<_> = project_variables.iter().collect();
    proj_vars.sort();
    hasher.update((proj_vars.len() as u64).to_le_bytes());
    for (k, v) in proj_vars {
        hash_field(&mut hasher, k.as_encoded_bytes());
        hash_field(&mut hasher, v.as_encoded_bytes());
    }

    let mut deps: Vec<_> = dependency_pairs.iter().collect();
    deps.sort_unstable();
    hasher.update((deps.len() as u64).to_le_bytes());
    for (k, v) in deps {
        hash_field(&mut hasher, k.as_bytes());
        hash_field(&mut hasher, v.as_bytes());
    }

    hasher.update((cache_inputs.globs.len() as u64).to_le_bytes());
    for glob in &cache_inputs.globs {
        hash_field(&mut hasher, glob.as_bytes());
    }
    hasher.update((cache_inputs.env_files.len() as u64).to_le_bytes());
    for file in &cache_inputs.env_files {
        hash_field(&mut hasher, file.as_os_str().as_encoded_bytes());
    }
    match &cache_inputs.package_files_except {
        Some(except) => {
            hasher.update([1]);
            hasher.update((except.len() as u64).to_le_bytes());
            for glob in except {
                hash_field(&mut hasher, glob.as_bytes());
            }
        }
        None => hasher.update([0]),
    }
    hasher.update([u8::from(cache_inputs.dotenv_files)]);
    hasher.update([u8::from(is_protected)]);
    match cache_hmac_key {
        Some(key) => {
            hasher.update([1]);
            let tag = lpm_vault::protection_records::fingerprint_env_files(
                key,
                b"lpm-cache-hmac-check-v1",
            );
            hasher.update(tag);
        }
        None => hasher.update([0]),
    }
    hasher.finalize().into()
}

#[expect(
    clippy::too_many_arguments,
    reason = "cache context preserves distinct execution inputs"
)]
fn evaluate_non_fs_cache_contract(
    project_dir: &Path,
    workspace_contract: Option<&WorkspaceCacheContract>,
    dependency_identities: &[TaskDependencyIdentity],
    script_name: &str,
    env_mode: Option<&str>,
    extra_args: &[String],
    bin_hint: &lpm_runner::bin_path::ManagedRuntimeHint,
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    command_preference: CommandPreference,
    with_patterns: bool,
) -> Result<Option<NonFsCacheContract>, LpmError> {
    let mut reloaded_dep_contract_meta: Option<lpm_runner::lpm_json::WorkspaceEnvContractMeta> =
        None;
    if let Some(provided_config) = lpm_config {
        if !is_task_cached_with_config(script_name, Some(provided_config)) {
            return Ok(None);
        }
        let root_lpm_unchanged = match (
            provided_config.inherited_from_workspace_root.as_deref(),
            provided_config.inherited_root_content_digest,
        ) {
            (Some(ws_root), Some(expected_digest)) => {
                use sha2::Digest as _;
                lpm_common::read_text_file_capped(
                    &ws_root.join("lpm.json"),
                    lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                )
                .is_ok_and(|content| {
                    let digest: [u8; 32] = sha2::Sha256::digest(content.as_bytes()).into();
                    digest == expected_digest
                })
            }
            (Some(_), None) => false,
            (None, _) => true,
        };
        let member_lpm_unchanged = match (
            provided_config.env_schema_resolution.as_ref(),
            provided_config.root_content_digest,
        ) {
            (Some(snapshot), _) => lpm_common::read_text_file_capped(
                &project_dir.join("lpm.json"),
                lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            )
            .is_ok_and(|content| {
                snapshot.matches_root_content(content.as_bytes())
                    && snapshot.verify_dependencies().is_ok()
            }),
            (None, Some(expected_digest)) => {
                use sha2::Digest as _;
                lpm_common::read_text_file_capped(
                    &project_dir.join("lpm.json"),
                    lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                )
                .is_ok_and(|content| {
                    let digest: [u8; 32] = sha2::Sha256::digest(content.as_bytes()).into();
                    digest == expected_digest
                })
            }
            (None, None) => !project_dir.join("lpm.json").exists(),
        };
        let dep_schemas_unchanged = provided_config
            .env_contract_origins
            .as_ref()
            .is_none_or(|meta| meta.verify_dependency_schemas().is_ok());
        let captured_sources_unchanged =
            root_lpm_unchanged && member_lpm_unchanged && dep_schemas_unchanged;
        if !captured_sources_unchanged {
            let ws_root = provided_config
                .inherited_from_workspace_root
                .as_deref()
                .or_else(|| workspace_contract.map(|c| c.root.as_path()));
            let current_config = read_effective_lpm_json_with_workspace_root(project_dir, ws_root)?;
            if current_config
                .as_ref()
                .and_then(|config| config.env_schema_resolution.as_ref())
                .map(|snapshot| snapshot.fingerprint)
                != provided_config
                    .env_schema_resolution
                    .as_ref()
                    .map(|snapshot| snapshot.fingerprint)
                || current_config
                    .as_ref()
                    .and_then(|config| config.env_contract_origins.as_ref())
                    .map(|meta| meta.composed_fingerprint)
                    != provided_config
                        .env_contract_origins
                        .as_ref()
                        .map(|meta| meta.composed_fingerprint)
            {
                return Ok(None);
            }
            if current_config
                .as_ref()
                .and_then(|config| config.tasks.get(script_name))
                != provided_config.tasks.get(script_name)
            {
                tracing::warn!(
                    "task configuration changed before '{}' started; disabling its cache",
                    lpm_common::sanitize_terminal_inline(script_name)
                );
                return Ok(None);
            }
            if !dep_schemas_unchanged {
                reloaded_dep_contract_meta =
                    current_config.and_then(|config| config.env_contract_origins);
            }
        }
    }

    let mut owned_config = None;
    let config_ref = if let Some(cfg) = lpm_config {
        Some(cfg)
    } else {
        let ws_root = workspace_contract.map(|c| c.root.as_path());
        owned_config = read_effective_lpm_json_with_workspace_root(project_dir, ws_root)?;
        owned_config.as_ref()
    };

    let task_config = match config_ref.and_then(|config| config.tasks.get(script_name)) {
        Some(task_config) if task_config.cache && !task_config.outputs.is_empty() => {
            task_config.clone()
        }
        _ => return Ok(None),
    };

    let child_path =
        lpm_runner::bin_path::build_path_with_bins_pre_resolved(project_dir, bin_hint)?;

    let pkg_json_path = project_dir.join("package.json");
    let (package, package_json) = if pkg_json_path.exists() {
        let package_json = lpm_common::read_text_file_capped(
            &pkg_json_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        .map_err(|error| LpmError::PackageJson(format!("failed to read package.json: {error}")))?;
        let package: lpm_workspace::PackageJson = serde_json::from_str(
            lpm_common::strip_utf8_bom_str(&package_json),
        )
        .map_err(|error| LpmError::PackageJson(format!("failed to parse package.json: {error}")))?;
        (Some(package), package_json)
    } else {
        (None, "{}".into())
    };

    let package_command = package
        .as_ref()
        .and_then(|pkg| pkg.scripts.get(script_name));
    let command = match command_preference {
        CommandPreference::Task => task_config.command.as_ref().or(package_command),
        CommandPreference::PackageScript => package_command.or(task_config.command.as_ref()),
    }
    .cloned()
    .unwrap_or_default();

    if crate::commands::verify::script_delegates_to_any_workspace_fanout(&command) {
        let is_workspace_root = workspace_contract.map_or_else(
            || {
                lpm_workspace::find_workspace_root(project_dir)
                    .ok()
                    .flatten()
                    .is_some_and(|root| lpm_workspace::is_same_directory(&root, project_dir))
            },
            |c| lpm_workspace::is_same_directory(&c.root, project_dir),
        );
        if is_workspace_root {
            return Ok(None);
        }
    }

    let script_context = lpm_runner::npm_context::NpmScriptContext::from_package(
        package.as_ref(),
        project_dir,
        &std::env::current_dir()?,
    );
    let lpm_runner::script::ScriptChildEnv {
        vars: env_vars,
        personal_overrides,
        project_overrides,
        vault_environment,
        vault_values,
        protected_vault_values,
        public_vault_values,
        hidden_vault_values,
        protection,
        has_brokered_credentials,
        hidden_keys,
        hidden_vault_keys,
        pattern_set,
        stripped_vault_keys,
        outer_injected_keys_to_strip,
        vault_secret_keys,
    } = lpm_runner::script::load_script_child_env_with_config_opts(
        project_dir,
        script_name,
        env_mode,
        config_ref,
        &child_path,
        &command,
        &script_context,
        lpm_runner::dotenv::OverridePolicy::Apply,
        with_patterns,
    )?;
    if has_brokered_credentials {
        tracing::debug!(
            "task '{}' uses brokered credentials; skipping task cache",
            lpm_common::sanitize_terminal_inline(script_name)
        );
        return Ok(None);
    }
    let cache_hmac_key = if protection.is_protected()
        && (!hidden_keys.is_empty()
            || !hidden_vault_values.is_empty()
            || project_overrides.is_some())
    {
        match lpm_vault::protection_records::get_or_create_cache_hmac_key() {
            Ok(key) => Some(key),
            Err(error) => {
                tracing::warn!(
                    "could not read cache HMAC key for task '{}' ({error}); disabling its cache",
                    lpm_common::sanitize_terminal_inline(script_name)
                );
                return Ok(None);
            }
        }
    } else {
        None
    };
    // The project a nested lpm reports reading is the one lpm.json names: a
    // folder that may not use it failed the read above. A name read before
    // lpm.json changed only keeps the task out; the store compares these
    // entries again.
    let keyed_entries = config_ref
        .and_then(|config| config.vault.as_deref())
        .filter(|vault_id| lpm_vault::vault_id::is_safe_vault_id(vault_id))
        .map(|vault_id| {
            let (marker_values, marker_overrides) = if protection.is_protected() {
                let marker_hmac = match cache_hmac_key.as_ref() {
                    Some(key) => Some(key.clone()),
                    None if !protected_vault_values.is_empty() || project_overrides.is_some() => {
                        lpm_vault::protection_records::get_or_create_cache_hmac_key().ok()
                    }
                    None => None,
                };
                match marker_hmac {
                    Some(hmac_key) => (
                        (!protected_vault_values.is_empty()).then(|| {
                            lpm_vault::ValuesIdentity::of_keyed(&hmac_key, &protected_vault_values)
                        }),
                        project_overrides.map(|o| o.keyed(&hmac_key)),
                    ),
                    None if !protected_vault_values.is_empty() || project_overrides.is_some() => {
                        return Vec::new();
                    }
                    None => (None, None),
                }
            } else {
                (vault_values, project_overrides)
            };
            lpm_vault::override_marker::Access::keyed(
                vault_id,
                &vault_environment,
                marker_values,
                marker_overrides,
            )
            .to_vec()
        })
        .unwrap_or_default();

    let inherited_env = lpm_runner::shell::inherited_child_env();
    let cache_env = task_config.cache_env.as_ref().map(|names| {
        names
            .iter()
            .map(|name| std::ffi::OsStr::new(name.as_str()))
            .collect::<HashSet<_>>()
    });
    let stripped_set: HashSet<std::borrow::Cow<'_, str>> = stripped_vault_keys
        .iter()
        .chain(outer_injected_keys_to_strip.iter())
        .map(|k| {
            #[cfg(windows)]
            {
                std::borrow::Cow::Owned(k.to_ascii_lowercase())
            }
            #[cfg(not(windows))]
            {
                std::borrow::Cow::Borrowed(k.as_str())
            }
        })
        .collect();
    // The fingerprint keeps each value's exact bytes, so inherited values that
    // are not valid UTF-8 still distinguish cache entries.
    let mut child_env: HashMap<std::ffi::OsString, std::ffi::OsString> =
        HashMap::with_capacity(inherited_env.len() + env_vars.len());
    child_env.extend(
        inherited_env
            .iter()
            .filter(|(key, _)| !lpm_runner::npm_context::is_managed_key(key.as_os_str()))
            .filter(|(key, _)| {
                cache_env
                    .as_ref()
                    .is_none_or(|names| names.contains(key.as_os_str()))
            })
            .filter(|(key, _)| {
                stripped_set.is_empty()
                    || key.to_str().is_none_or(|k| {
                        #[cfg(windows)]
                        {
                            !stripped_set.contains(k.to_ascii_lowercase().as_str())
                        }
                        #[cfg(not(windows))]
                        {
                            !stripped_set.contains(k)
                        }
                    })
            })
            .map(|(key, value)| (key.clone(), value.clone())),
    );
    child_env.extend(
        env_vars
            .iter()
            .filter(|(key, _)| {
                key.as_str() != "PATH"
                    || cache_env
                        .as_ref()
                        .is_none_or(|names| names.contains(std::ffi::OsStr::new("PATH")))
            })
            .map(|(key, value)| (key.into(), value.into())),
    );
    // Internal LPM coordination markers differ per run or per process and
    // change nothing a task builds, so they must never split cache keys.
    // Cron runtime metadata (`LPM_CRON`, `LPM_CRON_*`) is also excluded unless
    // the task explicitly lists the variable in `cacheEnv`.
    child_env.retain(|key, value| {
        !is_internal_lpm_marker_env(key)
            && !(is_cron_runtime_env(key)
                && cache_env
                    .as_ref()
                    .is_none_or(|names| !names.contains(key.as_os_str())))
            && !(is_default_injected_pnpm_verify_deps_env(key, value)
                && cache_env
                    .as_ref()
                    .is_none_or(|names| !names.contains(key.as_os_str())))
    });
    if !hidden_keys.is_empty() {
        #[cfg(windows)]
        {
            let hidden_upper: HashSet<String> =
                hidden_keys.iter().map(|k| k.to_ascii_uppercase()).collect();
            child_env.retain(|key, _| {
                key.to_str()
                    .is_none_or(|k| !hidden_upper.contains(&k.to_ascii_uppercase()))
            });
        }
        #[cfg(not(windows))]
        {
            child_env.retain(|key, _| key.to_str().is_none_or(|k| !hidden_keys.contains(k)));
        }
    }
    let root = cache_key_root(project_dir, workspace_contract);
    if task_config.is_cache_portable() {
        match script_context.portable_manifest_path(&root) {
            Ok(manifest) => {
                child_env.insert("npm_package_json".into(), manifest.into());
            }
            Err(error) => {
                tracing::warn!(
                    "could not place task '{}' in its workspace ({error}); not using the cache for it",
                    lpm_common::sanitize_terminal_inline(script_name)
                );
                return Ok(None);
            }
        }
        // These name the caller's directories, not the task's, and a key that
        // held them would differ between a member directory and the workspace
        // root, or after any `cd`. A task whose output depends on one lists
        // it in cacheEnv or sets cachePortable: false.
        child_env.retain(|key, _| {
            !is_invocation_directory(key) && !is_portable_worktree_path_env(key)
                || cache_env
                    .as_ref()
                    .is_some_and(|names| names.contains(key.as_os_str()))
        });
    }

    let project_variables: Vec<(std::ffi::OsString, std::ffi::OsString)> = env_vars
        .iter()
        .filter(|(name, _)| {
            !lpm_runner::dotenv::env_key_in_set(&hidden_keys, name.as_str())
                && (lpm_runtime::task_identity::is_version_manager_variable(name)
                    || lpm_runtime::task_identity::is_dynamic_loader_override_variable(name))
        })
        .map(|(name, value)| (name.into(), value.into()))
        .collect();

    let mut cache_inputs = effective_cache_inputs(&task_config, config_ref);
    let (has_any_hook, pre_hook, post_hook) = match package.as_ref() {
        Some(pkg) if lpm_runner::hooks::has_any_hook(&pkg.scripts, script_name) => {
            let policy =
                lpm_runner::hooks::HookPolicy::resolve_with_package(project_dir, Some(pkg));
            (
                true,
                policy.find_pre_hook(&pkg.scripts, script_name),
                policy.find_post_hook(&pkg.scripts, script_name),
            )
        }
        _ => (false, None, None),
    };
    let commands: Vec<(&str, &[String])> = pre_hook
        .map(|script| (script, &[][..]))
        .into_iter()
        .chain([(command.as_str(), extra_args)])
        .chain(post_hook.map(|script| (script, &[][..])))
        .collect();
    cache_inputs.env_files = lpm_runner::env_file_tools::variable_sources(
        &commands,
        project_dir,
        lpm_runner::dotenv::env_map_get(&env_vars, "NODE_ENV").cloned(),
    );
    let schema_snapshot = config_ref.and_then(|config| config.env_schema_resolution.clone());
    if let Some(snapshot) = &schema_snapshot {
        snapshot
            .verify_dependencies()
            .map_err(|error| LpmError::EnvValidation(error.to_string()))?;
    }
    let dep_contract_meta = reloaded_dep_contract_meta
        .as_ref()
        .or_else(|| config_ref.and_then(|config| config.env_contract_origins.as_ref()));
    if let Some(meta) = dep_contract_meta {
        meta.verify_dependency_schemas()
            .map_err(LpmError::EnvValidation)?;
    }
    let mut dependency_pairs = dependency_identity_pairs(dependency_identities);
    let has_project_overrides = project_overrides.is_some();
    // A command the task starts can read any environment's overrides, so
    // all of them key what it builds here. In a protected project, derive the
    // digest with `__lpm_cache_hmac__` so overrides never reach the key via
    // plain SHA-256.
    if let Some(overrides) = project_overrides {
        if let Some(hmac_key) = cache_hmac_key.as_deref() {
            dependency_pairs.push((
                "lpm-personal-overrides-hmac:v1".into(),
                overrides.keyed(hmac_key).to_hex(),
            ));
        } else {
            dependency_pairs.push(("lpm-personal-overrides:v1".into(), overrides.to_hex()));
        }
    }
    // Public Vault values use the portable `lpm-vault-values:v1` digest (covered
    // by `vaultEnv` when set). Hidden Vault values reach the key ONLY through
    // HMAC keyed by `__lpm_cache_hmac__`.
    if let Some(values) = public_vault_values {
        dependency_pairs.push(("lpm-vault-values:v1".into(), values.to_hex()));
    }
    if !hidden_vault_values.is_empty() {
        let hmac_key = cache_hmac_key
            .as_deref()
            .expect("cache HMAC key required for hidden vault values");
        dependency_pairs.push((
            "lpm-vault-values-hmac:v1".into(),
            lpm_vault::ValuesIdentity::of_keyed(hmac_key, &hidden_vault_values).to_hex(),
        ));
    }
    let has_hidden_values = !hidden_keys.is_empty();
    if has_hidden_values {
        let hmac_key = cache_hmac_key
            .as_deref()
            .expect("cache HMAC key required for hidden child values");
        for key in &hidden_keys {
            if let Some(value) = lpm_runner::dotenv::env_map_get(&env_vars, key) {
                let tag =
                    lpm_vault::protection_records::fingerprint_hidden_value(hmac_key, key, value);
                dependency_pairs.push((format!("lpm-hidden-env:v1:{key}"), hex::encode(tag)));
            }
        }
    }
    if let Some(shell) = lpm_runner::shell::script_shell(project_dir)? {
        dependency_pairs.push(("lpm-script-shell:v2".into(), shell_identity(&shell)?));
    }
    if let Some(meta) = dep_contract_meta.filter(|meta| !meta.contributing_packages.is_empty()) {
        dependency_pairs.push((
            "lpm-env-schema-closure:v1".into(),
            hex::encode(meta.composed_fingerprint),
        ));
    } else if let Some(snapshot) = &schema_snapshot {
        dependency_pairs.push((
            "lpm-env-schema-closure:v1".into(),
            hex::encode(snapshot.fingerprint),
        ));
    }
    dependency_pairs.push((
        "lpm-effective-task-config:v1".into(),
        task_config.canonical_cache_identity_json(),
    ));
    if has_any_hook {
        let hooks_identity = serde_json::json!({
            "pre": pre_hook,
            "post": post_hook,
        })
        .to_string();
        dependency_pairs.push(("lpm-effective-hooks:v1".into(), hooks_identity));
    }
    if lpm_runner::shell::active_child_env_policy()
        == lpm_common::child_env::ChildEnvPolicy::ProjectCommand
    {
        dependency_pairs.push(("lpm-child-env-policy:v1".into(), "project-command".into()));
    }

    let non_fs_contract_digest = compute_non_fs_contract_digest(
        &command,
        extra_args,
        &package_json,
        &child_env,
        &project_variables,
        &dependency_pairs,
        &cache_inputs,
        protection.is_protected(),
        cache_hmac_key.as_ref(),
    );

    let mut declared_secret_keys: HashSet<String> = vault_secret_keys.into_iter().collect();
    if let Some(schema) = config_ref.and_then(|cfg| cfg.env_schema.as_ref()) {
        for (name, rule) in &schema.vars {
            if rule.secret {
                declared_secret_keys.insert(name.clone());
            }
        }
    }

    Ok(Some(NonFsCacheContract {
        task_config,
        keyed_entries,
        command,
        package_json,
        env_vars,
        inherited_env,
        child_env,
        project_variables,
        child_path,
        cache_inputs,
        schema_snapshot,
        dependency_pairs,
        is_protected: protection.is_protected(),
        cache_hmac_key,
        personal_overrides,
        has_project_overrides,
        has_hidden_values,
        hidden_vault_keys,
        pattern_set,
        key_root: root,
        non_fs_contract_digest,
        owned_config,
        declared_secret_keys,
    }))
}

#[expect(
    clippy::too_many_arguments,
    reason = "cache context preserves distinct execution inputs"
)]
fn build_task_context(
    project_dir: &Path,
    workspace_contract: Option<&WorkspaceCacheContract>,
    dependency_identities: &[TaskDependencyIdentity],
    script_name: &str,
    env_mode: Option<&str>,
    extra_args: &[String],
    bin_hint: &lpm_runner::bin_path::ManagedRuntimeHint,
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    session: Option<Arc<lpm_auth::SessionManager>>,
    command_preference: CommandPreference,
    with_patterns: bool,
    json_output: bool,
) -> Result<Option<CacheContext>, LpmError> {
    let Some(contract) = evaluate_non_fs_cache_contract(
        project_dir,
        workspace_contract,
        dependency_identities,
        script_name,
        env_mode,
        extra_args,
        bin_hint,
        lpm_config,
        command_preference,
        with_patterns,
    )?
    else {
        return Ok(None);
    };

    let config_ref = lpm_config.or(contract.owned_config.as_ref());
    let Some(runtime) = TaskRuntimeIdentity::capture(
        project_dir,
        std::ffi::OsStr::new(&contract.child_path),
        TaskRuntimeScope {
            workspace_root: &contract.key_root,
            project_variables: &contract.project_variables,
        },
        &TASK_RUNTIME_VERSIONS,
    ) else {
        tracing::warn!(
            "the runtime of task '{}' changed or could not be identified; not using the cache for it",
            lpm_common::sanitize_terminal_inline(script_name)
        );
        return Ok(None);
    };

    let dotenv_failed = std::cell::Cell::new(false);
    let dotenv_hmac_check = std::cell::Cell::new(None);
    let cache_snapshot = lpm_task::hasher::compute_cache_key_snapshot_with_workspace_contract(
        project_dir,
        workspace_contract.map(|c| &c.fingerprint),
        &contract.dependency_pairs,
        &contract.command,
        extra_args,
        runtime.identities(),
        &contract.cache_inputs,
        &contract.child_env,
        &contract.package_json,
        &|listing| {
            dotenv_digest(
                contract.is_protected,
                contract.cache_hmac_key.as_ref(),
                listing,
            )
            .inspect_err(|_| dotenv_failed.set(true))
            .map(|(digest, check)| {
                if let Some(check) = check {
                    dotenv_hmac_check.set(Some(check));
                }
                digest
            })
        },
    );
    let cache_snapshot = match cache_snapshot {
        Ok(snapshot) => snapshot,
        // The user never named these files, so one LPM can't read isn't a
        // reason to refuse the run.
        Err(error) if matches!(&error, LpmError::Task(msg) if msg.contains("local dependency")) => {
            tracing::warn!(
                "not using the cache for task '{}': {error}; remove build artifacts from the local dependency or set `cache: false` for this task in lpm.json",
                lpm_common::sanitize_terminal_inline(script_name)
            );
            return Ok(None);
        }
        Err(error)
            if contract.cache_inputs.package_files_except.is_some() || dotenv_failed.get() =>
        {
            tracing::warn!(
                "not using the cache for task '{}': {error}; set `inputs` in lpm.json to the files it reads",
                lpm_common::sanitize_terminal_inline(script_name)
            );
            return Ok(None);
        }
        Err(error) => return Err(error),
    };

    if let Some(snapshot) = &contract.schema_snapshot {
        snapshot
            .verify_dependencies()
            .map_err(|error| LpmError::EnvValidation(error.to_string()))?;
    }
    // Outputs and logs built with personal overrides or hidden Vault values —
    // or by any task that depends on such a task — stay on this computer:
    // artifacts may embed them, so they never enter or leave the remote cache.
    let has_private_dotenv_files = cache_snapshot.has_private_dotenv_files && contract.is_protected;
    let local_only = contract.personal_overrides > 0
        || contract.has_project_overrides
        || contract.has_hidden_values
        || has_private_dotenv_files
        || any_local_only(dependency_identities);
    let remote_cache = if local_only {
        if crate::commands::remote_cache::remote_cache_requested(config_ref) {
            if !contract.hidden_vault_keys.is_empty() {
                static HIDDEN_SHOWN: AtomicBool = AtomicBool::new(false);
                announce_once(&HIDDEN_SHOWN, || {
                    format_hidden_remote_cache_notice(script_name, &contract.hidden_vault_keys)
                });
            } else if contract.personal_overrides > 0 || contract.has_project_overrides {
                static SHOWN: AtomicBool = AtomicBool::new(false);
                announce_once(&SHOWN, || {
                    format!(
                        "the remote cache is off for tasks of a project with personal overrides on {}, and for the tasks that depend on them",
                        lpm_runner::dotenv::THIS_MACHINE
                    )
                });
            } else if has_private_dotenv_files {
                static SHOWN: AtomicBool = AtomicBool::new(false);
                announce_once(&SHOWN, || {
                    "the remote cache is off for tasks of a protected project with `.env` files Git doesn't track, and for the tasks that depend on them".to_string()
                });
            }
        }
        tracing::debug!(
            "task '{}' uses values only this computer has, or depends on a task that does; not using the remote cache for it",
            lpm_common::sanitize_terminal_inline(script_name)
        );
        None
    } else {
        crate::commands::remote_cache::client_from_config(config_ref, session)
    };
    let missing_cache_env_warning =
        remote_cache.is_some() && contract.task_config.cache_env.is_none();
    if missing_cache_env_warning && !json_output {
        crate::commands::remote_cache::warn_task_without_cache_env(script_name);
    }
    if !json_output && !cache_snapshot.unmatched_input_globs.is_empty() {
        let task = lpm_common::sanitize_terminal_inline(script_name);
        for pattern in &cache_snapshot.unmatched_input_globs {
            let safe_pattern = lpm_common::sanitize_terminal_inline(pattern);
            eprintln!(
                "lpm: warning: task '{task}' input pattern `{safe_pattern}` matched no files"
            );
        }
    }
    Ok(Some(CacheContext {
        script_name: script_name.to_owned(),
        command_preference,
        task_config: contract.task_config,
        cache_key: cache_snapshot.key,
        keyed_entries: contract.keyed_entries,
        command: contract.command,
        env_vars: contract.env_vars,
        inherited_env: contract.inherited_env,
        remote_cache,
        workspace_validation: workspace_contract.map(|c| c.validation.clone()),
        input_validation: cache_snapshot.validation,
        captured_at: std::time::SystemTime::now(),
        runtime: RuntimeCheck {
            bin_hint: bin_hint.clone(),
            identity: runtime,
        },
        schema_snapshot: contract.schema_snapshot,
        dependencies: dependency_identities.to_vec(),
        local_only,
        key_root: contract.key_root,
        pattern_set: contract.pattern_set,
        non_fs_contract_digest: contract.non_fs_contract_digest,
        dotenv_files: cache_snapshot.dotenv_files,
        has_private_dotenv_files: cache_snapshot.has_private_dotenv_files,
        may_change_unseen: cache_snapshot.may_change_unseen,
        is_protected: contract.is_protected,
        dotenv_hmac_check: dotenv_hmac_check.get(),
        unmatched_input_globs: cache_snapshot.unmatched_input_globs,
        missing_cache_env_warning,
        declared_secret_keys: contract.declared_secret_keys,
    }))
}

/// Formats the one-time notice shown when a task receives hidden Vault values
/// and is kept local-only for remote caching. Names keys only, never values.
fn format_hidden_remote_cache_notice(
    script_name: &str,
    hidden_keys: &std::collections::BTreeSet<String>,
) -> String {
    const MAX_NAMED_KEYS: usize = 8;
    let task = lpm_common::sanitize_terminal_inline(script_name);
    let mut shown: Vec<String> = hidden_keys
        .iter()
        .take(MAX_NAMED_KEYS)
        .map(|key| lpm_common::sanitize_terminal_inline(key).into_owned())
        .collect();
    let remaining = hidden_keys.len().saturating_sub(shown.len());
    if remaining > 0 {
        shown.push(format!("and {remaining} more"));
    }
    format!(
        "task '{task}' receives hidden Vault key(s) ({}), so it and tasks that depend on it use the local cache only; set `tasks.{task}.vaultEnv` to list only the public Vault keys it needs to enable remote caching",
        shown.join(", ")
    )
}

fn mask_cache_hit(
    mut hit: lpm_task::cache::CacheHit,
    pattern_set: Option<&Arc<lpm_common::secret_mask::PatternSet>>,
) -> lpm_task::cache::CacheHit {
    if let std::borrow::Cow::Owned(masked) =
        lpm_common::secret_mask::mask_str_with_active(pattern_set, &hit.stdout)
    {
        hit.stdout = masked;
    }
    if let std::borrow::Cow::Owned(masked) =
        lpm_common::secret_mask::mask_str_with_active(pattern_set, &hit.stderr)
    {
        hit.stderr = masked;
    }
    hit
}

fn is_default_injected_pnpm_verify_deps_env(
    key: &std::ffi::OsStr,
    value: &std::ffi::OsStr,
) -> bool {
    let key_matches = if cfg!(windows) {
        key.eq_ignore_ascii_case(lpm_runner::script::PNPM_VERIFY_DEPS_BEFORE_RUN_ENV)
    } else {
        key == lpm_runner::script::PNPM_VERIFY_DEPS_BEFORE_RUN_ENV
    };
    key_matches && value == "false"
}

fn is_cron_runtime_env(key: &std::ffi::OsStr) -> bool {
    let bytes = key.as_encoded_bytes();
    if cfg!(windows) {
        bytes.eq_ignore_ascii_case(b"LPM_CRON")
            || bytes
                .get(..9)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"LPM_CRON_"))
    } else {
        bytes == b"LPM_CRON" || bytes.starts_with(b"LPM_CRON_")
    }
}

fn is_internal_lpm_marker_env(key: &std::ffi::OsStr) -> bool {
    if lpm_vault::override_marker::names_the_marker(key) {
        return true;
    }
    [
        lpm_runner::script::LPM_VERIFY_ACTIVE_ENV,
        lpm_runner::script::LPM_DEPS_VERIFIED_ENV,
        lpm_runner::script::LPM_PM_POLICY_WARNED_ENV,
        lpm_runner::script::LPM_INTERNAL_NESTED_PM_TRANSLATED_ENV,
        lpm_runner::bin_path::LPM_INTERNAL_INJECTED_NODE_PATH_ENV,
        lpm_runner::dotenv::LPM_INJECTED_ENV_MANIFEST,
        lpm_runner::override_marker::ACTIVE_TASK_RUN_IDS_ENV,
    ]
    .iter()
    .any(|name| {
        if cfg!(windows) {
            key.eq_ignore_ascii_case(name)
        } else {
            key == *name
        }
    })
}

/// Internal LPM TS runtime variables that hold absolute checkout paths and
/// must not split portable task cache keys across git worktrees.
fn is_portable_worktree_path_env(key: &std::ffi::OsStr) -> bool {
    [
        "LPM_TS_RUNTIME_PROJECT_DIR",
        "LPM_TS_RUNTIME_WORKSPACE_ROOT",
        "LPM_TS_RUNTIME_CACHE_DIR",
        "npm_execpath",
        "npm_node_execpath",
        "npm_config_user_agent",
    ]
    .iter()
    .any(|name| {
        if cfg!(windows) {
            key.eq_ignore_ascii_case(name)
        } else {
            key == *name
        }
    })
}

/// The variables that name the directory a command was run from.
fn is_invocation_directory(key: &std::ffi::OsStr) -> bool {
    ["INIT_CWD", "PWD", "OLDPWD"].iter().any(|name| {
        if cfg!(windows) {
            key.eq_ignore_ascii_case(name)
        } else {
            key == *name
        }
    })
}

/// The directory that portable cache keys name paths from: the workspace
/// root, or the project itself outside a workspace.
fn cache_key_root(
    project_dir: &Path,
    workspace_contract: Option<&WorkspaceCacheContract>,
) -> PathBuf {
    if let Some(contract) = workspace_contract {
        return contract.root.clone();
    }
    lpm_workspace::find_workspace_root(project_dir)
        .ok()
        .flatten()
        .unwrap_or_else(|| project_dir.to_path_buf())
}

#[expect(
    clippy::too_many_arguments,
    reason = "cache context preserves distinct execution inputs"
)]
pub(crate) fn prepare_cache_context_with_config(
    project_dir: &Path,
    workspace_contract: Option<&WorkspaceCacheContract>,
    dependency_identities: &[TaskDependencyIdentity],
    script_name: &str,
    env_mode: Option<&str>,
    extra_args: &[String],
    bin_hint: &lpm_runner::bin_path::ManagedRuntimeHint,
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    session: Option<Arc<lpm_auth::SessionManager>>,
    json_output: bool,
) -> Result<Option<CacheContext>, LpmError> {
    build_task_context(
        project_dir,
        workspace_contract,
        dependency_identities,
        script_name,
        env_mode,
        extra_args,
        bin_hint,
        lpm_config,
        session,
        CommandPreference::Task,
        true,
        json_output,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "cache context preserves distinct execution inputs"
)]
pub(super) fn prepare_package_script_cache_context(
    project_dir: &Path,
    workspace_contract: Option<&WorkspaceCacheContract>,
    script_name: &str,
    env_mode: Option<&str>,
    extra_args: &[String],
    bin_hint: &lpm_runner::bin_path::ManagedRuntimeHint,
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    session: Option<Arc<lpm_auth::SessionManager>>,
    json_output: bool,
) -> Result<Option<CacheContext>, LpmError> {
    build_task_context(
        project_dir,
        workspace_contract,
        &[],
        script_name,
        env_mode,
        extra_args,
        bin_hint,
        lpm_config,
        session,
        CommandPreference::PackageScript,
        true,
        json_output,
    )
}

pub(crate) fn try_cache_hit_with_context(
    project_dir: &Path,
    ctx: &CacheContext,
) -> Result<CacheLookupOutcome, LpmError> {
    let check = HitCheck::new(project_dir, ctx);
    let restored = lpm_task::cache::restore_cache_for_task_if(
        &ctx.cache_key,
        project_dir,
        &ctx.script_name,
        &ctx.task_config.outputs,
        |meta| check.verdict(meta, Source::Local, Check::Early) == Verdict::Use,
        |meta| check.still_applies(meta, Source::Local),
    );
    check.reported()?;
    match restored {
        Ok(LocalRestore::Hit(hit)) => {
            let parent_claim_dirs = lpm_runner::override_marker::inherited_child_outputs_dirs();
            lpm_task::cache::write_child_claimed_outputs(
                &parent_claim_dirs,
                project_dir,
                &hit.restored_files,
                &hit.restored_empty_dirs,
            );
            return Ok(CacheLookupOutcome::Hit(mask_cache_hit(
                hit,
                ctx.pattern_set.as_ref(),
            )));
        }
        Ok(LocalRestore::Conflict(paths)) => {
            return Ok(CacheLookupOutcome::Conflict(
                paths.iter().map(|p| pattern_spelling(p)).collect(),
            ));
        }
        Ok(LocalRestore::Declined) => return Ok(CacheLookupOutcome::Miss),
        Ok(LocalRestore::Missing) => {}
        Err(error) => {
            tracing::warn!(
                "local task cache entry {} is invalid; treating it as a miss: {error}",
                ctx.cache_key
            );
        }
    }

    let Some(remote_cache) = &ctx.remote_cache else {
        return Ok(CacheLookupOutcome::Miss);
    };
    if !cache_context_is_unchanged(ctx)? {
        return Ok(CacheLookupOutcome::Miss);
    }
    // A remote hit also fills the local cache, from the downloaded artifact,
    // as an entry turned down for a folder that has an env project now does:
    // the next lookup turns it down there, without a download, until the
    // folder has none again or a run replaces it.
    let remote = crate::commands::remote_cache::try_restore_for_task(
        remote_cache,
        &ctx.cache_key,
        project_dir,
        &ctx.script_name,
        &ctx.task_config.outputs,
        |meta| match check.verdict(meta, Source::Remote, Check::Early) {
            Verdict::Use => crate::commands::remote_cache::Applies::Yes,
            Verdict::NotNow => crate::commands::remote_cache::Applies::NotNow,
            Verdict::Never => crate::commands::remote_cache::Applies::Never,
        },
        |meta| check.still_applies(meta, Source::Remote),
    );
    check.reported()?;
    match remote {
        LocalRestore::Hit(hit) => {
            let parent_claim_dirs = lpm_runner::override_marker::inherited_child_outputs_dirs();
            lpm_task::cache::write_child_claimed_outputs(
                &parent_claim_dirs,
                project_dir,
                &hit.restored_files,
                &hit.restored_empty_dirs,
            );
            Ok(CacheLookupOutcome::Hit(mask_cache_hit(
                hit,
                ctx.pattern_set.as_ref(),
            )))
        }
        LocalRestore::Conflict(paths) => Ok(CacheLookupOutcome::Conflict(
            paths.iter().map(|p| pattern_spelling(p)).collect(),
        )),
        LocalRestore::Declined | LocalRestore::Missing => Ok(CacheLookupOutcome::Miss),
    }
}

/// Where a cache entry a hit checks comes from.
#[derive(Clone, Copy)]
enum Source {
    /// This computer's cache, which only this computer's runs fill.
    Local,
    /// A remote cache, whose entries name only folders below the one the
    /// key names paths from.
    Remote,
}

/// What a hit does with an entry, once the folders it names are checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// Use it: each folder still stands.
    Use,
    /// Not now: one has an env project, or is found from where its `lpm`
    /// started no more, so the task runs.
    NotNow,
    /// Never: it names folders as no entry this version stores does, or
    /// this `lpm` couldn't tell the ones above it about them.
    Never,
}

/// What a hit checks of an entry beyond its key: that each folder an `lpm`
/// the task started found no env project for still has none and is found
/// as it was (see [`folders::FolderCheck::first_changed`]), before anything
/// else of the entry is read and again once its outputs are staged, and
/// that the task's execution context is unchanged then too.
struct HitCheck<'a> {
    ctx: &'a CacheContext,
    folders: folders::FolderCheck,
    /// The canonical [`CacheContext::key_root`], unless it's gone, looked
    /// up for the first remote entry that names a folder.
    key_root: std::cell::OnceCell<Option<PathBuf>>,
    /// The folders the first check of an entry resolved, which the second
    /// check of the same entry uses again.
    resolved: std::cell::RefCell<
        Option<(
            Vec<lpm_task::cache::FolderWithoutEnvProject>,
            Vec<FoundFolder>,
        )>,
    >,
    /// Why the `lpm` processes above couldn't be told about a folder.
    unreported: std::cell::RefCell<Option<String>>,
}

/// A folder an entry names, as it resolved here.
type FoundFolder = lpm_runner::override_marker::FolderWithoutEnvProject;

/// Which check of an entry a hit makes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Check {
    /// Once its metadata is read, before anything else of it is.
    Early,
    /// Once its outputs are staged, right before they're used. Only this
    /// one tells the `lpm` processes above about the entry's folders, so an
    /// entry turned down after its first check tells them nothing.
    Final,
}

impl<'a> HitCheck<'a> {
    fn new(project_dir: &Path, ctx: &'a CacheContext) -> Self {
        Self {
            ctx,
            folders: folders::FolderCheck::new(project_dir),
            key_root: std::cell::OnceCell::new(),
            resolved: std::cell::RefCell::new(None),
            unreported: std::cell::RefCell::new(None),
        }
    }

    /// What to do with the entry `meta` describes. Its final check tells
    /// every `lpm` above this one about each folder it names, as the `lpm`
    /// that found no env project there did, since what this one reuses
    /// depends on it.
    fn verdict(&self, meta: &lpm_task::cache::CacheMeta, source: Source, check: Check) -> Verdict {
        let named = &meta.folders_without_env_project;
        if named.is_empty() {
            return Verdict::Use;
        }
        let within = match source {
            Source::Local => None,
            Source::Remote => match self
                .key_root
                .get_or_init(|| std::fs::canonicalize(&self.ctx.key_root).ok())
            {
                Some(key_root) => Some(key_root.as_path()),
                None => return Verdict::Never,
            },
        };
        let mut resolved = self.resolved.borrow_mut();
        let found = match &*resolved {
            Some((resolved_from, found)) if resolved_from == named => found,
            _ => match self.folders.resolve(named, within) {
                Ok(found) => &resolved.insert((named.clone(), found)).1,
                Err(Unstood::Changed) => return Verdict::NotNow,
                Err(Unstood::Malformed) => return Verdict::Never,
            },
        };
        if self.folders.first_changed(found).is_some() {
            return Verdict::NotNow;
        }
        if check == Check::Final {
            for found in found {
                if let Err(error) =
                    lpm_vault::override_marker::report_folder_without_env_project(found)
                {
                    self.unreported.replace(Some(error));
                    return Verdict::Never;
                }
            }
        }
        Verdict::Use
    }

    /// Whether the entry `meta` describes still holds what the task would
    /// build now, once its outputs are staged.
    fn still_applies(
        &self,
        meta: &lpm_task::cache::CacheMeta,
        source: Source,
    ) -> Result<bool, LpmError> {
        Ok(execution_context_is_unchanged(self.ctx)?
            && self.verdict(meta, source, Check::Final) == Verdict::Use)
    }

    /// Fails as a read that couldn't be reported fails, when a folder
    /// couldn't be.
    fn reported(&self) -> Result<(), LpmError> {
        match self.unreported.take() {
            Some(error) => Err(lpm_runner::dotenv::vault_error(LpmError::Task)(error)),
            None => Ok(()),
        }
    }
}

/// Whether the task's inputs and the runtimes its key names are unchanged.
/// Checked before a restore replaces outputs and before a result is published,
/// since a download or the task's own run can take long enough for either to
/// change.
fn execution_context_is_unchanged(context: &CacheContext) -> Result<bool, LpmError> {
    Ok(cache_context_is_unchanged(context)? && context.runtime.is_unchanged()?)
}

fn cache_context_is_unchanged(context: &CacheContext) -> Result<bool, LpmError> {
    if context
        .schema_snapshot
        .as_ref()
        .is_some_and(|snapshot| snapshot.verify_dependencies().is_err())
    {
        return Ok(false);
    }
    if let Some(validation) = &context.workspace_validation
        && !validation.is_unchanged()?
    {
        return Ok(false);
    }
    if !context.input_validation.is_unchanged()? {
        return Ok(false);
    }
    dependency_outputs_are_unchanged(&context.dependencies)
}

fn dependency_outputs_are_unchanged(
    dependencies: &[TaskDependencyIdentity],
) -> Result<bool, LpmError> {
    let mut pending = Vec::with_capacity(dependencies.len());
    pending.extend(
        dependencies
            .iter()
            .map(|dependency| dependency.node.as_ref()),
    );
    let mut visited = HashSet::with_capacity(pending.len());

    while let Some(identity) = pending.pop() {
        if !visited.insert(identity as *const CompletedTaskCacheIdentity) {
            continue;
        }
        if let Some(validation) = &identity.output_validation {
            if !validation.is_unchanged()? {
                return Ok(false);
            }
            continue;
        }
        pending.extend(
            identity
                .dependencies
                .iter()
                .map(|dependency| dependency.as_ref()),
        );
    }
    Ok(true)
}

/// The identity of the outputs a hit on an entry naming `folders` restored,
/// for the tasks that depend on it.
pub(crate) fn complete_task_cache_identity(
    project_dir: &Path,
    script_name: &str,
    context: &CacheContext,
    folders: &[lpm_task::cache::FolderWithoutEnvProject],
) -> Option<Arc<CompletedTaskCacheIdentity>> {
    match CompletedTaskCacheIdentity::capture(project_dir, context, folders) {
        Ok(identity) => Some(identity),
        Err(error) => {
            tracing::warn!(
                "failed to validate outputs for successful task '{}': {error}",
                lpm_common::sanitize_terminal_inline(script_name)
            );
            None
        }
    }
}

fn record_unpublished_owned_outputs(request: &CacheStoreRequest<'_>, expected: &CacheContext) {
    if let PreExecutionSnapshotState::Captured { snapshot, .. } = request.pre_outputs
        && !expected.task_config.outputs.is_empty()
    {
        let child_claimed = request
            .task
            .child_outputs_dir()
            .map(|dir| lpm_task::cache::read_child_claimed_outputs(&dir, request.project_dir))
            .unwrap_or_default();
        let parent_claim_dirs = lpm_runner::override_marker::inherited_child_outputs_dirs();
        let _ = lpm_task::cache::record_uncached_task_outputs(
            request.project_dir,
            request.script_name,
            &expected.task_config.outputs,
            snapshot,
            &child_claimed,
            &parent_claim_dirs,
        );
    }
}

/// Store a successful task's outputs, unless an `lpm` it started read
/// what its key doesn't hold: another env project, whose values and
/// personal overrides can change without changing the key, or a change to
/// overrides. Then neither cache keeps it. That `lpm` told every `lpm` above
/// this one itself. Returns the outputs' identity for the tasks that depend
/// on it, when they may use them under a key.
pub(crate) fn try_cache_store_with_context(
    request: CacheStoreRequest<'_>,
    expected: &CacheContext,
) -> CacheStoreOutcome {
    let script_name = request.script_name;
    let folders = match judge(&request, expected)
        .and_then(|folders| still_standing(request.project_dir, folders))
    {
        Ok(folders) => folders,
        Err(unkeyed) => {
            record_unpublished_owned_outputs(&request, expected);
            say_not_cached(script_name, unkeyed, request.task.unwatched());
            return CacheStoreOutcome {
                identity: None,
                warnings: Vec::new(),
            };
        }
    };
    match store_cache_with_context(&request, expected, &folders) {
        Ok(outcome) => outcome,
        Err(error) => {
            record_unpublished_owned_outputs(&request, expected);
            tracing::warn!(
                "failed to publish cache for successful task '{}': {error}",
                lpm_common::sanitize_terminal_inline(script_name)
            );
            CacheStoreOutcome {
                identity: None,
                warnings: Vec::new(),
            }
        }
    }
}

/// Say, once a command, that a task isn't cached because of what an lpm it
/// started used, or because it had no marker of its own (`unwatched` says
/// why), and for each task under `--verbose`.
fn say_not_cached(script_name: &str, unkeyed: Unkeyed, unwatched: Option<&str>) {
    static SHOWN: AtomicBool = AtomicBool::new(false);
    const NOT_CACHED_ALWAYS: &str = "if it always does, set `cache` to false for it in lpm.json";
    const NOT_CACHED_WHEN_IT_ALWAYS: &str =
        "if the task always does this, set `cache` to false for it in lpm.json";
    let reason = match unkeyed {
        Unkeyed::Changed => format!(
            "an lpm it started changed, or may have changed, an env project's personal overrides or other newer data; {NOT_CACHED_ALWAYS}"
        ),
        Unkeyed::Used => format!(
            "an lpm it started used another env project or environment, or values or personal overrides other than those its cache key holds; {NOT_CACHED_ALWAYS}"
        ),
        Unkeyed::EveryEnvironment => "an lpm it started read every environment of an env project, as `lpm env ls` and `lpm env check` without `--env` do, while its cache key holds one; `lpm env check --env` with the task's environment keeps it cached".to_owned(),
        Unkeyed::Untold => "an lpm it started couldn't make the marker a task of its own reports to, so what that task used can't be told; check the temporary folder".to_owned(),
        Unkeyed::Unlisted => "the marker that the lpm processes it started report to was gone or couldn't be read once it ended, as when a task empties the temporary folder".to_owned(),
        Unkeyed::Foreign(file) => format!(
            "the marker that the lpm processes it started report to holds a file no lpm adds, `{}`",
            lpm_common::sanitize_terminal_inline(&file)
        ),
        Unkeyed::Unreachable(folder) => format!(
            "an lpm it started found no env project for {}, which a cache entry can't name from the task's own folder, as it can't name one on another drive or one whose name holds `\\` or `:`, so a later run couldn't check that folder still has none; {NOT_CACHED_WHEN_IT_ALWAYS}",
            lpm_common::sanitize_terminal_inline(&folder.display().to_string())
        ),
        Unkeyed::UnreachableStart(start) => format!(
            "an lpm it started in {}, which a cache entry can't name from the task's own folder, as it can't name one on another drive or one whose name holds `\\` or `:`, found no env project for its folder, so a later run couldn't check that a look from there still finds it; {NOT_CACHED_WHEN_IT_ALWAYS}",
            lpm_common::sanitize_terminal_inline(&start.display().to_string())
        ),
        Unkeyed::UnnamedFolder => format!(
            "an lpm it started found no env project for a folder whose path, or that of the folder it started in, isn't UTF-8, which a cache entry can't name; {NOT_CACHED_WHEN_IT_ALWAYS}"
        ),
        Unkeyed::FolderChanged(folder) => format!(
            "an lpm it started found no env project for {}, which has one now, or which a look from where that lpm started finds another way, so what it built may already be out of date",
            lpm_common::sanitize_terminal_inline(&folder.display().to_string())
        ),
        Unkeyed::LateFolder => format!(
            "an lpm it left running found no env project for one more folder once the cache had taken its outputs, which may depend on that; {NOT_CACHED_ALWAYS}"
        ),
        Unkeyed::Unfinished(file) => format!(
            "an lpm it left running was still adding `{}` to the marker that the lpm processes it started report to, or one that was stopped left it there",
            lpm_common::sanitize_terminal_inline(&file)
        ),
        Unkeyed::TooManyFolders => format!(
            "the lpm processes it started found no env project for more than {} folders, more than a cache entry keeps; {NOT_CACHED_WHEN_IT_ALWAYS}",
            lpm_runner::override_marker::MAX_FOLDERS_WITHOUT_ENV_PROJECT
        ),
        Unkeyed::Unwatched => format!(
            "lpm couldn't make the marker that the lpm processes it starts report to ({}); check the temporary folder",
            lpm_common::sanitize_terminal_inline(unwatched.unwrap_or_default())
        ),
    };
    let script_name = lpm_common::sanitize_terminal_inline(script_name);
    announce_once(&SHOWN, || {
        format!(
            "task '{script_name}' isn't cached: {reason} (`lpm --verbose` names each task this keeps out of the cache)"
        )
    });
    tracing::debug!("task '{script_name}' isn't cached: {reason}");
}

/// Say that the remote cache gets no entry for `script_name`, an `lpm` it
/// started found no env project for a folder outside the project, or its
/// workspace, in: the entry names that folder.
fn say_kept_on_this_computer(script_name: &str) {
    static SHOWN: AtomicBool = AtomicBool::new(false);
    let script_name = lpm_common::sanitize_terminal_inline(script_name);
    let here = lpm_runner::dotenv::THIS_MACHINE;
    announce_once(&SHOWN, || {
        format!(
            "task '{script_name}' is cached on {here} only: an lpm it started found no env project for a folder outside the project or its workspace, which its cache entry names, so the remote cache doesn't get it (`lpm --verbose` names each task this keeps off the remote cache)"
        )
    });
    tracing::debug!(
        "task '{script_name}' is cached on {here} only: an lpm it started found no env project for a folder outside the project or its workspace"
    );
}

/// Print the notice `shown` stands for once a command, however many tasks
/// it concerns.
fn announce_once(shown: &AtomicBool, notice: impl FnOnce() -> String) {
    if !shown.swap(true, Ordering::Relaxed) {
        eprintln!("lpm: {}", notice());
    }
}

/// A marker of its own for a cached task about to start.
pub(crate) fn watch_task() -> Result<lpm_runner::override_marker::TaskMarker, LpmError> {
    lpm_runner::override_marker::TaskMarker::watch()
        .map_err(lpm_runner::dotenv::vault_error(LpmError::Task))
}

fn warn_execution_context_changed(script_name: &str, expected: &CacheContext) {
    let script_name = lpm_common::sanitize_terminal_inline(script_name);
    match expected
        .input_validation
        .first_file_also_matched_by_outputs(&expected.task_config.outputs)
    {
        Ok(Some(path)) => tracing::warn!(
            "task '{script_name}' writes {}, which its cache inputs also match, so it is never reused from the cache; set `inputs` in lpm.json to leave out generated files",
            lpm_common::sanitize_terminal_inline(&pattern_spelling(&path))
        ),
        _ => match expected
            .input_validation
            .first_package_file_changed_since(expected.captured_at)
        {
            Ok(Some(path)) => {
                // Ignoring a file among the sources doesn't leave it out.
                let ignore = if lpm_task::package_files::holds_source(&path) {
                    ""
                } else {
                    " ignore it in Git,"
                };
                tracing::warn!(
                    "{} changed while task '{script_name}' ran, so its result isn't cached; if the task writes it, list it in `outputs`,{ignore} or set `inputs` in lpm.json",
                    lpm_common::sanitize_terminal_inline(&pattern_spelling(&path))
                );
            }
            _ => tracing::warn!(
                "task cache contract, inputs, dependencies, or runtime changed while task '{script_name}' ran; skipping cache publication"
            ),
        },
    }
}

/// `path`, relative to the project, spelled as `inputs` and `outputs`
/// patterns spell paths, with `/` on every platform.
fn pattern_spelling(path: &Path) -> String {
    path.components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// What the task's `lpm` processes reported, when its key holds all of it:
/// the folders they found no env project for, as its entry names them.
fn judge(request: &CacheStoreRequest<'_>, expected: &CacheContext) -> Result<TaskFolders, Unkeyed> {
    request
        .task
        .judge(&expected.keyed_entries)
        .and_then(|keyed| {
            folders::name_from_task(
                request.project_dir,
                &expected.key_root,
                &keyed.folders_without_env_project,
            )
        })
}

/// `folders`, when each still stands as the first hit of the entry would
/// find it, since a folder that got an env project while the task ran, or
/// that a look from where its `lpm` started finds no more, makes an entry no
/// hit uses.
fn still_standing(project_dir: &Path, folders: TaskFolders) -> Result<TaskFolders, Unkeyed> {
    if folders.named.is_empty() {
        return Ok(folders);
    }
    let check = folders::FolderCheck::new(project_dir);
    let found = check
        .resolve(&folders.named, None)
        .map_err(|_| Unkeyed::FolderChanged(project_dir.to_owned()))?;
    match check.first_changed(&found) {
        Some(changed) => Err(Unkeyed::FolderChanged(changed.folder.clone())),
        None => Ok(folders),
    }
}

/// Store the task's outputs, its entry keeping `folders`, which an `lpm` it
/// started found no env project for (see [`judge`]).
fn store_cache_with_context(
    request: &CacheStoreRequest<'_>,
    expected: &CacheContext,
    folders: &TaskFolders,
) -> Result<CacheStoreOutcome, LpmError> {
    let empty_outcome = || CacheStoreOutcome {
        identity: None,
        warnings: Vec::new(),
    };
    // This rereads what the input snapshot doesn't cover, such as vault values
    // and lpm.json, from disk and the vault rather than from the run's earlier
    // reads. The execution context is checked after it, so that one check also
    // covers the time the rereading took.
    let fresh_vault_reads = lpm_runner::env_access::fresh_vault_reads();
    let current = match evaluate_non_fs_cache_contract(
        request.project_dir,
        request.workspace_contract,
        &expected.dependencies,
        request.script_name,
        request.env_mode,
        request.extra_args,
        request.bin_hint,
        None,
        expected.command_preference,
        false,
    )? {
        Some(current) => current,
        None => {
            record_unpublished_owned_outputs(request, expected);
            return Ok(empty_outcome());
        }
    };
    drop(fresh_vault_reads);
    if current.keyed_entries != expected.keyed_entries {
        record_unpublished_owned_outputs(request, expected);
        tracing::warn!(
            "the env project, environment, stored values or personal overrides of task '{}' changed while it ran; skipping cache publication",
            lpm_common::sanitize_terminal_inline(request.script_name)
        );
        return Ok(empty_outcome());
    }
    if !execution_context_is_unchanged(expected)? {
        record_unpublished_owned_outputs(request, expected);
        warn_execution_context_changed(request.script_name, expected);
        return Ok(empty_outcome());
    }
    let changed_unseen = expected.may_change_unseen
        && build_task_context(
            request.project_dir,
            request.workspace_contract,
            &expected.dependencies,
            request.script_name,
            request.env_mode,
            request.extra_args,
            request.bin_hint,
            None,
            None,
            expected.command_preference,
            false,
            true,
        )?
        .is_none_or(|current| current.cache_key != expected.cache_key);
    let dotenv_privacy_changed =
        if !expected.dotenv_files.is_empty() && (expected.is_protected || current.is_protected) {
            let current_private = lpm_task::package_files::has_private_dotenv_files(
                request.project_dir,
                &expected.dotenv_files,
            );
            if current_private != expected.has_private_dotenv_files {
                true
            } else if current_private && current.is_protected {
                let current_tag = match current.cache_hmac_key.as_ref() {
                    Some(key) => Some(lpm_vault::protection_records::fingerprint_env_files(
                        key,
                        b"lpm-dotenv-hmac-check-v1",
                    )),
                    None => lpm_vault::protection_records::get_or_create_cache_hmac_key()
                        .ok()
                        .map(|key| {
                            lpm_vault::protection_records::fingerprint_env_files(
                                &key,
                                b"lpm-dotenv-hmac-check-v1",
                            )
                        }),
                };
                current_tag != expected.dotenv_hmac_check
            } else {
                false
            }
        } else {
            false
        };
    if current.non_fs_contract_digest != expected.non_fs_contract_digest
        || dotenv_privacy_changed
        || changed_unseen
    {
        record_unpublished_owned_outputs(request, expected);
        tracing::warn!(
            "task cache inputs changed while task '{}' ran; skipping cache publication",
            request.script_name
        );
        return Ok(empty_outcome());
    }
    if current.task_config != expected.task_config {
        record_unpublished_owned_outputs(request, expected);
        tracing::warn!(
            "task output contract changed while task '{}' ran; skipping cache publication",
            request.script_name
        );
        return Ok(empty_outcome());
    }

    let empty_snapshot;
    let pre_snapshot = match request.pre_outputs {
        PreExecutionSnapshotState::Captured { snapshot, .. } => snapshot,
        PreExecutionSnapshotState::NotApplicable
        | PreExecutionSnapshotState::UncachedWriter { .. } => {
            if !expected.task_config.outputs.is_empty() {
                tracing::warn!(
                    "skipping cache publication for task '{}' because pre-execution output snapshot was unavailable",
                    lpm_common::sanitize_terminal_inline(request.script_name)
                );
                return Ok(empty_outcome());
            }
            empty_snapshot = lpm_task::cache::PreExecutionOutputSnapshot::default();
            &empty_snapshot
        }
        PreExecutionSnapshotState::Failed { error: err, .. } => {
            let mut warnings = Vec::new();
            warnings.push(serde_json::json!({
                "code": "outputs_snapshot_failed",
                "task": request.script_name,
                "message": err,
            }));
            if !request.json_output {
                let task = lpm_common::sanitize_terminal_inline(request.script_name);
                eprintln!(
                    "lpm: warning: task '{task}' outputs were not cached because pre-execution snapshot failed: {}",
                    lpm_common::sanitize_terminal_inline(err)
                );
            }
            return Ok(CacheStoreOutcome {
                identity: None,
                warnings,
            });
        }
    };

    lpm_task::cache::hold_for_test("storing");
    // An lpm the task left running can report a use until the outputs are
    // taken, and it reports before it uses what it read, so a use reported
    // after this check left nothing in them. What the dependents see of the
    // outputs is taken before it too, rather than once they're stored.
    let output_validation = lpm_task::hasher::capture_task_output_validation(
        request.project_dir,
        &expected.task_config.outputs,
    )?;
    // The entry is written with `folders`, so one reported since isn't in
    // it.
    let still_judged = || {
        judge(request, expected)
            .and_then(|now| {
                if now == *folders {
                    Ok(())
                } else {
                    Err(Unkeyed::LateFolder)
                }
            })
            .err()
    };
    let unkeyed = std::cell::Cell::new(None);
    let child_claimed = request
        .task
        .child_outputs_dir()
        .map(|dir| lpm_task::cache::read_child_claimed_outputs(&dir, request.project_dir))
        .unwrap_or_default();
    let parent_claim_dirs = lpm_runner::override_marker::inherited_child_outputs_dirs();
    let (stored, masked_stdout, masked_stderr, archived_total) =
        lpm_task::cache::store_cache_for_task_with_patterns(
            &expected.cache_key,
            request.project_dir,
            request.script_name,
            &expected.command,
            &expected.task_config.outputs,
            pre_snapshot,
            &child_claimed,
            &parent_claim_dirs,
            request.stdout,
            request.stderr,
            request.duration_ms,
            &folders.named,
            expected.pattern_set.as_ref(),
            &|| {
                let found = still_judged();
                let publishable = found.is_none();
                unkeyed.set(found);
                publishable
            },
        )?;
    let mut warnings = Vec::new();
    if let lpm_task::cache::StoredCacheEntry::SkippedUnowned(unowned_paths) = stored {
        let hint = "narrow outputs to generated files or clean the output directory once so LPM can track them";
        warnings.push(serde_json::json!({
            "code": "outputs_not_cached_unowned",
            "task": request.script_name,
            "paths": unowned_paths,
            "hint": hint,
        }));
        if !request.json_output {
            let task = lpm_common::sanitize_terminal_inline(request.script_name);
            let shown: Vec<String> = unowned_paths
                .iter()
                .take(5)
                .map(|p| lpm_common::sanitize_terminal_inline(p).into_owned())
                .collect();
            let suffix = if unowned_paths.len() > 5 {
                format!(" (+{} more)", unowned_paths.len() - 5)
            } else {
                String::new()
            };
            eprintln!(
                "lpm: warning: task '{task}' outputs were not cached because pre-existing unowned file(s) match outputs: {}{suffix} ({hint})",
                shown.join(", ")
            );
        }
        return Ok(CacheStoreOutcome {
            identity: None,
            warnings,
        });
    }
    if archived_total == 0
        && !expected.task_config.outputs.is_empty()
        && matches!(
            stored,
            lpm_task::cache::StoredCacheEntry::Published(_)
                | lpm_task::cache::StoredCacheEntry::KeptExisting
        )
    {
        warnings.push(serde_json::json!({
            "code": "output_pattern_unmatched",
            "task": request.script_name,
            "patterns": expected.task_config.outputs,
        }));
        if !request.json_output {
            let task = lpm_common::sanitize_terminal_inline(request.script_name);
            let patterns = expected.task_config.outputs.join(", ");
            eprintln!(
                "lpm: warning: task '{task}' output pattern(s) ({}) matched no files",
                lpm_common::sanitize_terminal_inline(&patterns)
            );
        }
    }
    // A kept entry is another run's, which names the same folders, so no
    // check covered this run's outputs, which the dependents use: check
    // them now.
    if matches!(stored, lpm_task::cache::StoredCacheEntry::KeptExisting) {
        unkeyed.set(still_judged());
    }
    if let Some(unkeyed) = unkeyed.take() {
        say_not_cached(request.script_name, unkeyed, request.task.unwatched());
        return Ok(CacheStoreOutcome {
            identity: None,
            warnings,
        });
    }
    lpm_task::cache::hold_for_test("stored");

    // A kept entry is another run's result, which this run's upload checks
    // don't cover.
    if let (Some(remote_cache), lpm_task::cache::StoredCacheEntry::Published(published)) =
        (&expected.remote_cache, stored)
    {
        if folders.outside_key_root {
            say_kept_on_this_computer(request.script_name);
        } else {
            crate::commands::remote_cache::try_store_with_declared_secrets(
                remote_cache,
                published,
                &masked_stdout,
                &masked_stderr,
                request.duration_ms,
                &expected.env_vars,
                &expected.inherited_env,
                &expected.declared_secret_keys,
            );
        }
    }

    tracing::debug!(
        "stored cache for task '{}' (key: {}, stdout: {} bytes)",
        request.script_name,
        expected.cache_key,
        request.stdout.len()
    );
    Ok(CacheStoreOutcome {
        identity: Some(Arc::new(CompletedTaskCacheIdentity {
            value: identity_value(&expected.cache_key, &folders.named),
            output_validation: Some(output_validation),
            dependencies: Vec::new(),
            local_only: expected.local_only,
        })),
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The overlap warning names the file as an `inputs` pattern would, so
    /// it reads the same on Windows, whose paths join with `\`.
    #[test]
    fn a_project_path_is_spelled_with_forward_slashes() {
        let path = Path::new("src").join("generated").join("value.js");
        assert_eq!(pattern_spelling(&path), "src/generated/value.js");
    }

    fn completed_identity(value: &str) -> Arc<CompletedTaskCacheIdentity> {
        Arc::new(CompletedTaskCacheIdentity {
            value: value.into(),
            output_validation: None,
            dependencies: Vec::new(),
            local_only: false,
        })
    }

    #[test]
    fn a_meta_task_over_one_built_with_personal_overrides_stays_on_this_computer() {
        let local = Arc::new(CompletedTaskCacheIdentity {
            value: "local".into(),
            output_validation: None,
            dependencies: Vec::new(),
            local_only: true,
        });
        let dependencies = |node| {
            vec![TaskDependencyIdentity {
                label: "local:generate".into(),
                node,
            }]
        };
        assert!(CompletedTaskCacheIdentity::meta(&dependencies(local)).local_only);
        assert!(
            !CompletedTaskCacheIdentity::meta(&dependencies(completed_identity("shared")))
                .local_only
        );
    }

    fn output_identity(
        value: &str,
        project_dir: &Path,
        output: &str,
        dependencies: Vec<Arc<CompletedTaskCacheIdentity>>,
    ) -> Arc<CompletedTaskCacheIdentity> {
        Arc::new(CompletedTaskCacheIdentity {
            value: value.into(),
            output_validation: Some(
                lpm_task::hasher::capture_task_output_validation(
                    project_dir,
                    &[output.to_string()],
                )
                .unwrap(),
            ),
            dependencies,
            local_only: false,
        })
    }

    fn task_with_dependencies(dependencies: &[&str]) -> lpm_runner::lpm_json::TaskConfig {
        lpm_runner::lpm_json::TaskConfig {
            depends_on: dependencies
                .iter()
                .map(|dependency| (*dependency).to_string())
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn local_dependency_cache_identity_is_chained_into_the_dependent_task() {
        let tasks = HashMap::from([("deploy".into(), task_with_dependencies(&["build"]))]);
        let completed = HashMap::from([("build".into(), completed_identity("build-key"))]);

        let identities =
            resolve_task_dependency_identities("deploy", &tasks, &HashMap::new(), &completed);

        assert_eq!(
            identities.as_deref().map(dependency_identity_pairs),
            Some(vec![("local:build".into(), "build-key".into())])
        );
    }

    #[test]
    fn missing_local_dependency_cache_identity_disables_dependent_caching() {
        let tasks = HashMap::from([("deploy".into(), task_with_dependencies(&["build"]))]);

        let identities =
            resolve_task_dependency_identities("deploy", &tasks, &HashMap::new(), &HashMap::new());

        assert!(identities.is_none());
    }

    #[test]
    fn unavailable_workspace_dependency_identity_disables_only_its_dependent_task() {
        let workspace_dependencies = HashMap::from([("build".into(), None)]);

        let blocked = resolve_task_dependency_identities(
            "build",
            &HashMap::new(),
            &workspace_dependencies,
            &HashMap::new(),
        );
        let independent = resolve_task_dependency_identities(
            "lint",
            &HashMap::new(),
            &workspace_dependencies,
            &HashMap::new(),
        );

        assert!(blocked.is_none());
        assert!(independent.is_some_and(|identities| identities.is_empty()));
    }

    #[test]
    fn output_producing_dependency_is_a_validation_boundary() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join("transitive.txt"), "before").unwrap();
        std::fs::write(project.path().join("direct.txt"), "stable").unwrap();
        let transitive = output_identity("transitive", project.path(), "transitive.txt", vec![]);
        let direct = output_identity("direct", project.path(), "direct.txt", vec![transitive]);
        std::fs::write(project.path().join("transitive.txt"), "after").unwrap();

        let dependencies = vec![TaskDependencyIdentity {
            label: "local:direct".into(),
            node: direct,
        }];
        assert!(dependency_outputs_are_unchanged(&dependencies).unwrap());
    }

    #[test]
    fn meta_dependency_forwards_transitive_output_validation() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join("generated.txt"), "before").unwrap();
        let generated = output_identity("generated", project.path(), "generated.txt", vec![]);
        let meta = Arc::new(CompletedTaskCacheIdentity {
            value: "meta".into(),
            output_validation: None,
            dependencies: vec![generated],
            local_only: false,
        });
        std::fs::write(project.path().join("generated.txt"), "after").unwrap();

        let dependencies = vec![TaskDependencyIdentity {
            label: "local:meta".into(),
            node: meta,
        }];
        assert!(!dependency_outputs_are_unchanged(&dependencies).unwrap());
    }

    #[test]
    fn direct_dependency_outputs_are_rechecked_for_cache_publication() {
        let build = lpm_runner::lpm_json::TaskConfig {
            depends_on: vec!["generate".into()],
            inputs: vec!["build.js".into()],
            ..Default::default()
        };
        let config = lpm_runner::lpm_json::LpmJsonConfig {
            tasks: HashMap::from([(
                "generate".into(),
                lpm_runner::lpm_json::TaskConfig {
                    outputs: vec!["generated/**".into()],
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };

        let inputs = effective_cache_inputs(&build, Some(&config));

        assert_eq!(inputs.globs, vec!["build.js", "generated/**"]);
        assert_eq!(inputs.package_files_except, None);
    }

    #[test]
    fn transitive_dependency_outputs_are_not_materialized_in_each_task() {
        let build = lpm_runner::lpm_json::TaskConfig {
            depends_on: vec!["meta".into()],
            inputs: vec!["build.js".into()],
            ..Default::default()
        };
        let config = lpm_runner::lpm_json::LpmJsonConfig {
            tasks: HashMap::from([
                (
                    "meta".into(),
                    lpm_runner::lpm_json::TaskConfig {
                        depends_on: vec!["generate".into()],
                        ..Default::default()
                    },
                ),
                (
                    "generate".into(),
                    lpm_runner::lpm_json::TaskConfig {
                        outputs: vec!["generated/**".into()],
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        };

        let inputs = effective_cache_inputs(&build, Some(&config));

        assert_eq!(inputs.globs, vec!["build.js"]);
    }

    #[test]
    fn hidden_remote_cache_notice_names_keys_only_and_suggests_vault_env() {
        let keys = std::collections::BTreeSet::from([
            "DATABASE_URL".to_owned(),
            "STRIPE_SECRET_KEY".to_owned(),
        ]);
        let notice = format_hidden_remote_cache_notice("build", &keys);
        assert!(notice.contains("DATABASE_URL"), "{notice}");
        assert!(notice.contains("STRIPE_SECRET_KEY"), "{notice}");
        assert!(notice.contains("tasks.build.vaultEnv"), "{notice}");
        assert!(notice.contains("local cache only"), "{notice}");

        let many: std::collections::BTreeSet<String> =
            (0..12).map(|i| format!("SECRET_{i:02}")).collect();
        let capped = format_hidden_remote_cache_notice("test", &many);
        assert!(capped.contains("and 4 more"), "{capped}");
    }

    #[test]
    fn mask_cache_hit_masks_replayed_stdout_and_stderr() {
        let secret = "replay-cache-secret-112233";
        let patterns = lpm_common::secret_mask::PatternSet::build(&[
            lpm_common::secret_mask::SecretInput::value("REPLAY_SECRET", secret),
        ]);
        let hit = lpm_task::cache::CacheHit {
            meta: lpm_task::cache::CacheMeta {
                version: lpm_task::cache::CACHE_ENTRY_FORMAT_VERSION,
                command: "build".into(),
                cache_key: "deadbeef".into(),
                duration_ms: 5,
                output_file_count: 0,
                output_empty_dirs: Vec::new(),
                folders_without_env_project: Vec::new(),
            },
            stdout: format!("out={secret}"),
            stderr: format!("err={secret}"),
            untracked_outputs: Vec::new(),
            restored_files: Vec::new(),
            restored_empty_dirs: Vec::new(),
        };
        let masked = mask_cache_hit(hit, Some(&patterns));
        assert_eq!(masked.stdout, "out=[hidden:REPLAY_SECRET]");
        assert_eq!(masked.stderr, "err=[hidden:REPLAY_SECRET]");
    }

    #[test]
    fn keyed_values_and_overrides_identities_depend_on_hmac_key() {
        let values = HashMap::from([("PIN".to_owned(), "1234".to_owned())]);
        let plain = lpm_vault::ValuesIdentity::of(&values);
        let key_a = [0x11u8; lpm_vault::protection_records::CACHE_HMAC_LEN];
        let key_b = [0x22u8; lpm_vault::protection_records::CACHE_HMAC_LEN];
        let keyed_a = lpm_vault::ValuesIdentity::of_keyed(&key_a, &values);
        let keyed_b = lpm_vault::ValuesIdentity::of_keyed(&key_b, &values);
        assert_ne!(plain, keyed_a);
        assert_ne!(keyed_a, keyed_b);

        let ov = lpm_vault::OverridesIdentity::of(b"override-bytes");
        assert_ne!(ov, ov.keyed(&key_a));
        assert_ne!(ov.keyed(&key_a), ov.keyed(&key_b));
    }

    #[test]
    fn task_cache_key_ignores_per_run_deps_verified_and_pm_policy_markers() {
        struct MarkerGuard {
            prev_deps: Option<String>,
            prev_pm: Option<String>,
        }
        impl Drop for MarkerGuard {
            fn drop(&mut self) {
                match self.prev_deps.take() {
                    Some(v) => lpm_runner::script::set_verified_deps_marker(v),
                    None => lpm_runner::script::clear_verified_deps_marker(),
                }
                match self.prev_pm.take() {
                    Some(v) => lpm_runner::script::set_pm_warned_marker(v),
                    None => lpm_runner::script::clear_pm_warned_marker(),
                }
            }
        }

        let _env_lock = crate::test_env::ScopedEnv::set(std::iter::empty::<(
            &'static str,
            std::ffi::OsString,
        )>());
        let _marker_guard = MarkerGuard {
            prev_deps: lpm_runner::script::verified_deps_marker(),
            prev_pm: lpm_runner::script::pm_warned_marker(),
        };

        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"cache-marker-test","version":"1.0.0","scripts":{"build":"echo ok"}}"#,
        )
        .unwrap();
        std::fs::write(
            project.path().join("lpm.json"),
            r#"{"tasks":{"build":{"cache":true,"outputs":["dist/**"],"inputs":["package.json"]}}}"#,
        )
        .unwrap();
        let hint = lpm_runner::bin_path::ManagedRuntimeHint::default();

        lpm_runner::script::set_verified_deps_marker("v1:111111:stamp-a".to_string());
        lpm_runner::script::clear_pm_warned_marker();
        let ctx_a = prepare_cache_context_with_config(
            project.path(),
            None,
            &[],
            "build",
            None,
            &[],
            &hint,
            None,
            None,
            false,
        )
        .unwrap()
        .expect("cache context a");

        lpm_runner::script::set_verified_deps_marker("v1:999999:stamp-b".to_string());
        lpm_runner::script::set_pm_warned_marker("warned-1".to_string());
        let ctx_b = prepare_cache_context_with_config(
            project.path(),
            None,
            &[],
            "build",
            None,
            &[],
            &hint,
            None,
            None,
            false,
        )
        .unwrap()
        .expect("cache context b");

        assert_eq!(
            ctx_a.cache_key, ctx_b.cache_key,
            "per-run LPM_DEPS_VERIFIED / LPM_PM_POLICY_WARNED markers must not split task cache keys"
        );
    }

    #[test]
    fn task_cache_key_attaches_policy_marker_to_project_command_and_omits_it_under_strict_scrub() {
        struct PolicyGuard(bool);
        impl Drop for PolicyGuard {
            fn drop(&mut self) {
                lpm_runner::shell::set_strict_scrub_env(self.0);
            }
        }

        let _env_lock = crate::test_env::ScopedEnv::set(std::iter::empty::<(
            &'static str,
            std::ffi::OsString,
        )>());
        let _policy_guard = PolicyGuard(
            lpm_runner::shell::active_child_env_policy()
                == lpm_common::child_env::ChildEnvPolicy::StrictScrub,
        );

        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"cache-policy-test","version":"1.0.0","scripts":{"build":"echo ok"}}"#,
        )
        .unwrap();
        std::fs::write(
            project.path().join("lpm.json"),
            r#"{"tasks":{"build":{"cache":true,"cacheEnv":[],"outputs":["dist/**"],"inputs":["package.json"]}}}"#,
        )
        .unwrap();
        let hint = lpm_runner::bin_path::ManagedRuntimeHint::default();

        lpm_runner::shell::set_strict_scrub_env(true);
        let strict_contract = evaluate_non_fs_cache_contract(
            project.path(),
            None,
            &[],
            "build",
            None,
            &[],
            &hint,
            None,
            CommandPreference::PackageScript,
            false,
        )
        .unwrap()
        .expect("strict contract");
        assert!(
            !strict_contract
                .dependency_pairs
                .iter()
                .any(|(k, _)| k == "lpm-child-env-policy:v1"),
            "StrictScrub must omit policy marker so legacy strict cache entries remain reusable"
        );

        lpm_runner::shell::set_strict_scrub_env(false);
        let relaxed_contract = evaluate_non_fs_cache_contract(
            project.path(),
            None,
            &[],
            "build",
            None,
            &[],
            &hint,
            None,
            CommandPreference::PackageScript,
            false,
        )
        .unwrap()
        .expect("relaxed contract");
        assert!(
            relaxed_contract
                .dependency_pairs
                .iter()
                .any(|(k, v)| { k == "lpm-child-env-policy:v1" && v == "project-command" }),
            "ProjectCommand must attach policy marker so relaxed runs never collide with legacy strict entries"
        );
        assert_ne!(
            strict_contract.non_fs_contract_digest, relaxed_contract.non_fs_contract_digest,
            "StrictScrub and ProjectCommand non-fs contract digests must differ"
        );
    }

    #[test]
    fn task_cache_key_ignores_inherited_managed_npm_config_and_bin_keys() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"cache-npm-managed","version":"1.0.0","scripts":{"build":"echo ok"}}"#,
        )
        .unwrap();
        std::fs::write(
            project.path().join("lpm.json"),
            r#"{"tasks":{"build":{"cache":true,"outputs":["dist/**"],"inputs":["package.json"]}}}"#,
        )
        .unwrap();
        let hint = lpm_runner::bin_path::ManagedRuntimeHint::default();

        let key_without_outer = {
            let _env = crate::test_env::ScopedEnv::update([
                ("npm_package_config_outer_only", None),
                ("npm_package_bin_outer_only", None),
            ]);
            prepare_cache_context_with_config(
                project.path(),
                None,
                &[],
                "build",
                None,
                &[],
                &hint,
                None,
                None,
                false,
            )
            .unwrap()
            .expect("cache context without outer npm keys")
            .cache_key
        };

        let key_with_outer = {
            let _env = crate::test_env::ScopedEnv::set([
                ("npm_package_config_outer_only", "from-outer".into()),
                ("npm_package_bin_outer_only", "./outer-bin.js".into()),
            ]);
            prepare_cache_context_with_config(
                project.path(),
                None,
                &[],
                "build",
                None,
                &[],
                &hint,
                None,
                None,
                false,
            )
            .unwrap()
            .expect("cache context with outer npm keys")
            .cache_key
        };

        assert_eq!(
            key_without_outer, key_with_outer,
            "inherited npm_package_config_* / npm_package_bin_* keys stripped at spawn must not cause cache misses"
        );
    }

    #[test]
    fn root_workspace_fanout_script_is_not_cached_by_root_task_template() {
        let ws = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(ws.path().join("packages/lib")).unwrap();
        std::fs::write(
            ws.path().join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"],"scripts":{"build":"lpm run build --all"}}"#,
        )
        .unwrap();
        std::fs::write(
            ws.path().join("packages/lib/package.json"),
            r#"{"name":"lib","version":"1.0.0","scripts":{"build":"echo lib"}}"#,
        )
        .unwrap();
        std::fs::write(
            ws.path().join("lpm.json"),
            r#"{"tasks":{"build":{"cache":true,"cacheEnv":[],"outputs":["dist/**"]}}}"#,
        )
        .unwrap();
        let hint = lpm_runner::bin_path::ManagedRuntimeHint::default();

        let ctx = prepare_package_script_cache_context(
            ws.path(),
            None,
            "build",
            None,
            &[],
            &hint,
            None,
            None,
            false,
        )
        .unwrap();
        assert!(
            ctx.is_none(),
            "root script delegating to workspace fanout must not be cached at workspace root"
        );
    }

    #[test]
    fn root_turbo_script_is_not_cached_at_workspace_root() {
        let ws = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(ws.path().join("packages/lib")).unwrap();
        std::fs::write(
            ws.path().join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"],"scripts":{"build":"turbo run build"}}"#,
        )
        .unwrap();
        std::fs::write(
            ws.path().join("packages/lib/package.json"),
            r#"{"name":"lib","version":"1.0.0","scripts":{"build":"echo lib"}}"#,
        )
        .unwrap();
        std::fs::write(
            ws.path().join("lpm.json"),
            r#"{"tasks":{"build":{"cache":true,"cacheEnv":[],"outputs":["dist/**"]}}}"#,
        )
        .unwrap();
        let hint = lpm_runner::bin_path::ManagedRuntimeHint::default();

        let ctx = prepare_package_script_cache_context(
            ws.path(),
            None,
            "build",
            None,
            &[],
            &hint,
            None,
            None,
            false,
        )
        .unwrap();
        assert!(
            ctx.is_none(),
            "root script delegating to turbo must not be cached at workspace root"
        );
    }

    #[test]
    fn default_injected_pnpm_verify_deps_env_is_excluded_while_explicit_overrides_remain() {
        use std::ffi::OsStr;

        assert!(is_default_injected_pnpm_verify_deps_env(
            OsStr::new("pnpm_config_verify_deps_before_run"),
            OsStr::new("false"),
        ));
        assert!(!is_default_injected_pnpm_verify_deps_env(
            OsStr::new("pnpm_config_verify_deps_before_run"),
            OsStr::new("error"),
        ));
        assert!(!is_default_injected_pnpm_verify_deps_env(
            OsStr::new("NODE_ENV"),
            OsStr::new("false"),
        ));
    }

    #[test]
    fn internal_injected_node_path_marker_and_outer_node_path_do_not_split_task_cache_keys() {
        use std::ffi::OsStr;

        assert!(is_internal_lpm_marker_env(OsStr::new(
            lpm_runner::bin_path::LPM_INTERNAL_INJECTED_NODE_PATH_ENV
        )));
        assert!(
            !lpm_common::child_env::inherited_env_is_stripped(
                lpm_runner::bin_path::LPM_INTERNAL_INJECTED_NODE_PATH_ENV
            ),
            "marker must stay paired with NODE_PATH across intermediate spawns that do not rewrite NODE_PATH"
        );

        // Verify via isolated child subprocesses that setting
        // `LPM_INTERNAL_INJECTED_NODE_PATH` + outer-injected `NODE_PATH`
        // (including wrapper `..` segments) yields the exact same task cache key
        // as a clean top-level run.
        const CHILD_MODE_ENV: &str = "LPM_TEST_CACHE_NODE_PATH_KEY_CHILD";
        const CHILD_PROJECT_ENV: &str = "LPM_TEST_CACHE_NODE_PATH_PROJECT";
        if std::env::var_os(CHILD_MODE_ENV).is_some() {
            let project_dir =
                std::path::PathBuf::from(std::env::var_os(CHILD_PROJECT_ENV).unwrap());
            lpm_runner::shell::set_strict_scrub_env(false);
            let hint = lpm_runner::bin_path::ManagedRuntimeHint::Absent;
            let ctx = prepare_package_script_cache_context(
                &project_dir,
                None,
                "build",
                None,
                &[],
                &hint,
                None,
                None,
                false,
            )
            .unwrap()
            .expect("cache context");
            println!("CACHE_KEY={}", ctx.cache_key);
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("app");
        let outer_hidden = dir.path().join("outer/node_modules/.lpm/node_modules");
        let user_lib = dir.path().join("user-lib");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&outer_hidden).unwrap();
        std::fs::create_dir_all(&user_lib).unwrap();
        std::fs::write(
            project.join("package.json"),
            r#"{"name":"app","version":"1.0.0","scripts":{"build":"echo ok"}}"#,
        )
        .unwrap();
        std::fs::write(
            project.join("lpm.json"),
            r#"{"tasks":{"build":{"cache":true,"outputs":["dist/**"]}}}"#,
        )
        .unwrap();

        let exe = std::env::current_exe().unwrap();
        let run_child = |node_path: Option<&OsStr>, marker: Option<&OsStr>| -> String {
            let mut cmd = std::process::Command::new(&exe);
            cmd.args([
                "--exact",
                "commands::run::cache::tests::internal_injected_node_path_marker_and_outer_node_path_do_not_split_task_cache_keys",
                "--nocapture",
            ])
            .env(CHILD_MODE_ENV, "1")
            .env(CHILD_PROJECT_ENV, &project)
            .env_remove("NODE_PATH")
            .env_remove(lpm_runner::bin_path::LPM_INTERNAL_INJECTED_NODE_PATH_ENV);
            if let Some(np) = node_path {
                cmd.env("NODE_PATH", np);
            }
            if let Some(m) = marker {
                cmd.env(lpm_runner::bin_path::LPM_INTERNAL_INJECTED_NODE_PATH_ENV, m);
            }
            let out = cmd.output().unwrap();
            assert!(
                out.status.success(),
                "child failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .find_map(|l| l.strip_prefix("CACHE_KEY="))
                .expect("CACHE_KEY line")
                .to_string()
        };

        let user_only_np = std::env::join_paths([&user_lib]).unwrap();
        let wrapper_outer = dir.path().join(
            "outer/packages/member/node_modules/.bin/../../../../node_modules/.lpm/node_modules",
        );
        let nested_np = std::env::join_paths([&user_lib, &outer_hidden, &wrapper_outer]).unwrap();
        let marker = std::env::join_paths([&outer_hidden]).unwrap();

        let top_level_key = run_child(Some(&user_only_np), None);
        let nested_key = run_child(Some(&nested_np), Some(&marker));
        assert_eq!(
            top_level_key, nested_key,
            "outer LPM-injected NODE_PATH and marker must not change nested task cache keys"
        );
    }

    #[test]
    fn cron_runtime_env_keys_are_ignored_unless_listed_in_cache_env() {
        use std::ffi::OsStr;

        assert!(is_cron_runtime_env(OsStr::new("LPM_CRON")));
        assert!(is_cron_runtime_env(OsStr::new("LPM_CRON_RUN_ID")));
        assert!(is_cron_runtime_env(OsStr::new("LPM_CRON_SCHEDULED_TIME")));
        assert!(is_cron_runtime_env(OsStr::new("LPM_CRON_ENV_PRELOADED")));
        assert!(is_cron_runtime_env(OsStr::new("LPM_CRON_ENV_KEYS")));
        assert!(!is_cron_runtime_env(OsStr::new("LPM_CRONICLE")));
        assert!(!is_cron_runtime_env(OsStr::new("APP_ENV")));
    }
}
