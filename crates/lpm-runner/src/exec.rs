//! Direct file execution for `lpm src/seed.ts`.
//!
//! Execution is planned in explicit stages: resolve the target, classify the
//! file, resolve the effective runtime, choose a strategy, then spawn the
//! command directly without a shell.

use crate::bin_path::{self, ManagedRuntimeHint};
use crate::dotenv;
use crate::shell;
use lpm_common::LpmError;
use lpm_common::paths::LpmRoot;
use lpm_runtime::effective::{PathNodeVersionCache, RecordedNodeVersions};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::{Mutex, OnceLock};

const SUPPORTED_FILE_TYPES: &str = ".js, .mjs, .cjs, .ts, .tsx, .mts, .cts";
const LPM_TS_RUNTIME_LOADER_VERSION: &str = "4";
const LPM_TS_RUNTIME_NODE_OPTIONS_PREFIX: &str = "--disable-warning=ExperimentalWarning";

fn decompress_embedded_cjs(gz: &[u8], name: &str) -> String {
    use std::io::Read as _;
    let mut out = String::new();
    flate2::read::GzDecoder::new(gz)
        .read_to_string(&mut out)
        .unwrap_or_else(|error| panic!("embedded {name} must decompress cleanly: {error}"));
    out
}

fn lpm_ts_runtime_loader_source() -> &'static str {
    static SOURCE: OnceLock<String> = OnceLock::new();
    SOURCE.get_or_init(|| {
        const GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/lpm_ts_runtime_loader.cjs.gz"));
        decompress_embedded_cjs(GZ, "lpm_ts_runtime_loader.cjs.gz")
    })
}

fn lpm_ts_runtime_worker_source() -> &'static str {
    static SOURCE: OnceLock<String> = OnceLock::new();
    SOURCE.get_or_init(|| {
        const GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/lpm_ts_runtime_worker.cjs.gz"));
        decompress_embedded_cjs(GZ, "lpm_ts_runtime_worker.cjs.gz")
    })
}

#[derive(Debug, Clone)]
pub struct ExecTargetDescription {
    pub runtime_label: String,
}

#[derive(Debug, Clone)]
pub struct ExecOptions {
    pub env_mode: Option<String>,
    pub no_env_check: bool,
    pub managed_runtime_hint: ManagedRuntimeHint,
    pub plain_node: bool,
    pub runtime_cache_root: Option<PathBuf>,
    /// Node versions recorded by earlier commands, reused instead of probing
    /// `node --version` for an unchanged Node binary.
    pub recorded_node_versions: Option<RecordedNodeVersions>,
}

impl Default for ExecOptions {
    fn default() -> Self {
        Self {
            env_mode: None,
            no_env_check: false,
            managed_runtime_hint: ManagedRuntimeHint::Unknown,
            plain_node: false,
            runtime_cache_root: None,
            recorded_node_versions: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ExecFileKind {
    JavaScript,
    TypeScript,
    Tsx,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum ExecRuntime {
    Node {
        version: Option<String>,
    },
    LpmTsRuntime {
        node_version: Option<String>,
        loader: PathBuf,
        transformer: PathBuf,
    },
    LocalTsx {
        binary: PathBuf,
    },
}

impl ExecRuntime {
    fn display_label(&self) -> String {
        match self {
            Self::Node { version } => version.as_deref().map_or_else(
                || "Node.js".to_string(),
                |version| format!("Node.js {version}"),
            ),
            Self::LpmTsRuntime { node_version, .. } => node_version.as_deref().map_or_else(
                || "Node.js + LPM TS runtime".to_string(),
                |version| format!("Node.js {version} + LPM TS runtime"),
            ),
            Self::LocalTsx { .. } => "local tsx".to_string(),
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum ExecStrategy {
    Node,
    NodeStripTypes,
    LpmTsRuntime {
        loader: PathBuf,
        cache_dir: PathBuf,
        transformer: PathBuf,
    },
    LocalTsx {
        binary: PathBuf,
    },
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum ChildPropagationMode {
    Disabled,
    LpmTsRuntime,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct NodeLaunchConfig {
    pub program: PathBuf,
    pub node_flags: Vec<String>,
    pub entry_args: Vec<String>,
    pub path: String,
    pub env_overrides: Vec<(String, String)>,
    pub child_propagation: ChildPropagationMode,
}

impl NodeLaunchConfig {
    fn to_command_plan(&self) -> ExecCommandPlan {
        let mut args = Vec::with_capacity(self.node_flags.len() + self.entry_args.len());
        args.extend(self.node_flags.iter().cloned());
        args.extend(self.entry_args.iter().cloned());
        ExecCommandPlan {
            program: self.program.clone(),
            args,
            path: self.path.clone(),
            env_overrides: self.env_overrides.clone(),
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ExecCommandPlan {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub path: String,
    pub env_overrides: Vec<(String, String)>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ExecPlan {
    pub resolved_path: PathBuf,
    pub file_kind: ExecFileKind,
    pub runtime: ExecRuntime,
    pub strategy: ExecStrategy,
    pub command: ExecCommandPlan,
    pub node_launch: Option<NodeLaunchConfig>,
    pub env_mode: Option<String>,
    pub no_env_check: bool,
}

impl ExecPlan {
    pub fn runtime_label(&self) -> String {
        self.runtime.display_label()
    }
}

pub fn describe_exec_target(
    project_dir: &Path,
    file_path: &str,
) -> Result<ExecTargetDescription, LpmError> {
    describe_exec_target_with_options(project_dir, file_path, &ExecOptions::default())
}

pub fn describe_exec_target_with_options(
    project_dir: &Path,
    file_path: &str,
    options: &ExecOptions,
) -> Result<ExecTargetDescription, LpmError> {
    let plan = build_exec_plan(project_dir, file_path, &[], options)?;

    Ok(ExecTargetDescription {
        runtime_label: plan.runtime_label(),
    })
}

/// Build the execution plan for a direct file target.
pub fn build_exec_plan(
    project_dir: &Path,
    file_path: &str,
    extra_args: &[String],
    options: &ExecOptions,
) -> Result<ExecPlan, LpmError> {
    let resolved_path = resolve_exec_path(project_dir, file_path)?;
    let file_kind = detect_file_kind(&resolved_path)?;
    let path =
        bin_path::build_path_with_bins_pre_resolved(project_dir, &options.managed_runtime_hint)?;
    let node_version =
        effective_node_version(project_dir, &path, options.recorded_node_versions.as_ref());
    let strategy = choose_exec_strategy(file_kind, project_dir, node_version.as_deref(), options)?;
    let runtime = runtime_for_strategy(&strategy, node_version);
    let (command, node_launch) =
        build_command_plan(project_dir, &strategy, file_path, extra_args, path);

    Ok(ExecPlan {
        resolved_path,
        file_kind,
        runtime,
        strategy,
        command,
        node_launch,
        env_mode: options.env_mode.clone(),
        no_env_check: options.no_env_check,
    })
}

/// Execute a file directly, auto-detecting the runtime.
///
/// Uses direct process spawning with no shell intermediary.
pub fn exec_file(
    project_dir: &Path,
    file_path: &str,
    extra_args: &[String],
) -> Result<(), LpmError> {
    exec_file_with_options(project_dir, file_path, extra_args, &ExecOptions::default())
}

pub fn exec_file_with_options(
    project_dir: &Path,
    file_path: &str,
    extra_args: &[String],
    options: &ExecOptions,
) -> Result<(), LpmError> {
    let plan = build_exec_plan(project_dir, file_path, extra_args, options)?;
    execute_exec_plan(project_dir, &plan)
}

pub fn execute_exec_plan(project_dir: &Path, plan: &ExecPlan) -> Result<(), LpmError> {
    let signals = crate::execution::ExecutionSignals::new()?;
    execute_exec_plan_with_signals(project_dir, plan, &signals)
}

pub fn execute_exec_plan_with_signals(
    project_dir: &Path,
    plan: &ExecPlan,
    signals: &crate::execution::ExecutionSignals,
) -> Result<(), LpmError> {
    let config = crate::lpm_json::read_lpm_json_with_workspace_env_contract_typed(project_dir)
        .map_err(crate::lpm_json::LpmJsonContractError::into_lpm_error)?;
    execute_exec_plan_with_config_and_signals(project_dir, plan, config.as_ref(), signals)
}

/// Execute against the same configuration snapshot used to select watch dependencies.
pub fn execute_exec_plan_with_config_and_signals(
    project_dir: &Path,
    plan: &ExecPlan,
    config: Option<&crate::lpm_json::LpmJsonConfig>,
    signals: &crate::execution::ExecutionSignals,
) -> Result<(), LpmError> {
    let (resolved, inherited_outer) =
        dotenv::resolve_execution_environment(project_dir, plan.env_mode.as_deref(), config)?;
    let load_mode = dotenv::resolved_load_mode(&resolved);
    let mut layers = dotenv::load_project_env_layers_with_vault_env_and_metadata(
        project_dir,
        load_mode,
        resolved.file_path.as_deref(),
        plan.env_mode.as_deref().or(resolved.alias.as_deref()),
        config,
        dotenv::OverridePolicy::Apply,
        None,
        inherited_outer.then_some(true),
    )?;
    let mut classification = layers.classify_hidden_values(
        load_mode.unwrap_or(lpm_env::DEFAULT_ENVIRONMENT),
        config.and_then(|config| config.env_schema.as_ref()),
    );
    if !layers.protection().is_protected() && crate::script::environment::cron_log_policy_is_full()
    {
        classification.pattern_set = None;
    }
    let _mask_guard = classification
        .pattern_set
        .map(lpm_common::secret_mask::activate_for_session);
    let extra_mask_context = crate::script::environment::known_secret_masking_active().then(|| {
        (
            layers.protection().is_protected(),
            layers.vault_values().clone(),
            layers.overrides().set.clone(),
            crate::script::environment::schema_secret_partition(
                config.and_then(|c| c.env_schema.as_ref()),
            ),
        )
    });
    let mut env_vars = layers.take_child_env()?;
    let _extra_mask_guard = extra_mask_context.and_then(
        |(is_protected, vault_values, overrides, (declared_secrets, declared_non_secrets))| {
            crate::script::environment::activate_known_secret_masking_if_needed(
                &vault_values,
                &overrides,
                &env_vars,
                is_protected,
                &classification.hidden_keys,
                &declared_secrets,
                &declared_non_secrets,
            )
        },
    );
    if let Some(marker) = crate::script::verified_deps_marker() {
        env_vars.insert_runtime(crate::script::LPM_DEPS_VERIFIED_ENV.to_string(), marker);
    }
    if let Some(marker) = crate::script::pm_warned_marker() {
        env_vars.insert_runtime(crate::script::LPM_PM_POLICY_WARNED_ENV.to_string(), marker);
    }
    crate::script::disable_pnpm_verify_deps_if_unset(&mut env_vars);
    let validator = config
        .filter(|_| !plan.no_env_check)
        .and_then(|config| config.env_schema.as_ref())
        .map(lpm_env::EnvValidator::new);
    dotenv::prevalidate_non_brokered_env(
        &env_vars,
        validator.as_ref(),
        lpm_env::EvalContext {
            environment: &resolved.canonical,
            ..Default::default()
        },
        &plan.command.path,
        !plan.no_env_check,
    )?;
    let exec_bin = plan
        .command
        .program
        .file_name()
        .and_then(|n| n.to_str())
        .or_else(|| plan.command.program.to_str())
        .unwrap_or("exec");
    let exec_label = format!("lpm exec {exec_bin}");
    let banner_hint = if plan.command.args.is_empty() {
        exec_bin.to_owned()
    } else {
        format!("{exec_bin} {}", plan.command.args.join(" "))
    };
    let local_domains = config
        .map(crate::local_domains::configured_hostnames)
        .unwrap_or_default();
    let _broker_guard = crate::broker_session::BrokerRuntimeGuard::open_for_layers(
        project_dir,
        &resolved.canonical,
        layers.values_environment(),
        config.and_then(|c| c.vault.as_deref()),
        layers.brokered(),
        layers.broker_binding_ids(),
        Some(&exec_label),
        Some(&banner_hint),
        &local_domains,
        &plan.command.env_overrides,
        env_vars.vars(),
        crate::broker_session::BrokerPolicy::Open,
    )?;
    dotenv::announce_personal_overrides(&env_vars, &resolved.canonical);
    dotenv::validate_child_env_with_trusted(
        &mut env_vars,
        validator.as_ref(),
        lpm_env::EvalContext {
            environment: &resolved.canonical,
            ..Default::default()
        },
        &plan.command.path,
        !plan.no_env_check,
        _broker_guard.trusted_env(),
    )?;
    let removed_keys = env_vars.removed_env_keys().into_owned();
    let env_vars = env_vars.into_spawn_vars();

    let mut command = Command::new(&plan.command.program);
    command.args(&plan.command.args).current_dir(project_dir);

    shell::strip_inherited_env_hooks(&mut command);
    command.env_remove(dotenv::LPM_INJECTED_ENV_MANIFEST);
    shell::strip_command_env_keys(&mut command, &removed_keys);
    if !env_vars.is_empty() {
        command.envs(&env_vars);
    }
    let preserve_inherited_node_path =
        !lpm_common::child_env::inherited_env_is_stripped_with_policy(
            "NODE_PATH",
            shell::active_child_env_policy(),
        );
    let resolved_node_path = bin_path::resolve_child_node_path_for_command(
        project_dir,
        None,
        &removed_keys,
        preserve_inherited_node_path,
    );
    resolved_node_path.apply_to_command(&mut command);
    command.env("PATH", &plan.command.path);

    let status = signals.run(&mut command)?;

    if !status.success() {
        return Err(LpmError::ExitCode(exit_code_from_status(&status)));
    }

    Ok(())
}

fn resolve_exec_path(project_dir: &Path, file_path: &str) -> Result<PathBuf, LpmError> {
    let file = Path::new(file_path);
    let resolved = if file.is_absolute() {
        file.to_path_buf()
    } else {
        let mut path =
            PathBuf::with_capacity(project_dir.as_os_str().len() + file.as_os_str().len() + 1);
        path.push(project_dir);
        path.push(file);
        path
    };

    if !resolved.exists() {
        return Err(LpmError::NotFound(format!(
            "file not found: {}",
            resolved.display()
        )));
    }

    Ok(resolved)
}

fn detect_file_kind(path: &Path) -> Result<ExecFileKind, LpmError> {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    match ext {
        "js" | "mjs" | "cjs" => Ok(ExecFileKind::JavaScript),
        "ts" | "mts" | "cts" => Ok(ExecFileKind::TypeScript),
        "tsx" => Ok(ExecFileKind::Tsx),
        _ => {
            let file_type = if ext.is_empty() {
                "with no extension".to_string()
            } else {
                format!("'.{ext}'")
            };
            Err(LpmError::Usage {
                kind: lpm_common::UsageKind::InvalidValue,
                message: format!(
                    "unsupported file type {file_type} - supported: {SUPPORTED_FILE_TYPES}"
                ),
            })
        }
    }
}

fn choose_exec_strategy(
    file_kind: ExecFileKind,
    project_dir: &Path,
    node_version: Option<&str>,
    options: &ExecOptions,
) -> Result<ExecStrategy, LpmError> {
    if !options.plain_node
        && let Some(strategy) =
            lpm_typescript_strategy(file_kind, project_dir, node_version, options)?
    {
        return Ok(strategy);
    }

    match file_kind {
        ExecFileKind::JavaScript => Ok(ExecStrategy::Node),
        ExecFileKind::TypeScript => {
            if let Some(version) = node_version
                && let Some(strategy) = node_typescript_strategy(version)
            {
                return Ok(strategy);
            }

            if options.plain_node {
                return Err(no_plain_node_typescript_runtime_error(node_version));
            }

            if let Some(binary) = find_local_tsx_binary(project_dir) {
                return Ok(ExecStrategy::LocalTsx { binary });
            }

            Err(no_safe_typescript_runtime_error(node_version))
        }
        ExecFileKind::Tsx => Err(no_safe_tsx_runtime_error(node_version, options.plain_node)),
    }
}

fn lpm_typescript_strategy(
    file_kind: ExecFileKind,
    project_dir: &Path,
    node_version: Option<&str>,
    options: &ExecOptions,
) -> Result<Option<ExecStrategy>, LpmError> {
    if file_kind == ExecFileKind::JavaScript {
        return Ok(None);
    }

    if !supports_lpm_ts_runtime(node_version) {
        return Ok(match file_kind {
            ExecFileKind::JavaScript | ExecFileKind::TypeScript => None,
            ExecFileKind::Tsx => {
                find_local_tsx_binary(project_dir).map(|binary| ExecStrategy::LocalTsx { binary })
            }
        });
    }

    let runtime_root = lpm_ts_runtime_root(options)?;
    let loader = ensure_lpm_ts_runtime_loader(&runtime_root)?;
    let cache_dir = runtime_root.join("transform-cache");
    let transformer = std::env::current_exe().map_err(|e| {
        LpmError::Io(std::io::Error::new(
            e.kind(),
            format!("failed to resolve LPM TS runtime transformer executable: {e}"),
        ))
    })?;

    Ok(Some(ExecStrategy::LpmTsRuntime {
        loader,
        cache_dir,
        transformer,
    }))
}

fn supports_lpm_ts_runtime(node_version: Option<&str>) -> bool {
    let Some(version) = node_version else {
        return false;
    };
    let (major, minor) = parse_major_minor(version);
    major > 23 || (major == 23 && minor >= 6) || (major == 22 && minor >= 18)
}

fn node_typescript_strategy(version: &str) -> Option<ExecStrategy> {
    let (major, minor) = parse_major_minor(version);
    if major > 23 || (major == 23 && minor >= 6) || (major == 22 && minor >= 18) {
        return Some(ExecStrategy::Node);
    }
    if (major == 22 && minor >= 6) || major == 23 {
        return Some(ExecStrategy::NodeStripTypes);
    }
    None
}

fn lpm_ts_runtime_root(options: &ExecOptions) -> Result<PathBuf, LpmError> {
    if let Some(root) = &options.runtime_cache_root {
        return Ok(root.clone());
    }
    Ok(LpmRoot::from_env()?
        .cache_root()
        .join("exec-ts-runtime")
        .join(format!("v{LPM_TS_RUNTIME_LOADER_VERSION}")))
}

fn ensure_lpm_ts_runtime_loader(runtime_root: &Path) -> Result<PathBuf, LpmError> {
    static LOADER_CACHE: OnceLock<Mutex<HashMap<PathBuf, PathBuf>>> = OnceLock::new();
    let cache = LOADER_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(cached) = guard.get(runtime_root)
        && cached.is_file()
        && runtime_root.join("lpm-ts-runtime-worker.cjs").is_file()
    {
        return Ok(cached.clone());
    }

    fs::create_dir_all(runtime_root).map_err(|e| {
        LpmError::Exec(format!(
            "failed to create LPM TS runtime cache at {}: {e}",
            runtime_root.display()
        ))
    })?;

    let loader_path = ensure_lpm_ts_runtime_asset(
        runtime_root,
        "lpm-ts-runtime-loader.cjs",
        env!("LPM_TS_RUNTIME_LOADER_SHA256"),
        lpm_ts_runtime_loader_source,
        "loader",
    )?;
    ensure_lpm_ts_runtime_asset(
        runtime_root,
        "lpm-ts-runtime-worker.cjs",
        env!("LPM_TS_RUNTIME_WORKER_SHA256"),
        lpm_ts_runtime_worker_source,
        "worker",
    )?;

    if let Ok(mut guard) = cache.lock() {
        guard.insert(runtime_root.to_path_buf(), loader_path.clone());
    }

    Ok(loader_path)
}

fn ensure_lpm_ts_runtime_asset(
    runtime_root: &Path,
    file_name: &str,
    desired_hash: &str,
    source: impl FnOnce() -> &'static str,
    label: &str,
) -> Result<PathBuf, LpmError> {
    let asset_path = runtime_root.join(file_name);
    let needs_write = match fs::read(&asset_path) {
        Ok(existing) => sha256_hex(&existing) != desired_hash,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => {
            return Err(LpmError::Exec(format!(
                "failed to read LPM TS runtime {label} at {}: {e}",
                asset_path.display()
            )));
        }
    };

    if needs_write {
        let source = source();
        lpm_common::write_file_atomic(&asset_path, source.as_bytes()).map_err(|e| {
            LpmError::Exec(format!(
                "failed to install LPM TS runtime {label} at {}: {e}",
                asset_path.display()
            ))
        })?;
    }

    Ok(asset_path)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

fn lpm_ts_runtime_node_options(loader: &Path) -> String {
    format!(
        "{LPM_TS_RUNTIME_NODE_OPTIONS_PREFIX} --require={}",
        quote_node_options_path(loader)
    )
}

fn plain_canonical_path(path: &Path) -> PathBuf {
    let resolved = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    lpm_common::symlink::windows_plain_path(&resolved)
}

fn raw_manifest_might_contain_ts(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    for (idx, window) in bytes.windows(3).enumerate() {
        if window[0] == b'.'
            && matches!(window[1], b't' | b'T' | b'm' | b'M' | b'c' | b'C')
            && matches!(window[2], b's' | b'S' | b't' | b'T')
        {
            return true;
        }
        if window[0] == b'%' && window[1].is_ascii_hexdigit() && window[2].is_ascii_hexdigit() {
            return true;
        }
        if window[0] == b'\\' && window[1] == b'u' && idx + 5 < bytes.len() {
            return true;
        }
    }
    false
}

fn read_manifest_json_if_ts_candidate(dir: &Path) -> Option<serde_json::Value> {
    let manifest_path = dir.join("package.json");
    let raw =
        lpm_common::read_text_file_capped(&manifest_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            .ok()?;
    if !raw_manifest_might_contain_ts(&raw) {
        return None;
    }
    serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&raw)).ok()
}

struct WorkspaceTsNode {
    canon_dir: PathBuf,
    deps: Vec<usize>,
    root_direct_deps: Vec<usize>,
    ts_state: OnceLock<(bool, bool)>,
}

struct CachedWorkspaceTsGraph {
    workspace_root: PathBuf,
    nodes: Vec<WorkspaceTsNode>,
}

impl CachedWorkspaceTsGraph {
    fn from_workspace(workspace: &lpm_workspace::Workspace, workspace_root: PathBuf) -> Self {
        let mut raw_nodes: Vec<(PathBuf, &lpm_workspace::PackageJson)> =
            Vec::with_capacity(workspace.members.len() + 1);
        raw_nodes.push((workspace_root.clone(), &workspace.root_package));
        for member in &workspace.members {
            raw_nodes.push((plain_canonical_path(&member.path), &member.package));
        }

        let mut name_to_idx: HashMap<&str, usize> = HashMap::with_capacity(raw_nodes.len());
        let mut dir_to_idx: HashMap<&Path, usize> = HashMap::with_capacity(raw_nodes.len());
        for (idx, (dir, pkg)) in raw_nodes.iter().enumerate() {
            if let Some(name) = pkg.name.as_deref() {
                name_to_idx.insert(name, idx);
            }
            dir_to_idx.insert(dir.as_path(), idx);
        }

        let resolve_dep_target = |owner_dir: &Path, dep_name: &str, spec: &str| -> Option<usize> {
            let trimmed = spec.trim();
            if let Some(rel) = trimmed
                .strip_prefix("link:")
                .or_else(|| trimmed.strip_prefix("file:"))
                .or_else(|| trimmed.strip_prefix("portal:"))
                .or_else(|| lpm_workspace::workspace_relative_path(trimmed))
            {
                let target = plain_canonical_path(&owner_dir.join(rel));
                return dir_to_idx.get(target.as_path()).copied();
            }
            if let Some(ws_rest) = trimmed.strip_prefix("workspace:") {
                // `workspace:@scope/pkg@*` / `workspace:pkg@*` aliases name the
                // target member explicitly; plain `workspace:*`/`^`/`~`/range
                // specs target `dep_name`.
                if let Some(scoped) = ws_rest.strip_prefix('@') {
                    if let Some((head, _)) = scoped.split_once('@') {
                        let target_name = &ws_rest[..head.len() + 1];
                        return name_to_idx.get(target_name).copied();
                    }
                } else if let Some((name, _)) = ws_rest.split_once('@')
                    && !name.is_empty()
                {
                    return name_to_idx.get(name).copied();
                }
                return name_to_idx.get(dep_name).copied();
            }
            if let Some(rest) = trimmed.strip_prefix("npm:") {
                let target_name = if let Some(scoped) = rest.strip_prefix('@') {
                    scoped
                        .split_once('@')
                        .map_or(rest, |(head, _)| &rest[..head.len() + 1])
                } else {
                    rest.split_once('@').map_or(rest, |(name, _)| name)
                };
                return name_to_idx.get(target_name).copied();
            }
            name_to_idx.get(dep_name).copied()
        };

        let mut nodes = Vec::with_capacity(raw_nodes.len());
        for (idx, (dir, pkg)) in raw_nodes.iter().enumerate() {
            let mut deps = Vec::new();
            for (dep_name, spec) in pkg
                .dependencies
                .iter()
                .chain(pkg.dev_dependencies.iter())
                .chain(pkg.optional_dependencies.iter())
                .chain(pkg.peer_dependencies.iter())
            {
                if let Some(dep_idx) = resolve_dep_target(dir, dep_name, spec)
                    && dep_idx != idx
                    && !deps.contains(&dep_idx)
                {
                    deps.push(dep_idx);
                }
            }
            let root_direct_deps = if idx == 0 {
                let mut direct = Vec::new();
                for (dep_name, spec) in pkg
                    .dependencies
                    .iter()
                    .chain(pkg.dev_dependencies.iter())
                    .chain(pkg.optional_dependencies.iter())
                {
                    if let Some(dep_idx) = resolve_dep_target(dir, dep_name, spec)
                        && dep_idx != 0
                        && !direct.contains(&dep_idx)
                    {
                        direct.push(dep_idx);
                    }
                }
                direct
            } else {
                Vec::new()
            };
            nodes.push(WorkspaceTsNode {
                canon_dir: dir.clone(),
                deps,
                root_direct_deps,
                ts_state: OnceLock::new(),
            });
        }

        Self {
            workspace_root,
            nodes,
        }
    }

    fn node_ts_flags(&self, idx: usize) -> (bool, bool) {
        let node = &self.nodes[idx];
        *node.ts_state.get_or_init(|| {
            let Some(doc) = read_manifest_json_if_ts_candidate(&node.canon_dir) else {
                return (false, false);
            };
            (
                manifest_declares_executable_ts_entrypoint(&doc),
                manifest_declares_executable_ts_bin(&doc),
            )
        })
    }

    fn project_is_eligible(&self, canonical_project: &Path) -> bool {
        let start_idx = self
            .nodes
            .iter()
            .enumerate()
            .skip(1)
            .filter(|(_, node)| {
                canonical_project == node.canon_dir
                    || canonical_project.starts_with(&node.canon_dir)
            })
            .max_by_key(|(_, node)| node.canon_dir.components().count())
            .map_or(0, |(idx, _)| idx);

        let mut visited = vec![false; self.nodes.len()];
        let mut queue = VecDeque::new();
        visited[start_idx] = true;
        queue.push_back(start_idx);

        while let Some(idx) = queue.pop_front() {
            let (has_entry, has_bin) = self.node_ts_flags(idx);
            if has_entry || has_bin {
                return true;
            }
            for &dep_idx in &self.nodes[idx].deps {
                if !visited[dep_idx] {
                    visited[dep_idx] = true;
                    queue.push_back(dep_idx);
                }
            }
        }

        if start_idx != 0 {
            for &dep_idx in &self.nodes[0].root_direct_deps {
                if !visited[dep_idx] {
                    let (_, has_bin) = self.node_ts_flags(dep_idx);
                    if has_bin {
                        return true;
                    }
                }
            }
        }

        false
    }
}

fn dir_ts_flags_direct(dir: &Path) -> (bool, bool) {
    let Some(doc) = read_manifest_json_if_ts_candidate(dir) else {
        return (false, false);
    };
    (
        manifest_declares_executable_ts_entrypoint(&doc),
        manifest_declares_executable_ts_bin(&doc),
    )
}

fn is_workspace_member_dir_under(ws_root: &Path, candidate: &Path) -> bool {
    let Ok(rel) = candidate.strip_prefix(ws_root) else {
        return false;
    };
    !rel.as_os_str().is_empty()
        && !rel
            .components()
            .any(|c| c.as_os_str() == std::ffi::OsStr::new("node_modules"))
}

/// Return `true` only when `link_target` is a relative path of the form
/// `(../)* (Normal)+` (optional `.`), with no `..` after any `Normal` segment.
/// Because `..` only climbs through an already-verified canonical real parent
/// directory and never collapses an unverified intermediate symlink component,
/// lexical normalization is equivalent to filesystem canonicalization once the
/// target components under `ws_root` are verified as real directories.
fn is_simple_relative_link_target(link_target: &Path) -> bool {
    let mut seen_normal = false;
    for component in link_target.components() {
        match component {
            std::path::Component::Prefix(_) | std::path::Component::RootDir => return false,
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if seen_normal {
                    return false;
                }
            }
            std::path::Component::Normal(_) => {
                seen_normal = true;
            }
        }
    }
    seen_normal
}

fn lexically_normalize_path(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::Prefix(p) => out.push(p.as_os_str()),
            std::path::Component::RootDir => out.push(component.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            std::path::Component::Normal(part) => out.push(part),
        }
    }
    Some(out)
}

#[cfg(windows)]
fn metadata_is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

#[cfg(not(windows))]
fn metadata_is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NodeModulesDirKind {
    Missing,
    RealDir,
    SymlinkOrOther,
}

#[derive(Default)]
struct TsFastResolveContext {
    node_modules_kind: HashMap<PathBuf, NodeModulesDirKind>,
    verified_real_dirs: std::collections::HashSet<PathBuf>,
}

impl TsFastResolveContext {
    fn node_modules_kind(&mut self, dir: &Path) -> NodeModulesDirKind {
        if let Some(&cached) = self.node_modules_kind.get(dir) {
            return cached;
        }
        let kind = match std::fs::symlink_metadata(dir.join("node_modules")) {
            Ok(meta) if meta.is_dir() && !metadata_is_symlink_or_reparse(&meta) => {
                NodeModulesDirKind::RealDir
            }
            Ok(meta) if meta.is_dir() || metadata_is_symlink_or_reparse(&meta) => {
                NodeModulesDirKind::SymlinkOrOther
            }
            _ => NodeModulesDirKind::Missing,
        };
        self.node_modules_kind.insert(dir.to_path_buf(), kind);
        kind
    }

    fn is_verified_real_dir(&mut self, path: &Path) -> bool {
        if self.verified_real_dirs.contains(path) {
            return true;
        }
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return false;
        };
        if !meta.is_dir() || metadata_is_symlink_or_reparse(&meta) {
            return false;
        }
        self.verified_real_dirs.insert(path.to_path_buf());
        true
    }

    /// Verify that every component of `candidate` below `ws_root` is a real
    /// non-symlink, non-reparse directory, memoizing verified ancestor
    /// directories so shared parents like `packages/` are statted once across a chain.
    fn is_real_dir_under_root(&mut self, ws_root: &Path, candidate: &Path) -> bool {
        let Ok(rel) = candidate.strip_prefix(ws_root) else {
            return false;
        };
        if rel.as_os_str().is_empty() {
            return false;
        }
        let mut cursor = ws_root.to_path_buf();
        for component in rel.components() {
            let std::path::Component::Normal(name) = component else {
                return false;
            };
            cursor.push(name);
            if !self.is_verified_real_dir(&cursor) {
                return false;
            }
        }
        true
    }
}

/// Resolve a dependency edge from `owner_dir` using only local filesystem links
/// (`link:`/`file:`/`portal:`/`workspace:./...` or installed `node_modules`)
/// without enumerating the entire workspace.
///
/// Returns `Ok(Some(member_dir))` when the edge resolves to a workspace member
/// inside `ws_root`, `Ok(None)` when it is definitely external (or non-member),
/// and `Err(())` when resolution is inconclusive (e.g. not installed yet) and
/// the caller must fall back to full `discover_workspace`.
fn try_resolve_dep_without_discovery(
    ws_root: &Path,
    owner_dir: &Path,
    dep_name: &str,
    spec: &str,
    ctx: &mut TsFastResolveContext,
) -> Result<Option<PathBuf>, ()> {
    let trimmed = spec.trim();
    if let Some(rel) = trimmed
        .strip_prefix("link:")
        .or_else(|| trimmed.strip_prefix("file:"))
        .or_else(|| trimmed.strip_prefix("portal:"))
        .or_else(|| lpm_workspace::workspace_relative_path(trimmed))
    {
        let joined = owner_dir.join(rel);
        if !joined.exists() {
            return Err(());
        }
        let target = plain_canonical_path(&joined);
        return Ok(is_workspace_member_dir_under(ws_root, &target).then_some(target));
    }

    // Walk `owner_dir` up to `ws_root` checking `node_modules/<dep_name>`.
    let mut cur = owner_dir;
    loop {
        let nm_kind = ctx.node_modules_kind(cur);
        if nm_kind != NodeModulesDirKind::Missing {
            let nm_dir = cur.join("node_modules");
            let nm_dep = nm_dir.join(dep_name);
            if let Ok(meta) = std::fs::symlink_metadata(&nm_dep) {
                let lexical_parent_is_real = nm_kind == NodeModulesDirKind::RealDir
                    && !dep_name.contains('\\')
                    && match dep_name.split_once('/') {
                        Some((scope, rest)) if !rest.contains('/') => {
                            ctx.is_verified_real_dir(&nm_dir.join(scope))
                        }
                        Some(_) => false,
                        None => true,
                    };
                if lexical_parent_is_real
                    && metadata_is_symlink_or_reparse(&meta)
                    && let Ok(link_target) = std::fs::read_link(&nm_dep)
                    && is_simple_relative_link_target(&link_target)
                    && let Some(nm_parent) = nm_dep.parent()
                    && let Some(normalized) =
                        lexically_normalize_path(&nm_parent.join(&link_target))
                    && is_workspace_member_dir_under(ws_root, &normalized)
                    && ctx.is_real_dir_under_root(ws_root, &normalized)
                {
                    return Ok(Some(normalized));
                }
                let target = plain_canonical_path(&nm_dep);
                if target.is_dir() {
                    return Ok(is_workspace_member_dir_under(ws_root, &target).then_some(target));
                }
                return Ok(None);
            }
        }
        if cur == ws_root {
            break;
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }

    Err(())
}

#[derive(Default, serde::Deserialize)]
struct TsEligibilityDepEdges {
    #[serde(default)]
    dependencies: HashMap<String, String>,
    #[serde(default, rename = "devDependencies")]
    dev_dependencies: HashMap<String, String>,
    #[serde(default, rename = "optionalDependencies")]
    optional_dependencies: HashMap<String, String>,
    #[serde(default, rename = "peerDependencies")]
    peer_dependencies: HashMap<String, String>,
}

fn parse_ts_eligibility_deps(stripped: &str) -> Option<TsEligibilityDepEdges> {
    if let Ok(fast) = serde_json::from_str::<TsEligibilityDepEdges>(stripped) {
        return Some(fast);
    }
    let pkg = serde_json::from_str::<lpm_workspace::PackageJson>(stripped).ok()?;
    Some(TsEligibilityDepEdges {
        dependencies: pkg.dependencies,
        dev_dependencies: pkg.dev_dependencies,
        optional_dependencies: pkg.optional_dependencies,
        peer_dependencies: pkg.peer_dependencies,
    })
}

/// Fast O(reachable workspace members) eligibility check that avoids reading all
/// workspace member manifests on single-process `lpm run` / `lpm exec` calls.
/// Returns `Some(eligible)` when conclusively decided, or `None` to fall back
/// to full `discover_workspace`.
fn try_fast_workspace_ts_eligibility(ws_root: &Path, canonical_project: &Path) -> Option<bool> {
    let mut start_dir = canonical_project.to_path_buf();
    while !start_dir.join("package.json").is_file() {
        if start_dir == ws_root {
            break;
        }
        start_dir = start_dir.parent()?.to_path_buf();
    }

    let mut ctx = TsFastResolveContext::default();
    let mut visited: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    let mut queue: VecDeque<PathBuf> = VecDeque::new();
    visited.insert(start_dir.clone());
    queue.push_back(start_dir.clone());

    while let Some(dir) = queue.pop_front() {
        let raw = lpm_common::read_text_file_capped(
            &dir.join("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        .ok()?;
        let stripped = lpm_common::strip_utf8_bom_str(&raw);
        if raw_manifest_might_contain_ts(stripped)
            && let Ok(doc) = serde_json::from_str::<serde_json::Value>(stripped)
            && (manifest_declares_executable_ts_entrypoint(&doc)
                || manifest_declares_executable_ts_bin(&doc))
        {
            return Some(true);
        }
        let deps = parse_ts_eligibility_deps(stripped)?;
        for (dep_name, spec) in deps
            .dependencies
            .iter()
            .chain(deps.dev_dependencies.iter())
            .chain(deps.optional_dependencies.iter())
            .chain(deps.peer_dependencies.iter())
        {
            match try_resolve_dep_without_discovery(ws_root, &dir, dep_name, spec, &mut ctx) {
                Ok(Some(member_dir)) => {
                    if visited.insert(member_dir.clone()) {
                        queue.push_back(member_dir);
                    }
                }
                Ok(None) => {}
                Err(()) => return None,
            }
        }
    }

    if start_dir != ws_root {
        let root_raw = lpm_common::read_text_file_capped(
            &ws_root.join("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        .ok()?;
        let root_deps = parse_ts_eligibility_deps(lpm_common::strip_utf8_bom_str(&root_raw))?;
        for (dep_name, spec) in root_deps
            .dependencies
            .iter()
            .chain(root_deps.dev_dependencies.iter())
            .chain(root_deps.optional_dependencies.iter())
        {
            match try_resolve_dep_without_discovery(ws_root, ws_root, dep_name, spec, &mut ctx) {
                Ok(Some(member_dir)) => {
                    if !visited.contains(&member_dir) {
                        let (_, has_bin) = dir_ts_flags_direct(&member_dir);
                        if has_bin {
                            return Some(true);
                        }
                    }
                }
                Ok(None) => {}
                Err(()) => return None,
            }
        }
    }

    Some(false)
}

fn eligible_workspace_root_for_project(project_dir: &Path) -> Option<PathBuf> {
    static PROJECT_CACHE: OnceLock<Mutex<HashMap<PathBuf, Option<PathBuf>>>> = OnceLock::new();
    static GRAPH_CACHE: OnceLock<
        Mutex<HashMap<PathBuf, Option<std::sync::Arc<CachedWorkspaceTsGraph>>>>,
    > = OnceLock::new();

    let canonical_project = plain_canonical_path(project_dir);
    let project_cache = PROJECT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = project_cache.lock()
        && let Some(cached) = guard.get(&canonical_project)
    {
        return cached.clone();
    }

    let ws_root_hint = lpm_workspace::find_workspace_root(project_dir)
        .ok()
        .flatten()
        .map(|p| plain_canonical_path(&p));

    let result = if let Some(ws_root) = ws_root_hint {
        // Fast path: check `project_dir` and its locally linked closure before
        // paying for full workspace discovery across large monorepos.
        let graph_cache = GRAPH_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        let cached_graph = graph_cache
            .lock()
            .ok()
            .and_then(|g| g.get(&ws_root).cloned());
        if let Some(graph_opt) = cached_graph {
            graph_opt.and_then(|graph| {
                graph
                    .project_is_eligible(&canonical_project)
                    .then(|| graph.workspace_root.clone())
            })
        } else if let Some(eligible) =
            try_fast_workspace_ts_eligibility(&ws_root, &canonical_project)
        {
            eligible.then_some(ws_root)
        } else {
            let built = lpm_workspace::discover_workspace(&ws_root)
                .ok()
                .flatten()
                .map(|workspace| {
                    std::sync::Arc::new(CachedWorkspaceTsGraph::from_workspace(
                        &workspace,
                        ws_root.clone(),
                    ))
                });
            if let Ok(mut guard) = graph_cache.lock() {
                guard.insert(ws_root, built.clone());
            }
            built.and_then(|graph| {
                graph
                    .project_is_eligible(&canonical_project)
                    .then(|| graph.workspace_root.clone())
            })
        }
    } else {
        None
    };

    if let Ok(mut guard) = project_cache.lock() {
        guard.insert(canonical_project, result.clone());
    }
    result
}

fn current_inherited_node_options() -> Option<std::ffi::OsString> {
    std::env::var_os("NODE_OPTIONS").or_else(|| {
        std::env::vars_os()
            .find(|(key, _)| key.as_encoded_bytes().eq_ignore_ascii_case(b"NODE_OPTIONS"))
            .map(|(_, value)| value)
    })
}

fn prepend_sanitized_inherited_node_options(
    policy: lpm_common::child_env::ChildEnvPolicy,
    inherited: Option<&std::ffi::OsStr>,
    lpm_flags: String,
) -> String {
    if policy != lpm_common::child_env::ChildEnvPolicy::ProjectCommand {
        return lpm_flags;
    }
    let Some(raw) = inherited else {
        return lpm_flags;
    };
    let cleaned = match lpm_common::child_env::sanitize_inherited_node_options(raw) {
        lpm_common::child_env::SanitizedNodeOptions::Unchanged => match raw.to_str() {
            Some(text) => text.to_owned(),
            None => return lpm_flags,
        },
        lpm_common::child_env::SanitizedNodeOptions::Remove => return lpm_flags,
        lpm_common::child_env::SanitizedNodeOptions::Replace(cleaned) => cleaned,
    };
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        lpm_flags
    } else {
        format!("{trimmed} {lpm_flags}")
    }
}

/// Build trusted environment variables to preload LPM's embedded OXC
/// TypeScript runtime loader for workspace scripts (`lpm run`, `lpm dev`,
/// `lpm test`) when `project_dir` itself or a workspace member in its
/// transitive dependency closure exports executable `.ts`/`.tsx`/`.mts`/`.cts`
/// entrypoints.
///
/// Security invariants:
/// - Never derives `NODE_OPTIONS` from repository text; only uses LPM's own
///   content-verified loader path inside `LpmRoot` (prepended with sanitized
///   inherited caller `NODE_OPTIONS` only under `ProjectCommand`).
/// - Scopes transformation strictly to canonical realpaths beneath the
///   discovered workspace root outside `node_modules`.
/// - Sets `LPM_TS_RUNTIME_OPTIONAL=1` and omits `--disable-warning` so child
///   processes on older Node versions keep working.
pub(crate) fn workspace_ts_runtime_trusted_env(project_dir: &Path) -> Vec<(String, String)> {
    let Some(workspace_root) = eligible_workspace_root_for_project(project_dir) else {
        return Vec::new();
    };
    let canonical_project = plain_canonical_path(project_dir);
    let Ok(lpm_root) = LpmRoot::from_env() else {
        return Vec::new();
    };
    let runtime_root = lpm_root
        .cache_root()
        .join("exec-ts-runtime")
        .join(format!("v{LPM_TS_RUNTIME_LOADER_VERSION}"));
    let Ok(loader) = ensure_lpm_ts_runtime_loader(&runtime_root) else {
        return Vec::new();
    };
    let Ok(transformer) = std::env::current_exe() else {
        return Vec::new();
    };
    let cache_dir = runtime_root.join("transform-cache");
    let inherited = current_inherited_node_options();
    let node_options = prepend_sanitized_inherited_node_options(
        crate::shell::active_child_env_policy(),
        inherited.as_deref(),
        format!("--require={}", quote_node_options_path(&loader)),
    );
    vec![
        ("NODE_OPTIONS".to_string(), node_options),
        (
            "LPM_TS_RUNTIME_PROJECT_DIR".to_string(),
            canonical_project.to_string_lossy().into_owned(),
        ),
        (
            "LPM_TS_RUNTIME_WORKSPACE_ROOT".to_string(),
            workspace_root.to_string_lossy().into_owned(),
        ),
        (
            "LPM_TS_RUNTIME_CACHE_DIR".to_string(),
            cache_dir.to_string_lossy().into_owned(),
        ),
        (
            "LPM_TS_RUNTIME_TRANSFORMER".to_string(),
            transformer.to_string_lossy().into_owned(),
        ),
        (
            "LPM_TS_RUNTIME_PROTOCOL_VERSION".to_string(),
            crate::ts_transform::TRANSFORM_PROTOCOL_VERSION.to_string(),
        ),
        ("LPM_TS_RUNTIME_OPTIONAL".to_string(), "1".to_string()),
    ]
}

fn manifest_declares_executable_ts_bin(doc: &serde_json::Value) -> bool {
    match doc.get("bin") {
        Some(serde_json::Value::String(s)) => is_executable_ts_path(s),
        Some(serde_json::Value::Object(map)) => map
            .values()
            .filter_map(serde_json::Value::as_str)
            .any(is_executable_ts_path),
        _ => false,
    }
}

fn manifest_declares_executable_ts_entrypoint(doc: &serde_json::Value) -> bool {
    let Some(obj) = doc.as_object() else {
        return false;
    };
    for field in ["main", "module"] {
        if obj
            .get(field)
            .and_then(serde_json::Value::as_str)
            .is_some_and(is_executable_ts_path)
        {
            return true;
        }
    }
    obj.get("exports")
        .is_some_and(json_exports_contains_executable_ts)
        || obj
            .get("imports")
            .is_some_and(json_exports_contains_executable_ts)
}

const NODE_SELECTABLE_CONDITIONS: &[&str] = &[
    "node",
    "node-addons",
    "import",
    "require",
    "module-sync",
    "default",
];

fn json_exports_contains_executable_ts(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(s) => is_executable_ts_path(s),
        serde_json::Value::Array(items) => items.iter().any(json_exports_contains_executable_ts),
        serde_json::Value::Object(map) => map.iter().any(|(k, v)| {
            (k.starts_with('.')
                || k.starts_with('#')
                || NODE_SELECTABLE_CONDITIONS.contains(&k.as_str()))
                && json_exports_contains_executable_ts(v)
        }),
        _ => false,
    }
}

fn percent_decode_ascii_path(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

fn is_executable_ts_path(raw: &str) -> bool {
    let path_only = raw.trim().split(['?', '#']).next().unwrap_or("");
    let decoded = if path_only.contains('%') {
        std::borrow::Cow::Owned(percent_decode_ascii_path(path_only))
    } else {
        std::borrow::Cow::Borrowed(path_only)
    };
    let lower = decoded.to_ascii_lowercase();
    if lower.ends_with(".d.ts") || lower.ends_with(".d.mts") || lower.ends_with(".d.cts") {
        return false;
    }
    lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts")
}

pub(crate) fn quote_node_options_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut quoted = String::with_capacity(raw.len() + 2);
    quoted.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            _ => quoted.push(ch),
        }
    }
    quoted.push('"');
    quoted
}

fn runtime_for_strategy(strategy: &ExecStrategy, node_version: Option<String>) -> ExecRuntime {
    match strategy {
        ExecStrategy::Node | ExecStrategy::NodeStripTypes => ExecRuntime::Node {
            version: node_version,
        },
        ExecStrategy::LpmTsRuntime {
            loader,
            transformer,
            ..
        } => ExecRuntime::LpmTsRuntime {
            node_version,
            loader: loader.clone(),
            transformer: transformer.clone(),
        },
        ExecStrategy::LocalTsx { binary } => ExecRuntime::LocalTsx {
            binary: binary.clone(),
        },
    }
}

fn build_command_plan(
    project_dir: &Path,
    strategy: &ExecStrategy,
    file_path: &str,
    extra_args: &[String],
    path: String,
) -> (ExecCommandPlan, Option<NodeLaunchConfig>) {
    match strategy {
        ExecStrategy::Node => {
            let node = build_node_launch_config(
                file_path,
                extra_args,
                path,
                Vec::new(),
                Vec::new(),
                ChildPropagationMode::Disabled,
            );
            (node.to_command_plan(), Some(node))
        }
        ExecStrategy::NodeStripTypes => {
            let node = build_node_launch_config(
                file_path,
                extra_args,
                path,
                vec!["--experimental-strip-types".to_string()],
                Vec::new(),
                ChildPropagationMode::Disabled,
            );
            (node.to_command_plan(), Some(node))
        }
        ExecStrategy::LpmTsRuntime {
            loader,
            cache_dir,
            transformer,
        } => {
            let inherited = current_inherited_node_options();
            let node_options = prepend_sanitized_inherited_node_options(
                crate::shell::active_child_env_policy(),
                inherited.as_deref(),
                lpm_ts_runtime_node_options(loader),
            );
            let mut env_overrides = Vec::with_capacity(9);
            env_overrides.extend([
                (
                    "LPM_TS_RUNTIME_PROJECT_DIR".to_string(),
                    project_dir.to_string_lossy().to_string(),
                ),
                (
                    "LPM_TS_RUNTIME_CACHE_DIR".to_string(),
                    cache_dir.to_string_lossy().to_string(),
                ),
                (
                    "LPM_TS_RUNTIME_TRANSFORMER".to_string(),
                    transformer.to_string_lossy().to_string(),
                ),
                (
                    "LPM_TS_RUNTIME_PROTOCOL_VERSION".to_string(),
                    crate::ts_transform::TRANSFORM_PROTOCOL_VERSION.to_string(),
                ),
                ("LPM_TS_RUNTIME_WORKSPACE_ROOT".to_string(), String::new()),
                ("LPM_TS_RUNTIME_OPTIONAL".to_string(), String::new()),
                ("NODE_OPTIONS".to_string(), node_options),
            ]);
            env_overrides.extend(lpm_ts_runtime_trace_env_overrides());
            let node = build_node_launch_config(
                file_path,
                extra_args,
                path,
                Vec::new(),
                env_overrides,
                ChildPropagationMode::LpmTsRuntime,
            );
            (node.to_command_plan(), Some(node))
        }
        ExecStrategy::LocalTsx { binary } => {
            let mut args = Vec::with_capacity(extra_args.len() + 1);
            args.push(file_path.to_string());
            args.extend(extra_args.iter().cloned());

            (
                ExecCommandPlan {
                    program: binary.clone(),
                    args,
                    path,
                    env_overrides: Vec::new(),
                },
                None,
            )
        }
    }
}

fn lpm_ts_runtime_trace_env_overrides() -> Vec<(String, String)> {
    if std::env::var("LPM_TS_RUNTIME_TRACE").as_deref() != Ok("1") {
        return Vec::new();
    }

    let mut env = Vec::with_capacity(2);
    env.push(("LPM_TS_RUNTIME_TRACE".to_string(), "1".to_string()));
    if let Some(path) = std::env::var_os("LPM_TS_RUNTIME_TRACE_FILE") {
        env.push((
            "LPM_TS_RUNTIME_TRACE_FILE".to_string(),
            path.to_string_lossy().to_string(),
        ));
    }
    env
}

fn build_node_launch_config(
    file_path: &str,
    extra_args: &[String],
    path: String,
    node_flags: Vec<String>,
    env_overrides: Vec<(String, String)>,
    child_propagation: ChildPropagationMode,
) -> NodeLaunchConfig {
    let mut entry_args = Vec::with_capacity(extra_args.len() + 1);
    entry_args.push(file_path.to_string());
    entry_args.extend(extra_args.iter().cloned());

    NodeLaunchConfig {
        program: PathBuf::from("node"),
        node_flags,
        entry_args,
        path,
        env_overrides,
        child_propagation,
    }
}

fn find_local_tsx_binary(project_dir: &Path) -> Option<PathBuf> {
    let names: &[&str] = if cfg!(windows) {
        &["tsx.cmd", "tsx.exe", "tsx"]
    } else {
        &["tsx"]
    };

    for bin_dir in bin_path::find_bin_dirs(project_dir) {
        for name in names {
            let candidate = bin_dir.join(name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }

    None
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    std::fs::metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

fn no_safe_typescript_runtime_error(node_version: Option<&str>) -> LpmError {
    let runtime_detail = node_version.map_or_else(
        || "no compatible Node.js runtime was detected".to_string(),
        |version| format!("detected Node.js {version}, which cannot safely execute TypeScript"),
    );
    LpmError::Exec(format!(
        "{runtime_detail}. LPM will not fall back to `npx tsx` because that can download and execute npm code outside LPM's install-policy/security model. Run `lpm use node@22.18+` to use the LPM-owned TS runtime, or install and pin a local `tsx` dev dependency with LPM, then retry."
    ))
}

fn no_plain_node_typescript_runtime_error(node_version: Option<&str>) -> LpmError {
    let runtime_detail = node_version.map_or_else(
        || "no compatible Node.js runtime was detected".to_string(),
        |version| format!("detected Node.js {version}, which cannot execute TypeScript directly"),
    );
    LpmError::Exec(format!(
        "{runtime_detail}. `--plain-node` disables the LPM TS runtime and project-local TypeScript tools, so LPM will not run project-local `tsx`. Run without `--plain-node`, use `lpm use node@22.18+` for Node's built-in TypeScript support, or invoke an explicit local tool yourself."
    ))
}

fn no_safe_tsx_runtime_error(node_version: Option<&str>, plain_node: bool) -> LpmError {
    if plain_node {
        return LpmError::Exec(
            "`--plain-node` disables the LPM TS runtime, and Node.js built-in TypeScript execution does not support .tsx files. Run without `--plain-node`, or install and invoke a project-pinned TSX runtime explicitly.".to_string(),
        );
    }

    let runtime_detail = node_version.map_or_else(
        || "no compatible Node.js runtime was detected for the LPM TS runtime".to_string(),
        |version| {
            format!(
                "detected Node.js {version}, which cannot load the LPM TS runtime required for .tsx files"
            )
        },
    );
    LpmError::Exec(format!(
        "{runtime_detail}. LPM will not fall back to `npx tsx` because that can download and execute npm code outside LPM's install-policy/security model. Run `lpm use node@22.18+` or install and pin a local `tsx` dev dependency with LPM, then retry."
    ))
}

/// Detect the Node.js version that direct file execution will actually see on PATH.
#[cfg(test)]
fn detect_effective_node_version(
    project_dir: &Path,
) -> lpm_runtime::detect::DetectionResult<Option<String>> {
    let path = bin_path::build_path_with_bins(project_dir)?;
    Ok(effective_node_version(project_dir, &path, None))
}

/// The version of the Node that `path` selects for a file run in
/// `project_dir`, as `node --version` prints it.
fn effective_node_version(
    project_dir: &Path,
    path: &str,
    recorded: Option<&RecordedNodeVersions>,
) -> Option<String> {
    let mut versions = recorded.cloned().map_or_else(
        PathNodeVersionCache::default,
        PathNodeVersionCache::with_recorded_versions,
    );
    versions
        .resolve(project_dir, std::ffi::OsStr::new(path))
        .version()
        .map(|version| format!("v{version}"))
}

/// Parse major.minor from a version string like "22.6.0" into (22, 6).
fn parse_major_minor(version: &str) -> (u32, u32) {
    let mut parts = version.trim_start_matches('v').split('.');
    let major = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (major, minor)
}

#[cfg(not(unix))]
fn exit_code_from_status(status: &ExitStatus) -> i32 {
    status.code().unwrap_or(1)
}

#[cfg(unix)]
fn exit_code_from_status(status: &ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;

    status
        .code()
        .unwrap_or_else(|| status.signal().map_or(1, |signal| 128 + signal))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[cfg(unix)]
    fn make_executable(path: &Path) {
        use std::os::unix::fs::PermissionsExt;

        let mut perms = fs::metadata(path).expect("script must exist").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).expect("failed to mark script executable");
    }

    #[cfg(not(unix))]
    fn make_executable(_path: &Path) {}

    fn write_fake_node(project_dir: &Path, version: &str) {
        let bin_dir = project_dir.join("node_modules/.bin");
        fs::create_dir_all(&bin_dir).unwrap();

        #[cfg(unix)]
        {
            let node_path = bin_dir.join("node");
            fs::write(&node_path, format!("#!/bin/sh\necho {version}\n")).unwrap();
            make_executable(&node_path);
        }

        #[cfg(windows)]
        {
            let node_path = bin_dir.join("node.cmd");
            fs::write(&node_path, format!("@echo off\r\necho {version}\r\n")).unwrap();
        }
    }

    fn write_local_tsx(project_dir: &Path) -> PathBuf {
        let bin_dir = project_dir.join("node_modules/.bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let tsx_path = if cfg!(windows) {
            bin_dir.join("tsx.cmd")
        } else {
            bin_dir.join("tsx")
        };
        let script = if cfg!(windows) {
            "@echo off\r\necho tsx\r\n"
        } else {
            "#!/bin/sh\necho tsx\n"
        };
        fs::write(&tsx_path, script).unwrap();
        make_executable(&tsx_path);
        tsx_path
    }

    fn write_project_file(project_dir: &Path, file_name: &str) {
        fs::write(project_dir.join("package.json"), "{}").unwrap();
        fs::write(project_dir.join(file_name), "console.log('hello')").unwrap();
    }

    fn test_options(project_dir: &Path) -> ExecOptions {
        ExecOptions {
            runtime_cache_root: Some(project_dir.join(".lpm-test-exec-runtime")),
            ..ExecOptions::default()
        }
    }

    fn plain_node_options(project_dir: &Path) -> ExecOptions {
        ExecOptions {
            plain_node: true,
            runtime_cache_root: Some(project_dir.join(".lpm-test-exec-runtime")),
            ..ExecOptions::default()
        }
    }

    #[test]
    fn exec_file_runs_javascript_with_node() {
        let dir = tempfile::tempdir().unwrap();
        write_project_file(dir.path(), "hello.js");

        let options = test_options(dir.path());
        let result = exec_file_with_options(dir.path(), "hello.js", &[], &options);
        assert!(result.is_ok(), "JavaScript exec should run through node");
    }

    #[test]
    fn exec_file_forwards_extra_args_to_javascript() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package.json"), "{}").unwrap();
        fs::write(
            dir.path().join("args.js"),
            "process.exit(process.argv.includes('--port') ? 0 : 1)",
        )
        .unwrap();

        let options = test_options(dir.path());
        let result = exec_file_with_options(
            dir.path(),
            "args.js",
            &["--port".into(), "3000".into()],
            &options,
        );
        assert!(
            result.is_ok(),
            "extra args including --port should pass through"
        );
    }

    #[test]
    fn build_exec_plan_errors_when_target_file_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package.json"), "{}").unwrap();

        let options = test_options(dir.path());
        let err = build_exec_plan(dir.path(), "nonexistent.js", &[], &options).unwrap_err();
        assert!(err.to_string().contains("not found"));
    }

    #[test]
    fn build_exec_plan_errors_when_extension_is_unsupported() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package.json"), "{}").unwrap();
        fs::write(dir.path().join("data.csv"), "a,b,c").unwrap();

        let options = test_options(dir.path());
        let err = build_exec_plan(dir.path(), "data.csv", &[], &options).unwrap_err();
        let message = err.to_string();
        assert!(
            message.contains(".csv"),
            "error should mention the extension"
        );
        assert!(
            message.contains(".ts"),
            "error should list supported file types"
        );
    }

    #[test]
    fn build_exec_plan_uses_node_for_javascript_files() {
        let dir = tempfile::tempdir().unwrap();
        write_project_file(dir.path(), "hello.mjs");

        write_fake_node(dir.path(), "v20.5.0");
        let options = test_options(dir.path());
        let plan = build_exec_plan(dir.path(), "hello.mjs", &[], &options).unwrap();

        assert_eq!(plan.file_kind, ExecFileKind::JavaScript);
        assert_eq!(plan.strategy, ExecStrategy::Node);
        assert_eq!(plan.command.program, PathBuf::from("node"));
    }

    #[test]
    fn build_exec_plan_keeps_javascript_on_node_when_lpm_runtime_is_available() {
        let dir = tempfile::tempdir().unwrap();
        write_project_file(dir.path(), "hello.js");
        write_fake_node(dir.path(), "v22.18.0");
        let options = test_options(dir.path());

        let plan = build_exec_plan(dir.path(), "hello.js", &[], &options).unwrap();

        assert_eq!(plan.strategy, ExecStrategy::Node);
        assert!(plan.command.env_overrides.is_empty());
        assert!(matches!(
            plan.node_launch
                .as_ref()
                .expect("node launch config")
                .child_propagation,
            ChildPropagationMode::Disabled
        ));
    }

    #[test]
    fn build_exec_plan_uses_lpm_ts_runtime_for_typescript_when_available() {
        let dir = tempfile::tempdir().unwrap();
        write_project_file(dir.path(), "hello.ts");
        write_fake_node(dir.path(), "v23.6.0");
        let options = test_options(dir.path());

        let plan = build_exec_plan(dir.path(), "hello.ts", &[], &options).unwrap();

        assert_eq!(plan.file_kind, ExecFileKind::TypeScript);
        assert!(matches!(plan.strategy, ExecStrategy::LpmTsRuntime { .. }));
        assert_eq!(plan.command.args, vec!["hello.ts"]);
        assert!(
            plan.command
                .env_overrides
                .iter()
                .any(|(key, value)| key == "NODE_OPTIONS"
                    && value.contains("lpm-ts-runtime-loader.cjs")),
            "LPM TS runtime must install its controlled NODE_OPTIONS"
        );
        assert!(matches!(
            plan.node_launch
                .as_ref()
                .expect("node launch config")
                .child_propagation,
            ChildPropagationMode::LpmTsRuntime
        ));
    }

    #[test]
    fn build_exec_plan_uses_strip_types_for_node_22_6_typescript() {
        let dir = tempfile::tempdir().unwrap();
        write_project_file(dir.path(), "hello.ts");
        write_fake_node(dir.path(), "v22.6.0");
        let options = test_options(dir.path());

        let plan = build_exec_plan(dir.path(), "hello.ts", &[], &options).unwrap();

        assert_eq!(plan.strategy, ExecStrategy::NodeStripTypes);
        assert_eq!(
            plan.command.args,
            vec!["--experimental-strip-types", "hello.ts"]
        );
    }

    #[test]
    fn build_exec_plan_prefers_strip_types_over_local_tsx_for_node_22_6_typescript() {
        let dir = tempfile::tempdir().unwrap();
        write_project_file(dir.path(), "hello.ts");
        write_fake_node(dir.path(), "v22.6.0");
        write_local_tsx(dir.path());
        let options = test_options(dir.path());

        let plan = build_exec_plan(dir.path(), "hello.ts", &[], &options).unwrap();

        assert_eq!(plan.strategy, ExecStrategy::NodeStripTypes);
        assert_eq!(
            plan.command.args,
            vec!["--experimental-strip-types", "hello.ts"]
        );
    }

    #[test]
    fn build_exec_plan_uses_lpm_ts_runtime_for_node_22_18() {
        let dir = tempfile::tempdir().unwrap();
        write_project_file(dir.path(), "hello.ts");
        write_fake_node(dir.path(), "v22.18.0");
        let options = test_options(dir.path());

        let plan = build_exec_plan(dir.path(), "hello.ts", &[], &options).unwrap();

        assert!(matches!(plan.strategy, ExecStrategy::LpmTsRuntime { .. }));
        assert_eq!(plan.command.args, vec!["hello.ts"]);
    }

    #[test]
    fn build_exec_plan_uses_local_tsx_when_node_cannot_run_typescript() {
        let dir = tempfile::tempdir().unwrap();
        write_project_file(dir.path(), "hello.ts");
        write_fake_node(dir.path(), "v20.5.0");
        let tsx_path = write_local_tsx(dir.path());
        let options = test_options(dir.path());

        let plan = build_exec_plan(dir.path(), "hello.ts", &[], &options).unwrap();

        assert_eq!(
            plan.strategy,
            ExecStrategy::LocalTsx {
                binary: tsx_path.clone()
            }
        );
        assert_eq!(plan.command.program, tsx_path);
    }

    #[test]
    fn build_exec_plan_uses_lpm_ts_runtime_for_tsx_when_node_supports_it() {
        let dir = tempfile::tempdir().unwrap();
        write_project_file(dir.path(), "view.tsx");
        write_fake_node(dir.path(), "v22.18.0");
        let options = test_options(dir.path());

        let plan = build_exec_plan(dir.path(), "view.tsx", &[], &options).unwrap();

        assert!(matches!(plan.strategy, ExecStrategy::LpmTsRuntime { .. }));
        assert_eq!(plan.command.program, PathBuf::from("node"));
    }

    #[test]
    fn build_exec_plan_uses_local_tsx_for_tsx_when_node_cannot_load_lpm_runtime() {
        let dir = tempfile::tempdir().unwrap();
        write_project_file(dir.path(), "view.tsx");
        write_fake_node(dir.path(), "v20.5.0");
        let tsx_path = write_local_tsx(dir.path());
        let options = test_options(dir.path());

        let plan = build_exec_plan(dir.path(), "view.tsx", &[], &options).unwrap();

        assert_eq!(
            plan.strategy,
            ExecStrategy::LocalTsx {
                binary: tsx_path.clone()
            }
        );
        assert_eq!(plan.command.program, tsx_path);
    }

    #[test]
    fn build_exec_plan_refuses_tsx_without_lpm_runtime_or_local_tsx() {
        let dir = tempfile::tempdir().unwrap();
        write_project_file(dir.path(), "view.tsx");
        write_fake_node(dir.path(), "v20.5.0");
        let options = test_options(dir.path());

        let err = build_exec_plan(dir.path(), "view.tsx", &[], &options).unwrap_err();
        let message = err.to_string();

        assert!(
            message.contains("will not fall back to `npx tsx`"),
            "TSX fallback error must explain that unsafe npx is refused: {message}"
        );
    }

    #[test]
    fn build_exec_plan_plain_node_uses_native_typescript_without_lpm_runtime() {
        let dir = tempfile::tempdir().unwrap();
        write_project_file(dir.path(), "hello.ts");
        write_fake_node(dir.path(), "v22.18.0");
        let options = plain_node_options(dir.path());

        let plan = build_exec_plan(dir.path(), "hello.ts", &[], &options).unwrap();

        assert_eq!(plan.strategy, ExecStrategy::Node);
        assert!(plan.command.env_overrides.is_empty());
        assert!(matches!(
            plan.node_launch
                .as_ref()
                .expect("node launch config")
                .child_propagation,
            ChildPropagationMode::Disabled
        ));
    }

    #[test]
    fn build_exec_plan_plain_node_refuses_local_tsx_for_typescript() {
        let dir = tempfile::tempdir().unwrap();
        write_project_file(dir.path(), "hello.ts");
        write_fake_node(dir.path(), "v20.5.0");
        write_local_tsx(dir.path());
        let options = plain_node_options(dir.path());

        let err = build_exec_plan(dir.path(), "hello.ts", &[], &options).unwrap_err();
        let message = err.to_string();

        assert!(
            message.contains("--plain-node"),
            "plain-node TypeScript error must explain that local tsx is disabled: {message}"
        );
    }

    #[test]
    fn build_exec_plan_plain_node_refuses_tsx_without_lpm_runtime() {
        let dir = tempfile::tempdir().unwrap();
        write_project_file(dir.path(), "view.tsx");
        write_fake_node(dir.path(), "v22.18.0");
        let options = plain_node_options(dir.path());

        let err = build_exec_plan(dir.path(), "view.tsx", &[], &options).unwrap_err();

        assert!(
            err.to_string().contains("`--plain-node` disables"),
            "plain-node TSX error must explain the disabled augmentation: {err}"
        );
    }

    #[test]
    fn build_exec_plan_refuses_typescript_without_safe_runtime() {
        let dir = tempfile::tempdir().unwrap();
        write_project_file(dir.path(), "hello.ts");
        write_fake_node(dir.path(), "v20.5.0");
        let options = test_options(dir.path());

        let err = build_exec_plan(dir.path(), "hello.ts", &[], &options).unwrap_err();
        let message = err.to_string();

        assert!(
            message.contains("will not fall back to `npx tsx`"),
            "TypeScript fallback error must explain why npx is refused: {message}"
        );
        assert!(
            message.contains("lpm use node@22.18+"),
            "TypeScript fallback error must suggest a managed Node runtime: {message}"
        );
    }

    #[test]
    fn build_exec_plan_preserves_relative_file_argument() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package.json"), "{}").unwrap();

        let src_dir = dir.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(src_dir.join("script.js"), "console.log('nested')").unwrap();

        write_fake_node(dir.path(), "v20.5.0");
        let options = test_options(dir.path());
        let plan = build_exec_plan(dir.path(), "src/script.js", &[], &options).unwrap();

        assert_eq!(plan.command.args, vec!["src/script.js"]);
    }

    #[test]
    fn exec_file_returns_exit_code_from_failing_script() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package.json"), "{}").unwrap();
        fs::write(dir.path().join("fail.js"), "process.exit(42)").unwrap();

        let options = test_options(dir.path());
        let err = exec_file_with_options(dir.path(), "fail.js", &[], &options).unwrap_err();

        match err {
            LpmError::ExitCode(code) => assert_eq!(code, 42),
            other => panic!("expected ExitCode(42), got: {other}"),
        }
    }

    #[test]
    fn parse_major_minor_accepts_node_version_shapes() {
        assert_eq!(parse_major_minor("22.6.0"), (22, 6));
        assert_eq!(parse_major_minor("v23.6.1"), (23, 6));
        assert_eq!(parse_major_minor("20.20.2"), (20, 20));
        assert_eq!(parse_major_minor("24"), (24, 0));
        assert_eq!(parse_major_minor("abc.def"), (0, 0));
    }

    #[test]
    fn describe_exec_target_uses_the_planned_runtime_label() {
        let dir = tempfile::tempdir().unwrap();
        write_project_file(dir.path(), "hello.ts");
        write_fake_node(dir.path(), "v23.6.0");
        let options = test_options(dir.path());

        let target = describe_exec_target_with_options(dir.path(), "hello.ts", &options).unwrap();

        assert_eq!(target.runtime_label, "Node.js v23.6.0 + LPM TS runtime");
    }

    #[cfg(unix)]
    #[test]
    fn exec_plan_uses_a_recorded_node_version_instead_of_probing() {
        use std::io::Write;

        let dir = tempfile::tempdir().unwrap();
        write_project_file(dir.path(), "hello.js");
        let bin_dir = dir.path().join("node_modules/.bin");
        fs::create_dir_all(&bin_dir).unwrap();
        // Passes the Node binary checks but cannot run, so only a recorded
        // version can name it.
        let node = bin_dir.join("node");
        let mut file = fs::File::create(&node).unwrap();
        file.write_all(b"\x7fELF").unwrap();
        file.set_len(16 * 1024 * 1024).unwrap();
        make_executable(&node);
        let path = bin_path::build_path_with_bins(dir.path()).unwrap();
        let fingerprint = lpm_runtime::effective::probe_node_fingerprint_on_path(
            dir.path(),
            std::ffi::OsStr::new(&path),
        )
        .unwrap();
        let records = dir.path().join("node-versions");
        fs::create_dir_all(&records).unwrap();
        fs::write(records.join(&fingerprint), "22.9.0\n").unwrap();
        let options = ExecOptions {
            recorded_node_versions: Some(RecordedNodeVersions::at(&records)),
            ..test_options(dir.path())
        };

        let target = describe_exec_target_with_options(dir.path(), "hello.js", &options).unwrap();

        assert_eq!(target.runtime_label, "Node.js v22.9.0");
    }

    #[test]
    fn detect_effective_node_version_reads_the_exec_path_node() {
        let dir = tempfile::tempdir().unwrap();
        write_fake_node(dir.path(), "v22.9.0");

        assert_eq!(
            detect_effective_node_version(dir.path())
                .unwrap()
                .as_deref(),
            Some("v22.9.0")
        );
    }

    #[test]
    fn workspace_ts_eligibility_handles_percent_encoded_exports_and_workspace_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let app_dir = root.join("apps/web");
        let helper_dir = root.join("packages/helper");
        let aliased_dir = root.join("packages/aliased");
        for p in [&app_dir, &helper_dir, &aliased_dir] {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["apps/*","packages/*"]}"#,
        )
        .unwrap();
        // Percent-encoded `.ts` must pass the raw manifest prefilter.
        fs::write(
            helper_dir.join("package.json"),
            r#"{"name":"@fixture/helper","version":"1.0.0","exports":"./src/index%2Ets"}"#,
        )
        .unwrap();
        fs::write(
            aliased_dir.join("package.json"),
            r#"{"name":"@fixture/aliased","version":"1.0.0","exports":"./src/index.%74s"}"#,
        )
        .unwrap();
        // `workspace:../helper` relative alias and `workspace:@fixture/aliased@*` alias.
        fs::write(
            app_dir.join("package.json"),
            r#"{
                "name": "@fixture/web",
                "version": "1.0.0",
                "dependencies": {
                    "assist": "workspace:../../packages/helper",
                    "ui": "workspace:@fixture/aliased@*"
                }
            }"#,
        )
        .unwrap();

        assert!(raw_manifest_might_contain_ts(
            r#"{"exports":"./src/index%2Ets"}"#
        ));
        assert!(raw_manifest_might_contain_ts(
            r#"{"exports":"./src/index.%74s"}"#
        ));
        assert!(eligible_workspace_root_for_project(&app_dir).is_some());
    }

    #[cfg(unix)]
    #[test]
    fn ts_eligibility_resolves_relative_links_through_symlinked_node_modules_and_scope() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let web_dir = root.join("apps/web");
        let decoy_dir = root.join("apps/web/lib");
        let shared_nm = root.join("shared/node_modules");
        let real_lib = root.join("shared/lib");
        let scope_store = root.join("store/deep/scope");
        let scoped_ts = root.join("store/packages/tsdep");
        let scoped_decoy = root.join("apps/packages/tsdep");
        for p in [
            &web_dir,
            &decoy_dir,
            &shared_nm,
            &real_lib,
            &scope_store,
            &scoped_ts,
            &scoped_decoy,
        ] {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["apps/*","shared/*","store/packages/*"]}"#,
        )
        .unwrap();
        fs::write(
            decoy_dir.join("package.json"),
            r#"{"name":"decoy","version":"1.0.0","main":"./index.js"}"#,
        )
        .unwrap();
        fs::write(
            real_lib.join("package.json"),
            r#"{"name":"lib","version":"1.0.0","main":"./index.ts"}"#,
        )
        .unwrap();
        fs::write(
            web_dir.join("package.json"),
            r#"{"name":"@acme/web","version":"1.0.0","dependencies":{"lib":"workspace:*"}}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink("../../shared/node_modules", web_dir.join("node_modules"))
            .unwrap();
        std::os::unix::fs::symlink("../lib", shared_nm.join("lib")).unwrap();

        assert_eq!(
            try_fast_workspace_ts_eligibility(&root, &web_dir),
            Some(true),
            "symlinked node_modules must resolve relative link against physical directory"
        );

        // Now test a real node_modules containing a symlinked @scope directory.
        let app2 = root.join("apps/scoped");
        fs::create_dir_all(app2.join("node_modules")).unwrap();
        fs::write(
            scoped_decoy.join("package.json"),
            r#"{"name":"@acme/tsdep","version":"1.0.0","main":"./index.js"}"#,
        )
        .unwrap();
        fs::write(
            scoped_ts.join("package.json"),
            r#"{"name":"@acme/tsdep","version":"1.0.0","main":"./index.ts"}"#,
        )
        .unwrap();
        fs::write(
            app2.join("package.json"),
            r#"{"name":"@acme/scoped","version":"1.0.0","dependencies":{"@acme/tsdep":"workspace:*"}}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink("../../../store/deep/scope", app2.join("node_modules/@acme"))
            .unwrap();
        std::os::unix::fs::symlink("../../packages/tsdep", scope_store.join("tsdep")).unwrap();

        assert_eq!(
            try_fast_workspace_ts_eligibility(&root, &app2),
            Some(true),
            "symlinked @scope directory must resolve relative link against physical directory"
        );

        // Relative link with `..` after a symlinked intermediate component
        // (`../../../alias/../lib`) must fall back to filesystem canonicalization
        // rather than lexically cancelling `alias/..`.
        let app3 = root.join("apps/midlink");
        let packages_child = root.join("packages/child");
        let packages_lib = root.join("packages/lib");
        let root_decoy_lib = root.join("lib");
        for p in [
            app3.join("node_modules"),
            packages_child,
            packages_lib.clone(),
            root_decoy_lib.clone(),
        ] {
            fs::create_dir_all(&p).unwrap();
        }
        fs::write(
            root_decoy_lib.join("package.json"),
            r#"{"name":"lib","version":"1.0.0","main":"./index.js"}"#,
        )
        .unwrap();
        fs::write(
            packages_lib.join("package.json"),
            r#"{"name":"lib","version":"1.0.0","main":"./index.ts"}"#,
        )
        .unwrap();
        fs::write(
            app3.join("package.json"),
            r#"{"name":"@acme/midlink","version":"1.0.0","dependencies":{"lib":"workspace:*"}}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink("packages/child", root.join("alias")).unwrap();
        std::os::unix::fs::symlink("../../../alias/../lib", app3.join("node_modules/lib")).unwrap();

        assert_eq!(
            try_fast_workspace_ts_eligibility(&root, &app3),
            Some(true),
            "relative link with `..` after a symlink component must canonicalize rather than cancel lexically"
        );
    }

    #[test]
    fn ts_runtime_build_time_sha256_constants_match_decompressed_assets() {
        assert_eq!(
            env!("LPM_TS_RUNTIME_LOADER_SHA256"),
            sha256_hex(lpm_ts_runtime_loader_source().as_bytes())
        );
        assert_eq!(
            env!("LPM_TS_RUNTIME_WORKER_SHA256"),
            sha256_hex(lpm_ts_runtime_worker_source().as_bytes())
        );
    }

    #[test]
    fn ensure_lpm_ts_runtime_asset_skips_source_decompression_when_disk_hash_matches() {
        let dir = tempfile::tempdir().unwrap();
        let path = ensure_lpm_ts_runtime_asset(
            dir.path(),
            "lpm-ts-runtime-loader.cjs",
            env!("LPM_TS_RUNTIME_LOADER_SHA256"),
            lpm_ts_runtime_loader_source,
            "loader",
        )
        .unwrap();
        assert!(path.is_file());

        let warm = ensure_lpm_ts_runtime_asset(
            dir.path(),
            "lpm-ts-runtime-loader.cjs",
            env!("LPM_TS_RUNTIME_LOADER_SHA256"),
            || panic!("warm run must not decompress embedded asset when disk hash matches"),
            "loader",
        )
        .unwrap();
        assert_eq!(warm, path);
    }

    #[test]
    fn ts_runtime_node_options_preserves_sanitized_inherited_flags_under_project_command_only() {
        use lpm_common::child_env::ChildEnvPolicy;
        use std::ffi::OsStr;

        let loader_flag = "--require=\"/cache/lpm-ts-runtime-loader.cjs\"".to_string();

        assert_eq!(
            prepend_sanitized_inherited_node_options(
                ChildEnvPolicy::ProjectCommand,
                Some(OsStr::new("--max-old-space-size=4096")),
                loader_flag.clone(),
            ),
            "--max-old-space-size=4096 --require=\"/cache/lpm-ts-runtime-loader.cjs\""
        );

        assert_eq!(
            prepend_sanitized_inherited_node_options(
                ChildEnvPolicy::ProjectCommand,
                Some(OsStr::new(
                    "--max-old-space-size=4096 --disable-warning=ExperimentalWarning --require=/old/lpm-ts-runtime-loader.cjs --trace-warnings"
                )),
                loader_flag.clone(),
            ),
            "--max-old-space-size=4096 --trace-warnings --require=\"/cache/lpm-ts-runtime-loader.cjs\""
        );

        assert_eq!(
            prepend_sanitized_inherited_node_options(
                ChildEnvPolicy::StrictScrub,
                Some(OsStr::new("--max-old-space-size=4096")),
                loader_flag.clone(),
            ),
            loader_flag
        );
    }

    #[cfg(unix)]
    #[test]
    fn workspace_ts_runtime_and_exec_plan_preserve_inherited_node_options_under_project_command() {
        const SUB_CHILD: &str = "LPM_TEST_EXEC_TS_NODE_OPTIONS_POLICY";
        if let Ok(mode) = std::env::var(SUB_CHILD) {
            let strict = mode == "strict";
            crate::shell::set_strict_scrub_env(strict);

            let dir = tempfile::tempdir().unwrap();
            let root = std::fs::canonicalize(dir.path()).unwrap();
            let app_dir = root.join("apps/web");
            let pkg_dir = root.join("packages/shared");
            fs::create_dir_all(&app_dir).unwrap();
            fs::create_dir_all(&pkg_dir).unwrap();
            fs::write(
                root.join("package.json"),
                r#"{"name":"root","private":true,"workspaces":["apps/*","packages/*"]}"#,
            )
            .unwrap();
            fs::write(
                pkg_dir.join("package.json"),
                r#"{"name":"@acme/shared","version":"1.0.0","exports":"./index.ts"}"#,
            )
            .unwrap();
            fs::write(
                app_dir.join("package.json"),
                r#"{"name":"@acme/web","version":"1.0.0","dependencies":{"@acme/shared":"workspace:*"}}"#,
            )
            .unwrap();

            let trusted = workspace_ts_runtime_trusted_env(&app_dir);
            let workspace_node_options = trusted
                .iter()
                .find(|(k, _)| k == "NODE_OPTIONS")
                .map(|(_, v)| v.as_str())
                .expect("workspace TS runtime must emit NODE_OPTIONS");

            write_project_file(dir.path(), "hello.ts");
            write_fake_node(dir.path(), "v23.6.0");
            let options = test_options(dir.path());
            let plan = build_exec_plan(dir.path(), "hello.ts", &[], &options).unwrap();
            let exec_node_options = plan
                .command
                .env_overrides
                .iter()
                .find(|(k, _)| k == "NODE_OPTIONS")
                .map(|(_, v)| v.as_str())
                .expect("lpm exec TS plan must emit NODE_OPTIONS");

            if strict {
                assert!(
                    !workspace_node_options.contains("--max-old-space-size=4096"),
                    "StrictScrub must drop inherited NODE_OPTIONS for workspace TS runtime: {workspace_node_options}"
                );
                assert!(
                    !exec_node_options.contains("--max-old-space-size=4096"),
                    "StrictScrub must drop inherited NODE_OPTIONS for lpm exec TS runtime: {exec_node_options}"
                );
            } else {
                assert!(
                    workspace_node_options.starts_with("--max-old-space-size=4096 --require="),
                    "ProjectCommand must prepend sanitized inherited NODE_OPTIONS before workspace loader: {workspace_node_options}"
                );
                assert!(
                    !workspace_node_options.contains("/stale/lpm-ts-runtime-loader.cjs"),
                    "stale loader token must be stripped from inherited NODE_OPTIONS: {workspace_node_options}"
                );
                assert!(
                    exec_node_options.starts_with(
                        "--max-old-space-size=4096 --disable-warning=ExperimentalWarning --require="
                    ),
                    "ProjectCommand must prepend sanitized inherited NODE_OPTIONS before exec loader: {exec_node_options}"
                );
                assert!(
                    !exec_node_options.contains("/stale/lpm-ts-runtime-loader.cjs"),
                    "stale loader token must be stripped from exec inherited NODE_OPTIONS: {exec_node_options}"
                );
            }
            return;
        }

        let tmp_home = tempfile::tempdir().unwrap();
        for mode in ["project", "strict"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "exec::tests::workspace_ts_runtime_and_exec_plan_preserve_inherited_node_options_under_project_command",
                    "--nocapture",
                ])
                .env(SUB_CHILD, mode)
                .env("HOME", tmp_home.path())
                .env("LPM_HOME", tmp_home.path())
                .env(
                    "NODE_OPTIONS",
                    "--max-old-space-size=4096 --require=/stale/lpm-ts-runtime-loader.cjs",
                )
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "subprocess mode={mode} failed:\nstdout={}\nstderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}
