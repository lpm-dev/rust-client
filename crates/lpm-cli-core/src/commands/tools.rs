use super::tool_execution::{
    self as process, Captured, MemberResult, PreparationFailure, StdioMode, ToolOutcome,
    emit_envelope, finish_single_tool, member_result, runner_error, selected_schedule_state,
};

use super::tools_ui;
use crate::{CheckEngine, install_ui};
use futures::stream::{FuturesUnordered, StreamExt};
use lpm_common::{LpmError, UsageKind};
use std::collections::{HashMap, HashSet};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

#[derive(Clone, Copy)]
pub enum WorkspaceConcurrency {
    HostDefault,
    Configured { cli_value: Option<NonZeroUsize> },
}

impl WorkspaceConcurrency {
    fn resolve(self, workspace_root: &Path) -> Result<usize, LpmError> {
        let value = match self {
            Self::HostDefault => {
                crate::workspace_concurrency_config::default_workspace_concurrency()
            }
            Self::Configured { cli_value } => {
                crate::workspace_concurrency_config::resolve_workspace_concurrency(
                    workspace_root,
                    cli_value,
                )?
            }
        };
        Ok(value.get())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RunnerTool {
    Test,
    Bench,
}

impl RunnerTool {
    fn from_label(label: &str) -> Result<Self, LpmError> {
        match label {
            "test" => Ok(Self::Test),
            "bench" => Ok(Self::Bench),
            _ => Err(LpmError::Internal(format!("unknown runner tool: {label}"))),
        }
    }

    fn env_stage(self) -> lpm_env::EnvStage {
        match self {
            Self::Test => lpm_env::EnvStage::Test,
            Self::Bench => lpm_env::EnvStage::Runtime,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Test => "test",
            Self::Bench => "bench",
        }
    }
}

/// A tool that runs once per selected workspace member.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MemberTool {
    Lint,
    Fmt,
    Runner(RunnerTool),
}

impl MemberTool {
    fn label(self) -> &'static str {
        match self {
            Self::Lint => "lint",
            Self::Fmt => "fmt",
            Self::Runner(tool) => tool.label(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum RunnerInvocation {
    LocalBin {
        name: &'static str,
        base_args: Vec<String>,
    },
    RuntimeBin {
        name: &'static str,
        base_args: Vec<String>,
    },
    PackageScript(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct DetectedRunner {
    label: &'static str,
    invocation: RunnerInvocation,
}

const OXLINT_TSGOLINT_PATH_ENV: &str = "OXLINT_TSGOLINT_PATH";

fn lint_args_need_tsgolint(args: &[String]) -> bool {
    let mut type_aware = false;
    let mut type_check = false;
    let mut type_check_only = false;
    for arg in args.iter().take_while(|arg| arg.as_str() != "--") {
        if matches!(arg.as_str(), "--help" | "-h" | "--version" | "-V") {
            return false;
        }
        let (key, value) = arg.split_once('=').unwrap_or((arg.as_str(), "true"));
        let enabled = value != "false";
        match key {
            "--type-aware" => type_aware = enabled,
            "--type-check" => type_check = enabled,
            "--type-check-only" => type_check_only = enabled,
            _ => {}
        }
    }
    type_aware || type_check || type_check_only
}

struct OxlintConfigInspection {
    type_aware: bool,
    has_extends: bool,
}

fn inspect_oxlint_config(dir: &Path) -> Option<OxlintConfigInspection> {
    let mut found_config = false;
    let mut type_aware = false;
    let mut has_extends = false;
    for name in [".oxlintrc.json", ".oxlintrc.jsonc"] {
        let path = dir.join(name);
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        found_config = true;
        if meta.len() > 256 * 1024 {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(&path) {
            let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
            if compact.contains("\"typeAware\":true") || compact.contains("\"typeCheck\":true") {
                type_aware = true;
            }
            if compact.contains("\"extends\":[") || compact.contains("\"extends\":\"") {
                has_extends = true;
            }
        }
    }
    found_config.then_some(OxlintConfigInspection {
        type_aware,
        has_extends,
    })
}

fn oxlint_config_enables_type_aware(dir: &Path) -> bool {
    inspect_oxlint_config(dir).is_some_and(|cfg| cfg.type_aware)
}

fn should_enable_member_type_aware(
    plugin: &str,
    member_dir: &Path,
    workspace_root: &Path,
    cli_type_aware: bool,
    root_config_type_aware: bool,
) -> bool {
    if plugin != "oxlint" {
        return false;
    }
    if cli_type_aware {
        return true;
    }
    let mut current = Some(member_dir);
    while let Some(dir) = current {
        if dir == workspace_root {
            return root_config_type_aware;
        }
        if let Some(cfg) = inspect_oxlint_config(dir) {
            if cfg.type_aware {
                return true;
            }
            if !cfg.has_extends {
                return false;
            }
        }
        current = dir.parent().filter(|p| p.starts_with(workspace_root));
    }
    root_config_type_aware
}

fn tsgolint_env_is_set() -> bool {
    std::env::var_os(OXLINT_TSGOLINT_PATH_ENV).is_some_and(|value| !value.is_empty())
}

fn has_local_tsgolint(dir: &Path, boundary: &Path) -> bool {
    lpm_runner::script::resolve_local_bin_path_bounded(dir, boundary, "tsrs-lint").is_ok()
        || lpm_runner::script::resolve_local_bin_path_bounded(dir, boundary, "tsgolint").is_ok()
}

fn current_platform_has_bundled_tsgolint() -> bool {
    lpm_runtime::platform::Platform::detect()
        .is_ok_and(|p| lpm_plugin::bundled_engine_asset("tsgolint", &p.to_string()).is_some())
}

fn needs_managed_tsgolint(dir: &Path, boundary: &Path, args: &[String]) -> bool {
    (lint_args_need_tsgolint(args) || oxlint_config_enables_type_aware(dir))
        && !tsgolint_env_is_set()
        && current_platform_has_bundled_tsgolint()
        && !has_local_tsgolint(dir, boundary)
}

/// Synchronous fast path for single-package `lpm lint` when Oxlint is
/// already cached locally. Returns `Ok(None)` when async download is needed.
pub fn try_lint_sync(
    project_dir: &Path,
    args: &[String],
    json_output: bool,
) -> Result<Option<()>, LpmError> {
    check_lint_targets_within_focus(project_dir, args)?;
    let start = std::time::Instant::now();
    let version = effective_tool_version(project_dir, "oxlint")?;
    let Some(bin) = lpm_plugin::try_cached_plugin_sync("oxlint", version.as_deref())? else {
        return Ok(None);
    };
    let tsgolint_bin = if (lint_args_need_tsgolint(args)
        || oxlint_config_enables_type_aware(project_dir))
        && !tsgolint_env_is_set()
        && current_platform_has_bundled_tsgolint()
    {
        let boundary = super::tool_runtime::boundary(project_dir)?;
        if !has_local_tsgolint(project_dir, &boundary) {
            let Some((_, path)) = lpm_plugin::try_cached_engine_sync("tsgolint", None)? else {
                return Ok(None);
            };
            Some(path)
        } else {
            None
        }
    } else {
        None
    };

    if !json_output {
        let version_label = tools_ui::plugin_version_label(&bin, version.as_deref());
        tools_ui::using_tool("Oxlint", &version_label);
    }

    let extra_env: Vec<(&str, &std::ffi::OsStr)> = tsgolint_bin
        .as_deref()
        .map(|path| (OXLINT_TSGOLINT_PATH_ENV, path.as_os_str()))
        .into_iter()
        .collect();
    let signals = lpm_runner::execution::ExecutionSignals::new()?;
    let stdio = if json_output {
        StdioMode::Capture
    } else {
        StdioMode::Inherit
    };
    let outcome = run_tool_binary_sync(&bin, args, project_dir, &extra_env, stdio, &signals);
    if json_output {
        finish_single_tool(project_dir, outcome, start.elapsed(), &signals)?;
        return Ok(Some(()));
    }
    if outcome.success() {
        tools_ui::done_lint(start.elapsed());
    }
    finish_tool_outcome("lint", outcome, json_output)?;
    Ok(Some(()))
}

/// Run `lpm lint` — delegates to oxlint via plugin system.
pub async fn lint(project_dir: &Path, args: &[String], json_output: bool) -> Result<(), LpmError> {
    check_lint_targets_within_focus(project_dir, args)?;
    let start = std::time::Instant::now();
    let version = effective_tool_version(project_dir, "oxlint")?;
    let need_tsgolint = if (lint_args_need_tsgolint(args)
        || oxlint_config_enables_type_aware(project_dir))
        && !tsgolint_env_is_set()
    {
        let boundary = super::tool_runtime::boundary(project_dir)?;
        needs_managed_tsgolint(project_dir, &boundary, args)
    } else {
        false
    };
    let bin = lpm_plugin::ensure_plugin("oxlint", version.as_deref(), json_output).await?;
    let tsgolint_bin = if need_tsgolint {
        Some(lpm_plugin::ensure_engine("tsgolint", None, json_output).await?)
    } else {
        None
    };

    if !json_output {
        let version_label = tools_ui::plugin_version_label(&bin, version.as_deref());
        tools_ui::using_tool("Oxlint", &version_label);
    }

    let extra_env: Vec<(&str, &std::ffi::OsStr)> = tsgolint_bin
        .as_deref()
        .map(|path| (OXLINT_TSGOLINT_PATH_ENV, path.as_os_str()))
        .into_iter()
        .collect();
    let signals = Arc::new(lpm_runner::execution::ExecutionSignals::new()?);
    let stdio = if json_output {
        StdioMode::Capture
    } else {
        StdioMode::Inherit
    };
    let outcome = run_tool_binary(
        &bin,
        args,
        project_dir,
        &extra_env,
        stdio,
        Arc::clone(&signals),
    )
    .await?;
    if json_output {
        return finish_single_tool(project_dir, outcome, start.elapsed(), &signals);
    }
    if outcome.success() && !json_output {
        tools_ui::done_lint(start.elapsed());
    }
    finish_tool_outcome("lint", outcome, json_output)
}

fn collect_positional_paths_skipping_value_flags(
    args: &[String],
    value_flags: &[&str],
) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let mut iter = args.iter();
    let mut after_sep = false;
    while let Some(arg) = iter.next() {
        if after_sep {
            paths.push(PathBuf::from(arg));
            continue;
        }
        if arg == "--" {
            after_sep = true;
            continue;
        }
        if value_flags.contains(&arg.as_str()) {
            let _ = iter.next();
            continue;
        }
        if arg.starts_with('-') {
            continue;
        }
        paths.push(PathBuf::from(arg));
    }
    paths
}

const OXFMT_VALUE_FLAGS: &[&str] = &["-c", "--config", "--ignore-path", "--threads"];
const OXLINT_VALUE_FLAGS: &[&str] = &[
    "-c",
    "--config",
    "--tsconfig",
    "--ignore-path",
    "--ignore-pattern",
    "-f",
    "--format",
    "--threads",
    "--max-warnings",
    "--import-plugin",
    "--js-plugins",
];

fn check_fmt_targets_within_focus(project_dir: &Path, args: &[String]) -> Result<(), LpmError> {
    if !crate::workspace_focus::has_potential_focus_near(project_dir) {
        return Ok(());
    }
    let targets = collect_positional_paths_skipping_value_flags(args, OXFMT_VALUE_FLAGS);
    crate::workspace_focus::check_paths_within_focus(project_dir, &targets)?;
    Ok(())
}

fn check_lint_targets_within_focus(project_dir: &Path, args: &[String]) -> Result<(), LpmError> {
    if !crate::workspace_focus::has_potential_focus_near(project_dir) {
        return Ok(());
    }
    let targets = collect_positional_paths_skipping_value_flags(args, OXLINT_VALUE_FLAGS);
    crate::workspace_focus::check_paths_within_focus(project_dir, &targets)?;
    Ok(())
}

/// Synchronous fast path for single-package `lpm fmt` when Oxfmt is already
/// cached locally. Returns `Ok(None)` when async download is needed.
pub fn try_fmt_sync(
    project_dir: &Path,
    args: &[String],
    check: bool,
    use_oxfmt_defaults: bool,
    json_output: bool,
) -> Result<Option<()>, LpmError> {
    let (filtered_args, args_use_defaults) = strip_use_oxfmt_defaults_arg(args);
    let use_oxfmt_defaults = use_oxfmt_defaults || args_use_defaults;
    check_fmt_targets_within_focus(project_dir, &filtered_args)?;
    let effective_check = check || oxfmt_args_specify_check_mode(&filtered_args);
    validate_fmt_args(&filtered_args, effective_check)?;
    check_prettier_config_conflict(project_dir, &filtered_args, use_oxfmt_defaults)?;
    if !json_output {
        warn_legacy_biome_or_js_oxfmt_config(project_dir);
    }
    let start = std::time::Instant::now();
    let version = effective_tool_version(project_dir, "oxfmt")?;
    let Some(bin) = lpm_plugin::try_cached_plugin_sync("oxfmt", version.as_deref())? else {
        return Ok(None);
    };

    if !json_output {
        let version_label = tools_ui::plugin_version_label(&bin, version.as_deref());
        tools_ui::using_tool("Oxfmt", &version_label);
    }

    let oxfmt_args = build_oxfmt_args(&filtered_args, check);
    let signals = lpm_runner::execution::ExecutionSignals::new()?;
    let stdio = if json_output {
        StdioMode::Capture
    } else {
        StdioMode::Inherit
    };
    let outcome = run_tool_binary_sync(&bin, &oxfmt_args, project_dir, &[], stdio, &signals);
    if json_output {
        finish_single_tool(project_dir, outcome, start.elapsed(), &signals)?;
        return Ok(Some(()));
    }
    if outcome.success() {
        if effective_check {
            tools_ui::done_fmt_check(start.elapsed());
        } else {
            tools_ui::done_fmt_write_elapsed(start.elapsed());
        }
    }
    finish_tool_outcome("fmt", outcome, json_output)?;
    Ok(Some(()))
}

/// Run `lpm fmt` — delegates to Oxfmt via the plugin system.
///
/// `lpm fmt`         → `oxfmt .`         (format and write in place)
/// `lpm fmt --check` → `oxfmt --check .` (check only, exit 1 if unformatted)
/// `lpm fmt src/`    → `oxfmt src/`      (format specific dir)
pub async fn fmt(
    project_dir: &Path,
    args: &[String],
    check: bool,
    use_oxfmt_defaults: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    let (filtered_args, args_use_defaults) = strip_use_oxfmt_defaults_arg(args);
    let use_oxfmt_defaults = use_oxfmt_defaults || args_use_defaults;
    check_fmt_targets_within_focus(project_dir, &filtered_args)?;
    let effective_check = check || oxfmt_args_specify_check_mode(&filtered_args);
    validate_fmt_args(&filtered_args, effective_check)?;
    check_prettier_config_conflict(project_dir, &filtered_args, use_oxfmt_defaults)?;
    if !json_output {
        warn_legacy_biome_or_js_oxfmt_config(project_dir);
    }
    let start = std::time::Instant::now();
    let version = effective_tool_version(project_dir, "oxfmt")?;
    let bin = lpm_plugin::ensure_plugin("oxfmt", version.as_deref(), json_output).await?;

    if !json_output {
        let version_label = tools_ui::plugin_version_label(&bin, version.as_deref());
        tools_ui::using_tool("Oxfmt", &version_label);
    }

    let oxfmt_args = build_oxfmt_args(&filtered_args, check);
    let signals = Arc::new(lpm_runner::execution::ExecutionSignals::new()?);
    let stdio = if json_output {
        StdioMode::Capture
    } else {
        StdioMode::Inherit
    };
    let outcome = run_tool_binary(
        &bin,
        &oxfmt_args,
        project_dir,
        &[],
        stdio,
        Arc::clone(&signals),
    )
    .await?;
    if json_output {
        return finish_single_tool(project_dir, outcome, start.elapsed(), &signals);
    }
    if outcome.success() {
        if effective_check {
            tools_ui::done_fmt_check(start.elapsed());
        } else {
            tools_ui::done_fmt_write_elapsed(start.elapsed());
        }
    }
    finish_tool_outcome("fmt", outcome, json_output)
}

/// Apply project formatting for doctor without writing a nested command
/// response or forwarding the formatter's stdout into doctor's JSON.
pub(crate) async fn fmt_for_doctor(project_dir: &Path) -> Result<(), LpmError> {
    check_prettier_config_conflict(project_dir, &[], false)?;
    let version = effective_tool_version(project_dir, "oxfmt")?;
    let bin = lpm_plugin::ensure_plugin("oxfmt", version.as_deref(), true).await?;
    let args = ["--no-error-on-unmatched-pattern", "."];
    let (_, _, code) =
        super::doctor::tooling::run_tool_with_timeout(&bin, &args, project_dir, None)
            .map_err(LpmError::Plugin)?;
    if code == 0 {
        Ok(())
    } else {
        Err(LpmError::ExitCode(code))
    }
}

fn oxfmt_args_specify_check_mode(args: &[String]) -> bool {
    args.iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| matches!(arg.as_str(), "--check" | "--list-different"))
}

fn oxfmt_args_specify_option(args: &[String], long_name: &str, short_name: Option<&str>) -> bool {
    args.iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| {
            let opt = arg.split_once('=').map_or(arg.as_str(), |(name, _)| name);
            opt == long_name || short_name.is_some_and(|s| opt == s)
        })
}

fn oxfmt_args_have_positional_paths(args: &[String]) -> bool {
    let mut iter = args.iter();
    let mut after_sep = false;
    while let Some(arg) = iter.next() {
        if after_sep {
            return true;
        }
        if arg == "--" {
            after_sep = true;
            continue;
        }
        if matches!(
            arg.as_str(),
            "-c" | "--config" | "--ignore-path" | "--threads"
        ) {
            let _ = iter.next();
            continue;
        }
        if !arg.starts_with('-') {
            return true;
        }
    }
    false
}

const OXFMT_CONFIG_FILES: &[&str] = &[".oxfmtrc.json", ".oxfmtrc.jsonc"];

const PRETTIER_CONFIG_FILES: &[&str] = &[
    ".prettierrc",
    ".prettierrc.json",
    ".prettierrc.json5",
    ".prettierrc.yml",
    ".prettierrc.yaml",
    ".prettierrc.js",
    ".prettierrc.cjs",
    ".prettierrc.mjs",
    ".prettierrc.toml",
    ".prettierrc.ts",
    ".prettierrc.cts",
    ".prettierrc.mts",
    "prettier.config.js",
    "prettier.config.cjs",
    "prettier.config.mjs",
    "prettier.config.ts",
    "prettier.config.cts",
    "prettier.config.mts",
];

fn has_oxfmt_config(dir: &Path) -> bool {
    OXFMT_CONFIG_FILES
        .iter()
        .any(|name| dir.join(name).is_file())
}

fn oxfmt_args_specify_info_flag(args: &[String]) -> bool {
    args.iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| matches!(arg.as_str(), "--help" | "-h" | "--version" | "-V"))
}

fn oxfmt_positional_path_args(args: &[String]) -> Vec<&str> {
    let mut paths = Vec::new();
    let mut iter = args.iter();
    let mut after_sep = false;
    while let Some(arg) = iter.next() {
        if !after_sep && arg == "--" {
            after_sep = true;
            continue;
        }
        if !after_sep {
            if matches!(
                arg.as_str(),
                "-c" | "--config" | "--ignore-path" | "--threads"
            ) {
                let _ = iter.next();
                continue;
            }
            if arg.starts_with('-') {
                continue;
            }
        }
        paths.push(arg.as_str());
    }
    paths
}

fn lexically_normalize_path(path: &Path) -> PathBuf {
    use std::path::Component;

    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => match normalized.components().next_back() {
                Some(Component::Normal(_)) => {
                    normalized.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                Some(Component::ParentDir) | None | Some(Component::CurDir) => {
                    normalized.push(component.as_os_str());
                }
            },
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn canonical_or_normalized_dir(dir: &Path) -> PathBuf {
    dir.canonicalize()
        .unwrap_or_else(|_| lexically_normalize_path(dir))
}

fn component_has_glob_meta(component: &std::ffi::OsStr) -> bool {
    component
        .to_string_lossy()
        .contains(['*', '?', '[', ']', '{', '}'])
}

fn resolve_fmt_target_dir(project_dir: &Path, raw_arg: &str) -> Option<PathBuf> {
    let raw_path = Path::new(raw_arg);
    let literal = project_dir.join(raw_path);
    // Check whether the literal target exists on disk BEFORE glob detection or
    // lexical `..` normalization, so literal paths with bracket/brace segments
    // (e.g. `[id]/page.js`) and symlinks (`link/../page.js`) resolve to their
    // true canonical directory.
    if let Ok(canonical) = literal.canonicalize() {
        return if canonical.is_dir() {
            Some(canonical)
        } else {
            literal
                .parent()
                .and_then(|parent| parent.canonicalize().ok())
                .or_else(|| canonical.parent().map(Path::to_path_buf))
        };
    }

    let mut non_glob_prefix = PathBuf::new();
    let mut saw_glob = false;
    for component in raw_path.components() {
        if component_has_glob_meta(component.as_os_str()) {
            saw_glob = true;
            break;
        }
        non_glob_prefix.push(component.as_os_str());
    }

    if !saw_glob
        && let Some(parent) = literal.parent()
        && let Ok(canonical_parent) = parent.canonicalize()
        && canonical_parent.is_dir()
    {
        return Some(canonical_parent);
    }

    let joined = if saw_glob {
        if non_glob_prefix.as_os_str().is_empty() {
            project_dir.to_path_buf()
        } else {
            project_dir.join(&non_glob_prefix)
        }
    } else {
        literal
    };
    let normalized = lexically_normalize_path(&joined);
    if normalized.is_dir() {
        return Some(canonical_or_normalized_dir(&normalized));
    }
    if normalized.exists() {
        return normalized.parent().map(canonical_or_normalized_dir);
    }
    // Non-existent file path inside an existing directory (e.g. a file glob or pending file):
    // inspect the nearest existing ancestor directory.
    let mut cursor = normalized.parent();
    while let Some(parent) = cursor {
        if parent.is_dir() {
            return Some(canonical_or_normalized_dir(parent));
        }
        cursor = parent.parent();
    }
    None
}

fn fmt_config_search_root(start_dir: &Path, floor_dir: &Path) -> PathBuf {
    let mut stop = lpm_workspace::find_workspace_root(start_dir)
        .ok()
        .flatten()
        .map(|root| canonical_or_normalized_dir(&root))
        .or_else(|| {
            start_dir
                .ancestors()
                .find(|dir| dir.join(".git").exists())
                .map(Path::to_path_buf)
        })
        .or_else(|| {
            start_dir
                .ancestors()
                .find(|dir| dir.join("package.json").is_file())
                .map(Path::to_path_buf)
        })
        .unwrap_or_else(|| start_dir.to_path_buf());
    if start_dir.starts_with(floor_dir) && stop.starts_with(floor_dir) {
        stop = floor_dir.to_path_buf();
    }
    stop
}

fn detect_prettier_conflict_up_to_root(
    start_dir: &Path,
    display_base: &Path,
    stop_root: &Path,
) -> Option<String> {
    let mut found_prettier: Option<(PathBuf, String)> = None;
    for dir in start_dir.ancestors() {
        if has_oxfmt_config(dir) {
            return None;
        }
        if found_prettier.is_none()
            && let Some(prettier) = detect_prettier_config(dir)
        {
            found_prettier = Some((dir.to_path_buf(), prettier));
        }
        if dir == stop_root {
            break;
        }
    }
    found_prettier.map(|(dir, name)| {
        if let Ok(rel) = dir.strip_prefix(display_base)
            && !rel.as_os_str().is_empty()
        {
            format!("{}/{name}", rel.display())
        } else {
            name
        }
    })
}

fn detect_prettier_config(dir: &Path) -> Option<String> {
    for name in PRETTIER_CONFIG_FILES {
        if dir.join(name).is_file() {
            return Some((*name).to_owned());
        }
    }
    let pkg_path = dir.join("package.json");
    if let Ok(content) =
        lpm_common::read_text_file_capped(&pkg_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
        && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&content)
        && parsed
            .as_object()
            .and_then(|obj| obj.get("prettier"))
            .is_some_and(|value| !value.is_null())
    {
        return Some("package.json#prettier".to_owned());
    }
    None
}

fn strip_use_oxfmt_defaults_arg(args: &[String]) -> (Vec<String>, bool) {
    let mut filtered = Vec::with_capacity(args.len());
    let mut saw_flag = false;
    let mut after_sep = false;
    for arg in args {
        if !after_sep && arg == "--" {
            after_sep = true;
            filtered.push(arg.clone());
            continue;
        }
        if !after_sep && arg == "--use-oxfmt-defaults" {
            saw_flag = true;
            continue;
        }
        filtered.push(arg.clone());
    }
    (filtered, saw_flag)
}

pub(crate) fn check_prettier_config_conflict(
    project_dir: &Path,
    args: &[String],
    use_oxfmt_defaults: bool,
) -> Result<(), LpmError> {
    if use_oxfmt_defaults
        || oxfmt_args_specify_option(args, "--config", Some("-c"))
        || oxfmt_args_specify_info_flag(args)
    {
        return Ok(());
    }
    let normalized_project_dir = canonical_or_normalized_dir(project_dir);
    let stop_root = fmt_config_search_root(&normalized_project_dir, &normalized_project_dir);
    if let Some(prettier_config) = detect_prettier_conflict_up_to_root(
        &normalized_project_dir,
        &normalized_project_dir,
        &stop_root,
    ) {
        return Err(LpmError::FmtPrettierConfigConflict(Box::new(
            lpm_common::FmtPrettierConfigConflictContext {
                message: format!(
                    "found Prettier configuration `{prettier_config}` and no Oxfmt configuration; `lpm fmt` uses Oxfmt and does not read Prettier config files. Create `.oxfmtrc.json` with your formatting rules or pass `--use-oxfmt-defaults` to format with Oxfmt defaults."
                ),
                prettier_config,
            },
        )));
    }
    for rel_path in oxfmt_positional_path_args(args) {
        let Some(target_dir) = resolve_fmt_target_dir(&normalized_project_dir, rel_path) else {
            continue;
        };
        let target_stop = fmt_config_search_root(&target_dir, &stop_root);
        if let Some(prettier_config) =
            detect_prettier_conflict_up_to_root(&target_dir, &normalized_project_dir, &target_stop)
        {
            return Err(LpmError::FmtPrettierConfigConflict(Box::new(
                lpm_common::FmtPrettierConfigConflictContext {
                    message: format!(
                        "found Prettier configuration `{prettier_config}` and no Oxfmt configuration; `lpm fmt` uses Oxfmt and does not read Prettier config files. Create `.oxfmtrc.json` with your formatting rules or pass `--use-oxfmt-defaults` to format with Oxfmt defaults."
                    ),
                    prettier_config,
                },
            )));
        }
    }
    Ok(())
}

fn should_warn_legacy_biome_config(project_dir: &Path) -> bool {
    let has_biome =
        project_dir.join("biome.json").is_file() || project_dir.join("biome.jsonc").is_file();
    has_biome && !has_oxfmt_config(project_dir)
}

fn warn_legacy_biome_or_js_oxfmt_config(project_dir: &Path) {
    if should_warn_legacy_biome_config(project_dir) {
        install_ui::warn_line(install_ui::terminal_line!(
            "{}: `lpm fmt` now uses Oxfmt instead of Biome; migrate to {}",
            install_ui::cyan("biome.json"),
            install_ui::yellow(".oxfmtrc.json"),
        ));
    }
}

/// Build the Oxfmt args vector — extracted so the workspace path can call it
/// per-member without duplicating the `--check` / default-`.` logic.
fn build_oxfmt_args(args: &[String], check: bool) -> Vec<String> {
    let mut oxfmt_args = if args.is_empty() {
        vec![".".to_string()]
    } else {
        args.to_vec()
    };
    if check && !oxfmt_args_specify_check_mode(args) {
        oxfmt_args.insert(0, "--check".into());
    }
    oxfmt_args
}

fn build_oxfmt_workspace_invocation<'a>(
    workspace_root: &'a Path,
    member_dir: &'a Path,
    args: &[String],
    check: bool,
    thread_budget: Option<usize>,
) -> (&'a Path, Vec<String>) {
    let use_root_ignore = workspace_root.join(".prettierignore").is_file()
        && !oxfmt_args_have_positional_paths(args)
        && !oxfmt_args_specify_option(args, "--ignore-path", None)
        && !oxfmt_args_specify_option(args, "--no-ignore", None);

    let (cwd, mut oxfmt_args) = if use_root_ignore {
        if let Ok(rel_member) = member_dir.strip_prefix(workspace_root) {
            if !rel_member.as_os_str().is_empty() {
                let mut built = Vec::with_capacity(args.len() + 5);
                if check && !oxfmt_args_specify_check_mode(args) {
                    built.push("--check".into());
                }
                built.push("--ignore-path=.prettierignore".into());
                if member_dir.join(".prettierignore").is_file() {
                    let member_ignore = rel_member.join(".prettierignore");
                    built.push(format!("--ignore-path={}", member_ignore.display()));
                }
                built.extend(args.iter().cloned());
                built.push(rel_member.to_string_lossy().into_owned());
                (workspace_root, built)
            } else {
                (member_dir, build_oxfmt_args(args, check))
            }
        } else {
            (member_dir, build_oxfmt_args(args, check))
        }
    } else {
        (member_dir, build_oxfmt_args(args, check))
    };

    if let Some(threads) = thread_budget
        && !oxfmt_args_specify_option(args, "--threads", None)
    {
        oxfmt_args.insert(0, format!("--threads={threads}"));
    }

    (cwd, oxfmt_args)
}

fn validate_fmt_args(args: &[String], check: bool) -> Result<(), LpmError> {
    if !check {
        return Ok(());
    }
    for arg in args.iter().take_while(|arg| arg.as_str() != "--") {
        let option = arg.split_once('=').map_or(arg.as_str(), |(name, _)| name);
        if option == "--write" {
            return Err(LpmError::Usage {
                kind: UsageKind::ArgumentConflict,
                message: "--check cannot be combined with Oxfmt's --write option".into(),
            });
        }
    }
    Ok(())
}

pub use super::check::check;

/// Auto-detect the benchmark runner from package.json.
#[cfg(test)]
fn detect_bench_runner(project_dir: &Path) -> Result<DetectedRunner, LpmError> {
    let pkg_json_path = project_dir.join("package.json");
    if !pkg_json_path.exists() {
        return Err(LpmError::ProjectFile("no package.json found".into()));
    }

    let pkg = lpm_workspace::read_package_json(&pkg_json_path)
        .map_err(|e| LpmError::Workspace(format!("{e}")))?;

    detect_bench_runner_from_package(&pkg)
}

/// Synchronous fast path for single-package `lpm test` / `lpm bench`.
/// Returns `Ok(None)` when dependency install or runtime download requires the
/// async path.
pub fn try_single_test_or_bench_sync(
    cwd: &Path,
    tool_label: &str,
    args: &[String],
    no_verify_deps: bool,
    json_output: bool,
    lpm_registry_url: Option<&str>,
) -> Result<Option<()>, LpmError> {
    let tool = RunnerTool::from_label(tool_label)?;
    let project_dir = lpm_workspace::find_project_root(cwd).unwrap_or_else(|| cwd.to_path_buf());
    crate::workspace_focus::check_project_dir_within_focus(&project_dir)?;
    let verify_cmd = match tool {
        RunnerTool::Test => crate::verify_deps_config::VerifyDepsCommand::Test,
        RunnerTool::Bench => crate::verify_deps_config::VerifyDepsCommand::Bench,
    };
    if matches!(
        crate::verify_deps::verify_deps_sync(
            verify_cmd,
            cwd,
            no_verify_deps,
            None,
            lpm_registry_url,
        )?,
        crate::verify_deps::VerifyDepsSyncOutcome::NeedsAsyncInstall
    ) {
        return Ok(None);
    }
    crate::tool_pin_validation::warn_unsupported_tool_pins_once(&project_dir);

    let pkg_json_path = project_dir.join("package.json");
    if !pkg_json_path.is_file() {
        return Err(LpmError::ProjectFile("no package.json found".into()));
    }
    let package = lpm_workspace::read_package_json(&pkg_json_path)
        .map_err(|error| LpmError::Workspace(error.to_string()))?;
    let boundary = runner_boundary(&project_dir)?;
    let runner = match tool {
        RunnerTool::Test => detect_test_runner_for_project(&project_dir, &boundary, &package),
        RunnerTool::Bench => detect_bench_runner_from_package(&package),
    }?;
    if json_output && runner_implies_watch(&runner, args) {
        let message = format!(
            "--watch cannot be combined with --json for lpm {}",
            tool.label()
        );
        return Err(if enabled_watch_option(args, &["--watch"]) {
            LpmError::Usage {
                kind: UsageKind::ArgumentConflict,
                message,
            }
        } else {
            LpmError::Plugin(message)
        });
    }

    let start = std::time::Instant::now();
    let preparation = match super::run::try_prepare_runtime_sync(&project_dir, json_output) {
        Ok(Some(hint)) => Ok(hint),
        Ok(None) => return Ok(None),
        Err(error) => Err(error),
    };

    if !json_output {
        match tool {
            RunnerTool::Test => tools_ui::detected_test_runner(runner.label),
            RunnerTool::Bench => tools_ui::detected_bench_runner(runner.label),
        }
    }

    let member_name = package.name.unwrap_or_else(|| {
        project_dir.file_name().map_or_else(
            || "<project>".into(),
            |name| name.to_string_lossy().into_owned(),
        )
    });
    let stdio = if json_output {
        StdioMode::Capture
    } else {
        StdioMode::Inherit
    };
    let signals = lpm_runner::execution::ExecutionSignals::new()?;
    let outcome = match preparation {
        Ok(runtime_hint) => execute_runner(
            &project_dir,
            &boundary,
            &runner,
            args,
            stdio,
            &runtime_hint,
            &signals,
            tool.env_stage(),
        ),
        Err(error) => Err(error),
    };
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(error @ (LpmError::ExitCode(_) | LpmError::ScriptPhase { .. })) => runner_error(error),
        Err(error) if json_output => runner_error(error),
        Err(error) => return Err(error),
    };
    let elapsed = start.elapsed();
    let result = if json_output {
        if outcome.success() {
            Ok(())
        } else {
            Err(LpmError::ExitCode(outcome.exit_code.unwrap_or(1)))
        }
    } else {
        outcome.as_result()
    };

    if json_output {
        let success = outcome.success();
        let member = member_result(member_name, outcome, elapsed);
        emit_envelope(
            std::slice::from_ref(&member),
            1,
            usize::from(success),
            usize::from(!success),
            elapsed,
            &signals,
        )?;
    } else if outcome.success() {
        match tool {
            RunnerTool::Test => tools_ui::done_test(elapsed),
            RunnerTool::Bench => tools_ui::done_bench(elapsed),
        }
    } else if let Some(code) = outcome.exit_code {
        tools_ui::failed(tool.label(), code);
    }

    result?;
    Ok(Some(()))
}

/// Run `lpm test` or `lpm bench` in one package: auto-detect its runner and
/// delegate to it.
async fn run_single_runner(
    tool: RunnerTool,
    project_dir: &Path,
    args: &[String],
    json_output: bool,
) -> Result<(), LpmError> {
    crate::workspace_focus::check_project_dir_within_focus(project_dir)?;
    let pkg_json_path = project_dir.join("package.json");
    if !pkg_json_path.is_file() {
        return Err(LpmError::ProjectFile("no package.json found".into()));
    }
    let package = lpm_workspace::read_package_json(&pkg_json_path)
        .map_err(|error| LpmError::Workspace(error.to_string()))?;
    let boundary = runner_boundary(project_dir)?;
    let runner = match tool {
        RunnerTool::Test => detect_test_runner_for_project(project_dir, &boundary, &package),
        RunnerTool::Bench => detect_bench_runner_from_package(&package),
    }?;
    // A watcher never finishes, and `--json` output only comes once the run
    // does, so the command would sit silent until interrupted.
    if json_output && runner_implies_watch(&runner, args) {
        let message = format!(
            "--watch cannot be combined with --json for lpm {}",
            tool.label()
        );
        return Err(if enabled_watch_option(args, &["--watch"]) {
            LpmError::Usage {
                kind: UsageKind::ArgumentConflict,
                message,
            }
        } else {
            // `-w` and `--watchAll` mean watch only to the runner package.json
            // picks: jest reads `-w` as `--maxWorkers`, and only jest has
            // `--watchAll`.
            LpmError::Plugin(message)
        });
    }

    if !json_output {
        match tool {
            RunnerTool::Test => tools_ui::detected_test_runner(runner.label),
            RunnerTool::Bench => tools_ui::detected_bench_runner(runner.label),
        }
    }

    let project_dir = project_dir.to_path_buf();
    let member_name = package.name.unwrap_or_else(|| {
        project_dir.file_name().map_or_else(
            || "<project>".into(),
            |name| name.to_string_lossy().into_owned(),
        )
    });
    let args: Arc<[String]> = args.to_vec().into();
    let start = std::time::Instant::now();
    let stdio = if json_output {
        StdioMode::Capture
    } else {
        StdioMode::Inherit
    };
    let preparation = async {
        let root_hint = super::run::ensure_runtime_bounded(&boundary, &boundary).await?;
        let root_dev_engine_constraints =
            lpm_runtime::detect::detect_dev_engine_runtime_constraints(&boundary, None)?;
        let mut cached_locked_runtimes = None;
        let mut cached_root_selectors = None;
        let mut node_versions = crate::engine_check::path_node_versions();
        let mut bun_versions = lpm_runtime::effective::PathBunVersionCache::default();
        prepare_runner_runtime(
            &project_dir,
            &boundary,
            &root_hint,
            &root_dev_engine_constraints,
            &mut cached_locked_runtimes,
            &mut cached_root_selectors,
            &mut node_versions,
            &mut bun_versions,
            json_output,
        )
        .await
    }
    .await;
    // Created once the runtime is ready: while one lives, Ctrl+C is left to
    // the child, so a download before it could no longer be interrupted.
    let signals = Arc::new(lpm_runner::execution::ExecutionSignals::new()?);
    let outcome = match preparation {
        Ok(runtime_hint) => {
            let worker_signals = Arc::clone(&signals);
            lpm_common::own_thread::run_on_own_thread(
                "lpm-tool",
                Some(lpm_common::own_thread::RUNTIME_THREAD_STACK_BYTES),
                move || {
                    execute_runner(
                        &project_dir,
                        &boundary,
                        &runner,
                        &args,
                        stdio,
                        &runtime_hint,
                        &worker_signals,
                        tool.env_stage(),
                    )
                },
            )
            .await
            .map_err(|error| LpmError::Internal(format!("{} runner task: {error}", tool.label())))?
        }
        Err(error) => Err(error),
    };
    // The JSON envelope reports any failure as the member's; in a terminal,
    // a failure other than the runner's own exit is reported as itself.
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(error @ (LpmError::ExitCode(_) | LpmError::ScriptPhase { .. })) => runner_error(error),
        Err(error) if json_output => runner_error(error),
        Err(error) => return Err(error),
    };
    let elapsed = start.elapsed();
    let result = if json_output {
        if outcome.success() {
            Ok(())
        } else {
            Err(LpmError::ExitCode(outcome.exit_code.unwrap_or(1)))
        }
    } else {
        outcome.as_result()
    };

    if json_output {
        let success = outcome.success();
        let member = member_result(member_name, outcome, elapsed);
        emit_envelope(
            std::slice::from_ref(&member),
            1,
            usize::from(success),
            usize::from(!success),
            elapsed,
            &signals,
        )?;
    } else if outcome.success() {
        match tool {
            RunnerTool::Test => tools_ui::done_test(elapsed),
            RunnerTool::Bench => tools_ui::done_bench(elapsed),
        }
    } else if let Some(code) = outcome.exit_code {
        tools_ui::failed(tool.label(), code);
    }

    result
}

pub(super) fn runner_boundary(project_dir: &Path) -> Result<PathBuf, LpmError> {
    lpm_workspace::find_workspace_root(project_dir)
        .map(|root| root.unwrap_or_else(|| project_dir.to_path_buf()))
        .map_err(|error| LpmError::Workspace(error.to_string()))
}

fn detect_test_runner_for_project(
    project_dir: &Path,
    boundary: &Path,
    package: &lpm_workspace::PackageJson,
) -> Result<DetectedRunner, LpmError> {
    detect_test_runner_for_project_with_root_hint(project_dir, boundary, package, None)
}

fn detect_test_runner_for_project_with_root_hint(
    project_dir: &Path,
    boundary: &Path,
    package: &lpm_workspace::PackageJson,
    root_bun_hint: Option<bool>,
) -> Result<DetectedRunner, LpmError> {
    for (name, base_args) in [
        ("vitest", vec!["run".to_string()]),
        ("jest", Vec::new()),
        ("mocha", Vec::new()),
    ] {
        if package.dependencies.contains_key(name) || package.dev_dependencies.contains_key(name) {
            return Ok(DetectedRunner {
                label: name,
                invocation: RunnerInvocation::LocalBin { name, base_args },
            });
        }
    }
    if package.scripts.contains_key("test") {
        return Ok(DetectedRunner {
            label: "scripts.test",
            invocation: RunnerInvocation::PackageScript("test".into()),
        });
    }
    // Check explicit `bun:test` / `node:test` imports before ambient runtime hints so
    // a `node:test` suite in a dual-runtime repo is never hijacked into `bun test`.
    match scan_builtin_test_imports(project_dir) {
        Some(BuiltinTestImport::Bun) => {
            return Ok(DetectedRunner {
                label: "bun",
                invocation: RunnerInvocation::RuntimeBin {
                    name: "bun",
                    base_args: vec!["test".to_string()],
                },
            });
        }
        Some(BuiltinTestImport::Node) => {
            return Ok(DetectedRunner {
                label: "node",
                invocation: RunnerInvocation::RuntimeBin {
                    name: "node",
                    base_args: vec!["--test".to_string()],
                },
            });
        }
        None => {}
    }
    if project_declares_bun_runtime(project_dir, boundary, package, root_bun_hint) {
        return Ok(DetectedRunner {
            label: "bun",
            invocation: RunnerInvocation::RuntimeBin {
                name: "bun",
                base_args: vec!["test".to_string()],
            },
        });
    }
    Err(LpmError::NotFound(
        "no test runner found. Install vitest/jest/mocha, configure Bun/node:test, or add a 'test' script to package.json"
            .into(),
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BuiltinTestImport {
    Bun,
    Node,
}

fn dir_declares_bun_runtime(dir: &Path) -> bool {
    if dir.join("bunfig.toml").is_file() {
        return true;
    }
    if dir.join("lpm.json").is_file()
        && let Ok(Some(cfg)) = lpm_runner::lpm_json::read_lpm_json(dir)
        && cfg.runtime.contains_key("bun")
        && !cfg.runtime.contains_key("node")
    {
        return true;
    }
    false
}

fn project_declares_bun_runtime(
    project_dir: &Path,
    boundary: &Path,
    package: &lpm_workspace::PackageJson,
    root_bun_hint: Option<bool>,
) -> bool {
    if package.dependencies.contains_key("@types/bun")
        || package.dev_dependencies.contains_key("@types/bun")
        || package.dependencies.contains_key("bun-types")
        || package.dev_dependencies.contains_key("bun-types")
    {
        return true;
    }
    if let Some(dev_engines) = package.dev_engines.as_deref()
        && dev_engines.runtime.iter().any(|entry| {
            entry.name.eq_ignore_ascii_case("bun")
                && !matches!(entry.on_fail, lpm_workspace::DevEngineOnFail::Ignore)
        })
    {
        return true;
    }
    if dir_declares_bun_runtime(project_dir) {
        return true;
    }
    if boundary != project_dir {
        return root_bun_hint.unwrap_or_else(|| dir_declares_bun_runtime(boundary));
    }
    false
}

/// Match Node's default `node --test` discovery patterns so we never select bare
/// `node --test` for files (like `*.spec.*` or `tests/*.mjs`) that Node skips with exit 0.
fn matches_node_default_test_pattern(name: &str, inside_node_test_dir: bool) -> bool {
    const NODE_EXTS: &[&str] = &[".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"];
    let Some(stem) = NODE_EXTS.iter().find_map(|ext| name.strip_suffix(ext)) else {
        return false;
    };
    inside_node_test_dir
        || stem == "test"
        || stem.ends_with(".test")
        || stem.ends_with("-test")
        || stem.ends_with("_test")
        || stem.starts_with("test-")
}

/// Match Bun's default `bun test` discovery patterns.
fn matches_bun_default_test_pattern(name: &str) -> bool {
    const BUN_EXTS: &[&str] = &[".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"];
    let Some(stem) = BUN_EXTS.iter().find_map(|ext| name.strip_suffix(ext)) else {
        return false;
    };
    stem.ends_with(".test")
        || stem.ends_with("_test")
        || stem.ends_with(".spec")
        || stem.ends_with("_spec")
}

fn strip_js_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\'' || bytes[i] == b'"' || bytes[i] == b'`' {
            let quote = bytes[i];
            out.push(quote as char);
            i += 1;
            while i < bytes.len() {
                let b = bytes[i];
                out.push(b as char);
                i += 1;
                if b == b'\\' && i < bytes.len() {
                    out.push(bytes[i] as char);
                    i += 1;
                } else if b == quote {
                    break;
                }
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn snippet_imports_specifier(code: &str, specifier: &str) -> bool {
    for quote in ['\'', '"'] {
        let quoted = format!("{quote}{specifier}{quote}");
        for (idx, _) in code.match_indices(&quoted) {
            let prefix = code[..idx].trim_end();
            if prefix.ends_with("from")
                && prefix.strip_suffix("from").is_some_and(|before| {
                    before.is_empty()
                        || before.ends_with(|c: char| !c.is_alphanumeric() && c != '_' && c != '$')
                })
            {
                return true;
            }
            if let Some(before_paren) = prefix.strip_suffix('(') {
                let ident = before_paren.trim_end();
                if ident.ends_with("require")
                    && ident.strip_suffix("require").is_some_and(|before| {
                        before.is_empty()
                            || before
                                .ends_with(|c: char| !c.is_alphanumeric() && c != '_' && c != '$')
                    })
                {
                    return true;
                }
                if ident.ends_with("import")
                    && ident.strip_suffix("import").is_some_and(|before| {
                        before.is_empty()
                            || before
                                .ends_with(|c: char| !c.is_alphanumeric() && c != '_' && c != '$')
                    })
                {
                    return true;
                }
            }
        }
    }
    false
}

fn detect_builtin_import_in_snippet(
    snippet: &str,
    eligible_for_bun: bool,
    eligible_for_node: bool,
) -> Option<BuiltinTestImport> {
    let code = strip_js_comments(snippet);
    if eligible_for_bun && snippet_imports_specifier(&code, "bun:test") {
        return Some(BuiltinTestImport::Bun);
    }
    if eligible_for_node && snippet_imports_specifier(&code, "node:test") {
        return Some(BuiltinTestImport::Node);
    }
    None
}

fn scan_builtin_test_imports(project_dir: &Path) -> Option<BuiltinTestImport> {
    use std::io::Read;

    const MAX_FILES: usize = 32;
    const MAX_DEPTH: usize = 3;
    const MAX_DIRS: usize = 64;
    const READ_CAP: usize = 16 * 1024;

    let mut stack: Vec<(PathBuf, usize, bool)> = vec![(project_dir.to_path_buf(), 0, false)];
    let mut dirs_visited = 0usize;
    let mut files_read = 0usize;
    let mut saw_node_test = false;
    let mut buf = vec![0_u8; READ_CAP];

    while let Some((dir, depth, inside_node_test_dir)) = stack.pop() {
        if dirs_visited >= MAX_DIRS {
            break;
        }
        dirs_visited += 1;
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut subdirs: Vec<(String, PathBuf, bool)> = Vec::new();
        let mut priority_files: Vec<(String, PathBuf, bool, bool)> = Vec::new();
        let mut dir_only_files: Vec<(String, PathBuf, bool, bool)> = Vec::new();

        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                continue;
            };
            if ft.is_dir() {
                if depth >= MAX_DEPTH
                    || name.starts_with('.')
                    || matches!(
                        name,
                        "node_modules" | "dist" | "build" | "target" | "coverage" | "vendor"
                    )
                {
                    continue;
                }
                let next_node_test_dir = inside_node_test_dir || name == "test";
                let is_known_root = matches!(name, "test" | "tests" | "__tests__" | "src");
                if depth == 0 && !is_known_root {
                    continue;
                }
                subdirs.push((name.to_owned(), entry.path(), next_node_test_dir));
            } else if ft.is_file() {
                let bun_ok = matches_bun_default_test_pattern(name);
                let node_by_name = matches_node_default_test_pattern(name, false);
                let node_ok =
                    node_by_name || matches_node_default_test_pattern(name, inside_node_test_dir);
                if bun_ok || node_by_name {
                    priority_files.push((name.to_owned(), entry.path(), bun_ok, node_ok));
                } else if node_ok {
                    dir_only_files.push((name.to_owned(), entry.path(), bun_ok, node_ok));
                }
            }
        }

        priority_files.sort_by(|a, b| a.0.cmp(&b.0));
        dir_only_files.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, path, bun_ok, node_ok) in priority_files.into_iter().chain(dir_only_files) {
            if let Ok(mut file) = std::fs::File::open(&path)
                && let Ok(n) = file.read(&mut buf)
            {
                files_read += 1;
                let snippet = String::from_utf8_lossy(&buf[..n]);
                match detect_builtin_import_in_snippet(&snippet, bun_ok, node_ok) {
                    Some(BuiltinTestImport::Bun) => return Some(BuiltinTestImport::Bun),
                    Some(BuiltinTestImport::Node) => saw_node_test = true,
                    None => {}
                }
                if files_read >= MAX_FILES {
                    return saw_node_test.then_some(BuiltinTestImport::Node);
                }
            }
        }

        subdirs.sort_by(|a, b| b.0.cmp(&a.0));
        for (_, path, next_node_test_dir) in subdirs {
            stack.push((path, depth + 1, next_node_test_dir));
        }
    }
    saw_node_test.then_some(BuiltinTestImport::Node)
}

fn detect_bench_runner_from_package(
    package: &lpm_workspace::PackageJson,
) -> Result<DetectedRunner, LpmError> {
    if package.dependencies.contains_key("vitest")
        || package.dev_dependencies.contains_key("vitest")
    {
        return Ok(DetectedRunner {
            label: "vitest",
            invocation: RunnerInvocation::LocalBin {
                name: "vitest",
                base_args: vec!["bench".to_string(), "--run".to_string()],
            },
        });
    }
    if package.scripts.contains_key("bench") {
        return Ok(DetectedRunner {
            label: "scripts.bench",
            invocation: RunnerInvocation::PackageScript("bench".into()),
        });
    }
    Err(LpmError::NotFound(
        "no benchmark runner found. Install vitest or add a 'bench' script to package.json".into(),
    ))
}

#[allow(clippy::too_many_arguments)]
async fn prepare_runner_runtime(
    project_dir: &Path,
    boundary: &Path,
    root_hint: &lpm_runner::bin_path::ManagedRuntimeHint,
    root_dev_engine_constraints: &[lpm_runtime::detect::DetectedRuntimeVersion],
    cached_locked_runtimes: &mut Option<
        std::collections::BTreeMap<lpm_runtime::detect::RuntimeKind, lpm_runtime::LockedRuntimePin>,
    >,
    cached_root_selectors: &mut Option<Vec<lpm_runtime::detect::DetectedRuntimeVersion>>,
    node_versions: &mut lpm_runtime::effective::PathNodeVersionCache,
    bun_versions: &mut lpm_runtime::effective::PathBunVersionCache,
    json_output: bool,
) -> Result<lpm_runner::bin_path::ManagedRuntimeHint, LpmError> {
    let hint = if project_dir == boundary {
        root_hint.clone()
    } else {
        let selected = lpm_runtime::detect::detect_runtime_versions(project_dir)?;
        let member_has_local_lock = project_dir.join(lpm_lockfile::LOCKFILE_NAME).is_file();
        if selected.is_empty() {
            if member_has_local_lock {
                let member_locked = super::run::load_locked_runtimes_for_project(project_dir)?;
                super::run::verify_runtime_hint_against_locked(
                    boundary,
                    &[],
                    root_hint,
                    &member_locked,
                    cached_root_selectors,
                )?;
            }
            root_hint.clone()
        } else {
            let member_owned_locked;
            let locked_runtimes = if member_has_local_lock {
                member_owned_locked = super::run::load_locked_runtimes_for_project(project_dir)?;
                &member_owned_locked
            } else {
                match cached_locked_runtimes.as_ref() {
                    Some(cached) => cached,
                    None => {
                        let loaded = super::run::load_locked_runtimes_for_project(boundary)?;
                        cached_locked_runtimes.insert(loaded)
                    }
                }
            };
            super::run::ensure_member_runtimes_with_root(
                project_dir,
                boundary,
                selected,
                root_hint,
                locked_runtimes,
                Some(root_dev_engine_constraints),
                Some(boundary),
                cached_root_selectors,
                node_versions,
                bun_versions,
            )
            .await?
        }
    };
    let requirements =
        crate::engine_check::resolve_execution_node_engine_requirements(project_dir)?;
    let own_constraints = if project_dir == boundary {
        Vec::new()
    } else {
        lpm_runtime::detect::detect_dev_engine_runtime_constraints(project_dir, None)?
    };
    let constraints: &[lpm_runtime::detect::DetectedRuntimeVersion] = if own_constraints.is_empty()
    {
        root_dev_engine_constraints
    } else {
        &own_constraints
    };
    let active_constraints: &[lpm_runtime::detect::DetectedRuntimeVersion] =
        if super::run::dev_engine_constraints_require_probe(constraints) {
            constraints
        } else {
            &[]
        };
    if requirements.is_empty() && active_constraints.is_empty() {
        return Ok(hint);
    }
    let path = lpm_runner::bin_path::build_path_with_bins_bounded_without_node_gyp(
        project_dir,
        boundary,
        &hint,
    )?;
    let needs_node = !requirements.is_empty()
        || active_constraints
            .iter()
            .any(|entry| entry.runtime == lpm_runtime::detect::RuntimeKind::Node);
    let node = needs_node.then(|| node_versions.resolve(project_dir, std::ffi::OsStr::new(&path)));
    if let Some(node) = node.as_ref() {
        for requirement in requirements {
            crate::engine_check::enforce_resolved_node_requirement_for_run(
                requirement.required,
                requirement.engine_strict,
                requirement.source,
                node.clone(),
                json_output,
            )?;
        }
    }
    super::run::enforce_dev_engine_runtime_checks(
        project_dir,
        std::ffi::OsStr::new(&path),
        node.as_ref(),
        bun_versions,
        active_constraints,
        json_output,
    )?;
    Ok(hint)
}

#[expect(clippy::too_many_arguments)]
fn execute_runner(
    project_dir: &Path,
    boundary: &Path,
    runner: &DetectedRunner,
    forwarded_args: &[String],
    stdio: StdioMode,
    runtime_hint: &lpm_runner::bin_path::ManagedRuntimeHint,
    signals: &lpm_runner::execution::ExecutionSignals,
    stage: lpm_env::EnvStage,
) -> Result<ToolOutcome, LpmError> {
    signals.check().and_then(|()| match &runner.invocation {
        RunnerInvocation::LocalBin { name, base_args } => execute_local_runner(
            project_dir,
            boundary,
            name,
            base_args,
            forwarded_args,
            stdio,
            runtime_hint,
            signals,
            stage,
        ),
        RunnerInvocation::RuntimeBin { name, base_args } => execute_runtime_runner(
            project_dir,
            boundary,
            name,
            base_args,
            forwarded_args,
            stdio,
            runtime_hint,
            signals,
            stage,
        ),
        RunnerInvocation::PackageScript(script) => execute_package_script(
            project_dir,
            boundary,
            script,
            forwarded_args,
            stdio,
            runtime_hint,
            signals,
        ),
    })
}

#[expect(clippy::too_many_arguments)]
fn execute_runtime_runner(
    project_dir: &Path,
    boundary: &Path,
    name: &str,
    base_args: &[String],
    forwarded_args: &[String],
    stdio: StdioMode,
    runtime_hint: &lpm_runner::bin_path::ManagedRuntimeHint,
    signals: &lpm_runner::execution::ExecutionSignals,
    stage: lpm_env::EnvStage,
) -> Result<ToolOutcome, LpmError> {
    let mut args = base_args.to_vec();
    args.extend_from_slice(forwarded_args);

    let mut command = lpm_runner::script::build_runtime_bin_command_bounded_for_script(
        project_dir,
        boundary,
        name,
        &args,
        None,
        false,
        runtime_hint,
        stage,
        Some(if stage == lpm_env::EnvStage::Test {
            "test"
        } else {
            "bench"
        }),
    )?;
    let mut outcome = ToolOutcome::default();
    match stdio {
        StdioMode::Inherit => {
            let status = signals.run(&mut command)?;
            outcome.exit_code = Some(lpm_runner::shell::exit_code(&status));
        }
        StdioMode::Capture => {
            let captured = signals.capture(&mut command)?;
            outcome.exit_code = Some(lpm_runner::shell::exit_code(&captured.status));
            outcome.captured = Captured {
                stdout: captured.stdout,
                stderr: captured.stderr,
            };
        }
    }
    Ok(outcome)
}

#[expect(clippy::too_many_arguments)]
fn execute_local_runner(
    project_dir: &Path,
    boundary: &Path,
    name: &str,
    base_args: &[String],
    forwarded_args: &[String],
    stdio: StdioMode,
    runtime_hint: &lpm_runner::bin_path::ManagedRuntimeHint,
    signals: &lpm_runner::execution::ExecutionSignals,
    stage: lpm_env::EnvStage,
) -> Result<ToolOutcome, LpmError> {
    let args = local_runner_args(name, base_args, forwarded_args);

    let mut command = lpm_runner::script::build_local_bin_command_bounded_for_script(
        project_dir,
        boundary,
        name,
        &args,
        None,
        false,
        runtime_hint,
        stage,
        Some(if stage == lpm_env::EnvStage::Test {
            "test"
        } else {
            "bench"
        }),
    )?;
    let mut outcome = ToolOutcome::default();
    match stdio {
        StdioMode::Inherit => {
            let status = signals.run(&mut command)?;
            outcome.exit_code = Some(lpm_runner::shell::exit_code(&status));
        }
        StdioMode::Capture => {
            let captured = signals.capture(&mut command)?;
            outcome.exit_code = Some(lpm_runner::shell::exit_code(&captured.status));
            outcome.captured = Captured {
                stdout: captured.stdout,
                stderr: captured.stderr,
            };
        }
    }
    Ok(outcome)
}

fn local_runner_args(name: &str, base_args: &[String], forwarded_args: &[String]) -> Vec<String> {
    let drop_vitest_run = name == "vitest" && vitest_implies_watch(forwarded_args);
    let mut args = Vec::with_capacity(base_args.len() + forwarded_args.len());
    args.extend(
        base_args
            .iter()
            .filter(|arg| !drop_vitest_run || !matches!(arg.as_str(), "run" | "--run"))
            .cloned(),
    );
    args.extend_from_slice(forwarded_args);
    args
}

fn execute_package_script(
    project_dir: &Path,
    boundary: &Path,
    script: &str,
    forwarded_args: &[String],
    stdio: StdioMode,
    runtime_hint: &lpm_runner::bin_path::ManagedRuntimeHint,
    signals: &lpm_runner::execution::ExecutionSignals,
) -> Result<ToolOutcome, LpmError> {
    let output = lpm_runner::script::run_package_script_bounded(
        project_dir,
        boundary,
        script,
        forwarded_args,
        runtime_hint,
        signals,
        stdio == StdioMode::Capture,
    )?;
    Ok(ToolOutcome {
        exit_code: Some(0),
        captured: Captured {
            stdout: output.stdout,
            stderr: output.stderr,
        },
        ..Default::default()
    })
}

// --- Helpers ---

pub(super) fn read_tool_version(
    project_dir: &Path,
    tool_name: &str,
) -> Result<Option<String>, LpmError> {
    lpm_runner::lpm_json::read_lpm_json(project_dir)
        .map(|config| config.and_then(|config| config.tools.get(tool_name).cloned()))
        .map_err(|error| LpmError::Plugin(format!("failed to read lpm.json tools config: {error}")))
}

pub(super) fn effective_tool_version(
    project_dir: &Path,
    tool_name: &str,
) -> Result<Option<String>, LpmError> {
    if !project_dir
        .ancestors()
        .any(|dir| dir.join("lpm.json").is_file())
    {
        return Ok(None);
    }
    let local = read_tool_version(project_dir, tool_name)?;
    if local.is_some() {
        return Ok(local);
    }
    let project_root = lpm_workspace::find_project_root(project_dir);
    if let Some(root) = project_root.as_deref().filter(|root| *root != project_dir) {
        let project = read_tool_version(root, tool_name)?;
        if project.is_some() {
            return Ok(project);
        }
    }
    let boundary = runner_boundary(project_dir)?;
    if boundary != project_dir && project_root.as_deref() != Some(boundary.as_path()) {
        return read_tool_version(&boundary, tool_name);
    }
    Ok(None)
}

fn build_tool_binary_command(
    bin: &Path,
    args: &[String],
    cwd: &Path,
    extra_env: &[(&str, &std::ffi::OsStr)],
) -> Command {
    let mut command = Command::new(bin);
    command
        .args(args)
        .current_dir(cwd)
        .env_remove(lpm_runner::script::LPM_INTERNAL_NESTED_PM_TRANSLATED_ENV)
        .env_remove(lpm_common::child_env::LPM_PM_SWITCHED_ENV)
        .env_remove(lpm_common::child_env::LPM_SESSION_LOG_FILE_ENV);
    for (key, value) in extra_env {
        command.env(key, value);
    }
    if let Some(marker) = lpm_runner::script::verified_deps_marker() {
        command.env(lpm_runner::script::LPM_DEPS_VERIFIED_ENV, marker);
    }
    if let Some(marker) = lpm_runner::script::pm_warned_marker() {
        command.env(lpm_runner::script::LPM_PM_POLICY_WARNED_ENV, marker);
    }
    command
}

fn run_tool_binary_sync(
    bin: &Path,
    args: &[String],
    cwd: &Path,
    extra_env: &[(&str, &std::ffi::OsStr)],
    stdio: StdioMode,
    signals: &lpm_runner::execution::ExecutionSignals,
) -> ToolOutcome {
    let command = build_tool_binary_command(bin, args, cwd, extra_env);
    process::run_sync(command, stdio, signals)
}

fn finish_tool_outcome(
    label: &str,
    outcome: ToolOutcome,
    json_output: bool,
) -> Result<(), LpmError> {
    if !json_output
        && let Some(code) = outcome.exit_code
        && code != 0
    {
        tools_ui::failed(label, code);
    }
    outcome.into_result()
}

async fn run_tool_binary(
    bin: &Path,
    args: &[String],
    cwd: &Path,
    extra_env: &[(&str, &std::ffi::OsStr)],
    stdio: StdioMode,
    signals: Arc<lpm_runner::execution::ExecutionSignals>,
) -> Result<ToolOutcome, LpmError> {
    let command = build_tool_binary_command(bin, args, cwd, extra_env);
    Ok(process::run(command, stdio, signals).await)
}

/// Returns `true` if the forwarded args contain a watch-mode opt-in.
fn enabled_watch_option(args: &[String], flags: &[&str]) -> bool {
    args.iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| {
            let (key, value) = arg.split_once('=').unwrap_or((arg.as_str(), "true"));
            flags.contains(&key) && value != "false"
        })
}

fn args_imply_watch(args: &[String]) -> bool {
    enabled_watch_option(args, &["--watch", "-w"])
}

fn vitest_implies_watch(args: &[String]) -> bool {
    args_imply_watch(args)
        || args
            .iter()
            .take_while(|arg| arg.as_str() != "--")
            .any(|arg| {
                let Some(short) = arg.strip_prefix('-').filter(|arg| !arg.starts_with('-')) else {
                    return false;
                };
                let (flags, value) = short.split_once('=').unwrap_or((short, "true"));
                flags.char_indices().any(|(index, flag)| {
                    flag == 'w' && (index + 1 < flags.len() || value != "false")
                })
            })
}

fn node_test_implies_watch(args: &[String]) -> bool {
    args.iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| {
            let key = arg.split_once('=').map_or(arg.as_str(), |(name, _)| name);
            // Node's `--watch` is a valueless flag (even `--watch=false` enters watch mode in Node 24).
            matches!(key, "--watch" | "--watch-path")
        })
}

fn runner_implies_watch(runner: &DetectedRunner, args: &[String]) -> bool {
    match &runner.invocation {
        RunnerInvocation::LocalBin { name: "vitest", .. } => vitest_implies_watch(args),
        RunnerInvocation::LocalBin { name: "jest", .. } => {
            enabled_watch_option(args, &["--watch", "--watchAll"])
        }
        RunnerInvocation::RuntimeBin { name: "node", .. } => node_test_implies_watch(args),
        RunnerInvocation::RuntimeBin { .. } => enabled_watch_option(args, &["--watch"]),
        _ => args_imply_watch(args),
    }
}

/// Auto-detect the test runner from package.json and project configuration.
#[cfg(test)]
fn detect_test_runner(project_dir: &Path) -> Result<DetectedRunner, LpmError> {
    let pkg_json_path = project_dir.join("package.json");
    if !pkg_json_path.exists() {
        return Err(LpmError::ProjectFile("no package.json found".into()));
    }

    let pkg = lpm_workspace::read_package_json(&pkg_json_path)
        .map_err(|e| LpmError::Workspace(format!("{e}")))?;

    detect_test_runner_for_project(project_dir, project_dir, &pkg)
}

// --- Workspace orchestration ---

/// Run a tool command across workspace packages, with topological levels and
/// within-level parallelism. Owns the JSON envelope contract for workspace
/// mode.
///
/// **Selection inputs:**
/// - `filters`: filter expressions. Empty + `affected_base.is_none()`
///   means "every member" (caller already verified workspace mode is active).
/// - `affected_base`: `Some(base_ref)` enables `--affected` semantics — direct
///   changes plus their transitive dependents — unioned with `filters`.
/// - `fail_if_no_match`: when true, an empty target set is a hard error rather
///   than a warning + zero-exit.
///
/// **Execution inputs:**
/// - `tool`: the command's name — `"lint" | "fmt" | "check"`.
/// - `args`, `check`: forwarded to the per-member runner.
/// - `json_output`: when true, swaps subprocess stdio from `Inherit` to
///   `Capture` and emits a single JSON envelope at the end.
#[allow(clippy::too_many_arguments)]
pub async fn tool_workspace(
    project_dir: &Path,
    tool: &str,
    args: &[String],
    check: bool,
    check_engine: Option<CheckEngine>,
    filters: &[String],
    filter_prod: &[String],
    changed_files_ignore_pattern: &[String],
    test_pattern: &[String],
    affected_base: Option<&str>,
    fail_if_no_match: bool,
    workspace_concurrency: WorkspaceConcurrency,
    json_output: bool,
) -> Result<(), LpmError> {
    let tool = match tool {
        "check" => {
            return super::check::workspace(
                project_dir,
                args,
                check_engine,
                false,
                filters,
                filter_prod,
                changed_files_ignore_pattern,
                test_pattern,
                affected_base,
                fail_if_no_match,
                json_output,
            )
            .await;
        }
        "lint" => MemberTool::Lint,
        "fmt" => MemberTool::Fmt,
        "test" => MemberTool::Runner(RunnerTool::Test),
        "bench" => MemberTool::Runner(RunnerTool::Bench),
        other => return Err(LpmError::Internal(format!("unknown tool: {other}"))),
    };
    member_tool_workspace(
        project_dir,
        tool,
        args,
        check,
        false,
        filters,
        filter_prod,
        changed_files_ignore_pattern,
        test_pattern,
        affected_base,
        fail_if_no_match,
        workspace_concurrency,
        json_output,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn tool_workspace_with_fmt_defaults(
    project_dir: &Path,
    tool_name: &str,
    args: &[String],
    check: bool,
    use_oxfmt_defaults: bool,
    _engine: Option<&str>,
    filters: &[String],
    filter_prod: &[String],
    changed_files_ignore_pattern: &[String],
    test_pattern: &[String],
    affected_base: Option<&str>,
    fail_if_no_match: bool,
    workspace_concurrency: WorkspaceConcurrency,
    json_output: bool,
) -> Result<(), LpmError> {
    let tool = match tool_name {
        "lint" => MemberTool::Lint,
        "fmt" => MemberTool::Fmt,
        "test" => MemberTool::Runner(RunnerTool::Test),
        "bench" => MemberTool::Runner(RunnerTool::Bench),
        other => return Err(LpmError::Internal(format!("unknown tool: {other}"))),
    };
    member_tool_workspace(
        project_dir,
        tool,
        args,
        check,
        use_oxfmt_defaults,
        filters,
        filter_prod,
        changed_files_ignore_pattern,
        test_pattern,
        affected_base,
        fail_if_no_match,
        workspace_concurrency,
        json_output,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn member_tool_workspace(
    project_dir: &Path,
    tool: MemberTool,
    args: &[String],
    check: bool,
    use_oxfmt_defaults: bool,
    filters: &[String],
    filter_prod: &[String],
    changed_files_ignore_pattern: &[String],
    test_pattern: &[String],
    affected_base: Option<&str>,
    fail_if_no_match: bool,
    workspace_concurrency: WorkspaceConcurrency,
    json_output: bool,
) -> Result<(), LpmError> {
    let (filtered_args, args_use_defaults) = if tool == MemberTool::Fmt {
        strip_use_oxfmt_defaults_arg(args)
    } else {
        (args.to_vec(), false)
    };
    let args = filtered_args.as_slice();
    let use_oxfmt_defaults = use_oxfmt_defaults || args_use_defaults;
    if tool == MemberTool::Fmt {
        validate_fmt_args(args, check || oxfmt_args_specify_check_mode(args))?;
    }
    let workspace = lpm_workspace::discover_workspace(project_dir)
        .map_err(|e| LpmError::Workspace(e.to_string()))?
        .ok_or_else(|| {
            LpmError::Workspace(
                "no workspace found. --all/--filter/--affected require a monorepo".into(),
            )
        })?;
    if tool == MemberTool::Fmt {
        check_prettier_config_conflict(&workspace.root, args, use_oxfmt_defaults)?;
    }

    let ws_graph = lpm_task::graph::WorkspaceGraph::from_workspace(&workspace);
    let workspace_concurrency = workspace_concurrency.resolve(&workspace.root)?;

    let target_set = crate::workspace_select::select_workspace_target_set(
        &ws_graph,
        &workspace.root,
        filters,
        filter_prod,
        changed_files_ignore_pattern,
        test_pattern,
        affected_base.is_some(),
        affected_base.unwrap_or("main"),
    )?;
    let focus = crate::workspace_focus::resolve_workspace_focus_for_gate(&workspace, &ws_graph)?;
    let seeds = affected_base
        .is_some()
        .then(|| crate::workspace_focus::minimal_affected_seeds(&ws_graph, &target_set));
    crate::workspace_focus::check_targets_within_focus(
        &workspace,
        &ws_graph,
        &focus,
        &target_set,
        seeds.as_ref(),
        filters.is_empty() && filter_prod.is_empty() && affected_base.is_none(),
    )?;
    if tool == MemberTool::Fmt && !has_oxfmt_config(&workspace.root) {
        let mut member_indices: Vec<usize> = target_set.iter().copied().collect();
        member_indices.sort_unstable();
        for member_idx in member_indices {
            if let Some(member) = workspace.members.get(member_idx) {
                check_prettier_config_conflict(&member.path, args, use_oxfmt_defaults)?;
            }
        }
    }
    if focus.active && !args.is_empty() {
        let positional = match tool {
            MemberTool::Fmt => {
                collect_positional_paths_skipping_value_flags(args, OXFMT_VALUE_FLAGS)
            }
            MemberTool::Lint => {
                collect_positional_paths_skipping_value_flags(args, OXLINT_VALUE_FLAGS)
            }
            MemberTool::Runner(_) => Vec::new(),
        };
        if !positional.is_empty() {
            for &member_idx in &target_set {
                if let Some(member) = workspace.members.get(member_idx) {
                    crate::workspace_focus::check_paths_within_resolved_focus(
                        &workspace,
                        &ws_graph,
                        &focus,
                        &member.path,
                        &positional,
                    )?;
                }
            }
        }
    }

    if target_set.is_empty() {
        // `--affected` with no filter is the common "nothing changed since the
        // base ref" case — keep its own message so it doesn't read like a
        // filter typo. With explicit `--filter` (with or without `--affected`)
        // we fall into the filter-miss path so the D2 hint can fire on bare
        // names that would have substring-matched in earlier filter behavior.
        let affected_only = filters.is_empty() && filter_prod.is_empty() && affected_base.is_some();

        if fail_if_no_match {
            let msg = if affected_only {
                format!(
                    "no workspace packages affected vs {} (--fail-if-no-match)",
                    affected_base.unwrap_or("main"),
                )
            } else {
                let hint = crate::commands::filter::format_no_match_hint_for_sets_with_root(
                    filters,
                    filter_prod,
                    workspace.root_package.name.as_deref(),
                );
                let base = "no workspace packages matched the filter (--fail-if-no-match)";
                match hint {
                    Some(h) => format!("{base}\n\n{h}"),
                    None => base.to_string(),
                }
            };
            return Err(LpmError::NotFound(msg));
        }

        if json_output {
            let envelope = serde_json::json!({
                "success": true,
                "packages": 0,
                "succeeded": 0,
                "failed": 0,
                "duration_ms": 0,
                "members": [],
            });
            println!("{}", serde_json::to_string_pretty(&envelope).unwrap());
        } else if affected_only {
            tools_ui::done_no_packages_affected(tool.label(), affected_base.unwrap_or("main"));
        } else {
            let hint = crate::commands::filter::format_no_match_hint_for_sets_with_root(
                filters,
                filter_prod,
                workspace.root_package.name.as_deref(),
            );
            tools_ui::warn_no_packages_matched();
            if let Some(h) = hint {
                eprintln!();
                for line in h.lines() {
                    install_ui::detail_line(crate::install_ui::terminal_line!(
                        "  {}",
                        install_ui::dim(line)
                    ));
                }
                eprintln!();
            }
        }
        return Ok(());
    }

    let prewarm = match tool {
        MemberTool::Lint => Some(
            prepare_member_plugins(
                &ws_graph,
                &workspace.root,
                &target_set,
                "oxlint",
                lint_args_need_tsgolint(args),
                json_output,
            )
            .await,
        ),
        MemberTool::Fmt => Some(
            prepare_member_plugins(
                &ws_graph,
                &workspace.root,
                &target_set,
                "oxfmt",
                false,
                json_output,
            )
            .await,
        ),
        MemberTool::Runner(_) => None,
    };
    let prepared_plugins = match prewarm {
        None => None,
        Some(Ok(plugins)) => Some(plugins),
        Some(Err(prewarm_err)) => {
            let elapsed = std::time::Duration::from_millis(0);
            let failed_members =
                synthesize_prewarm_failure_members(&ws_graph, &target_set, &prewarm_err);
            let total = failed_members.len();
            let succeeded = 0;
            let failed = total;

            if json_output {
                emit_envelope(
                    &failed_members,
                    total,
                    succeeded,
                    failed,
                    elapsed,
                    &lpm_runner::execution::ExecutionSignals::new()?,
                )?;
            } else {
                emit_prewarm_failure(tool.label(), &prewarm_err.to_string());
                emit_human_summary(
                    tool.label(),
                    total,
                    succeeded,
                    failed,
                    target_set.len(),
                    elapsed,
                );
            }
            return Err(LpmError::ExitCode(1));
        }
    };

    let runner_preparations = if let MemberTool::Runner(runner_tool) = tool {
        let boundary = Arc::new(workspace.root.clone());
        let root_hint =
            super::run::ensure_runtime_bounded(&workspace.root, &workspace.root).await?;
        let root_dev_engine_constraints =
            lpm_runtime::detect::detect_dev_engine_runtime_constraints(&workspace.root, None)?;
        let mut cached_locked_runtimes = None;
        let mut cached_root_selectors = None;
        let mut node_versions = crate::engine_check::path_node_versions();
        let mut bun_versions = lpm_runtime::effective::PathBunVersionCache::default();
        let root_bun_hint =
            (runner_tool == RunnerTool::Test).then(|| dir_declares_bun_runtime(&workspace.root));
        let mut tasks = Vec::with_capacity(workspace.members.len());
        for (index, member) in workspace.members.iter().enumerate() {
            if !target_set.contains(&index) {
                tasks.push((
                    runner_tool.env_stage(),
                    Arc::clone(&boundary),
                    Err(PreparationFailure::from(LpmError::Internal(
                        "unselected workspace member".into(),
                    ))),
                    Ok(lpm_runner::bin_path::ManagedRuntimeHint::Absent),
                ));
                continue;
            }
            let runner = match runner_tool {
                RunnerTool::Test => detect_test_runner_for_project_with_root_hint(
                    &member.path,
                    &workspace.root,
                    &member.package,
                    root_bun_hint,
                ),
                RunnerTool::Bench => detect_bench_runner_from_package(&member.package),
            }
            .map_err(PreparationFailure::from);
            let runtime_hint = if runner.is_ok() {
                prepare_runner_runtime(
                    &member.path,
                    &workspace.root,
                    &root_hint,
                    &root_dev_engine_constraints,
                    &mut cached_locked_runtimes,
                    &mut cached_root_selectors,
                    &mut node_versions,
                    &mut bun_versions,
                    json_output,
                )
                .await
                .map_err(PreparationFailure::from)
            } else {
                Ok(lpm_runner::bin_path::ManagedRuntimeHint::Absent)
            };
            tasks.push((
                runner_tool.env_stage(),
                Arc::clone(&boundary),
                runner,
                runtime_hint,
            ));
        }
        Some(tasks)
    } else {
        None
    };
    // Created once every runtime is ready, so Ctrl+C still ends a download.
    let signals = Arc::new(lpm_runner::execution::ExecutionSignals::new()?);
    let runner_tasks = runner_preparations.map(|tasks| {
        tasks
            .into_iter()
            .map(|(stage, boundary, runner, runtime_hint)| RunnerTask {
                stage,
                boundary,
                runner,
                runtime_hint,
                signals: Arc::clone(&signals),
            })
            .collect::<Vec<_>>()
    });

    let stdio = if json_output {
        StdioMode::Capture
    } else {
        StdioMode::Inherit
    };

    let start = std::time::Instant::now();
    let shared_args: Arc<[String]> = args.to_vec().into();
    let member_results = run_selected_members(
        &workspace.root,
        &ws_graph,
        &target_set,
        tool,
        shared_args,
        check,
        stdio,
        &prepared_plugins,
        runner_tasks.as_deref(),
        workspace_concurrency,
        Arc::clone(&signals),
    )
    .await?;

    let elapsed = start.elapsed();
    let succeeded = member_results.iter().filter(|r| r.success).count();
    let failed = member_results.len() - succeeded;
    let total = member_results.len();

    if json_output {
        emit_envelope(&member_results, total, succeeded, failed, elapsed, &signals)?;
    } else {
        emit_human_summary(
            tool.label(),
            total,
            succeeded,
            failed,
            target_set.len(),
            elapsed,
        );
    }

    signals.check()?;

    if failed > 0 {
        return Err(LpmError::ExitCode(1));
    }

    Ok(())
}

async fn prepare_member_plugins(
    graph: &lpm_task::graph::WorkspaceGraph,
    root: &Path,
    targets: &HashSet<usize>,
    plugin: &str,
    cli_type_aware: bool,
    quiet: bool,
) -> Result<Vec<Option<PreparedPlugin>>, LpmError> {
    let root_version = read_tool_version(root, plugin)?;
    let is_oxlint = plugin == "oxlint";
    let root_config_type_aware = is_oxlint && oxlint_config_enables_type_aware(root);
    let mut resolved = HashMap::new();
    let mut managed_tsgolint: Option<Result<PathBuf, PreparationFailure>> = None;
    let mut members = Vec::with_capacity(graph.len());
    for (index, member) in graph.members.iter().enumerate() {
        if !targets.contains(&index) {
            members.push(None);
            continue;
        }
        let version = match read_tool_version(&member.path, plugin) {
            Ok(version) => version.or_else(|| root_version.clone()),
            Err(error) => {
                members.push(Some(Err(error.into())));
                continue;
            }
        };
        if !resolved.contains_key(&version) {
            let result = lpm_plugin::ensure_plugin(plugin, version.as_deref(), quiet)
                .await
                .map_err(PreparationFailure::from);
            resolved.insert(version.clone(), result);
        }
        let prepared = match resolved[&version].clone() {
            Ok(bin) => {
                let type_aware = should_enable_member_type_aware(
                    plugin,
                    &member.path,
                    root,
                    cli_type_aware,
                    root_config_type_aware,
                );
                let member_needs_tsgolint = type_aware
                    && !tsgolint_env_is_set()
                    && current_platform_has_bundled_tsgolint()
                    && !has_local_tsgolint(&member.path, root);
                if member_needs_tsgolint {
                    let tsgolint = match &managed_tsgolint {
                        Some(existing) => existing.clone(),
                        None => {
                            let res = lpm_plugin::ensure_engine("tsgolint", None, quiet)
                                .await
                                .map_err(PreparationFailure::from);
                            managed_tsgolint = Some(res.clone());
                            res
                        }
                    };
                    tsgolint.map(|tsgolint_bin| PreparedTool {
                        bin,
                        tsgolint_bin: Some(tsgolint_bin),
                        type_aware,
                    })
                } else {
                    Ok(PreparedTool {
                        bin,
                        tsgolint_bin: None,
                        type_aware,
                    })
                }
            }
            Err(failure) => Err(failure),
        };
        members.push(Some(prepared));
    }
    Ok(members)
}

#[derive(Clone)]
struct PreparedTool {
    bin: PathBuf,
    tsgolint_bin: Option<PathBuf>,
    type_aware: bool,
}

/// A selected member's managed tool, or why it couldn't be prepared.
type PreparedPlugin = Result<PreparedTool, PreparationFailure>;

/// Build per-member failure entries for the case where the root plugin
/// prewarm failed. Every member that would have been targeted gets a
/// failed `MemberResult` carrying the same prewarm error message —
/// preserves the workspace `--json` envelope contract that always emits
/// one envelope on stdout, with plugin failures represented as member
/// entries with `exit_code: null`.
fn synthesize_prewarm_failure_members(
    ws_graph: &lpm_task::graph::WorkspaceGraph,
    target_set: &std::collections::HashSet<usize>,
    error: &LpmError,
) -> Vec<MemberResult> {
    let mut indices: Vec<usize> = target_set.iter().copied().collect();
    indices.sort_unstable();
    indices
        .into_iter()
        .map(|idx| MemberResult {
            name: ws_graph.members[idx].name.clone(),
            success: false,
            exit_code: None,
            duration_ms: 0,
            captured: Captured::default(),
            error: Some(format!("plugin prewarm failed: {error}")),
            error_code: Some(error.error_code()),
        })
        .collect()
}

#[derive(Clone)]
struct RunnerTask {
    stage: lpm_env::EnvStage,
    boundary: Arc<PathBuf>,
    runner: Result<DetectedRunner, PreparationFailure>,
    runtime_hint: Result<lpm_runner::bin_path::ManagedRuntimeHint, PreparationFailure>,
    signals: Arc<lpm_runner::execution::ExecutionSignals>,
}

fn lint_args_mutate_files(args: &[String]) -> bool {
    args.iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| {
            let opt = arg.split_once('=').map_or(arg.as_str(), |(name, _)| name);
            matches!(opt, "--fix" | "--fix-suggestions" | "--fix-dangerously")
        })
}

fn tool_invocation_mutates_files(tool: MemberTool, args: &[String], check: bool) -> bool {
    match tool {
        MemberTool::Fmt => !check && !oxfmt_args_specify_check_mode(args),
        MemberTool::Lint => lint_args_mutate_files(args),
        MemberTool::Runner(_) => false,
    }
}

fn has_overlapping_member_paths(
    ws_graph: &lpm_task::graph::WorkspaceGraph,
    target_set: &HashSet<usize>,
) -> bool {
    let mut paths: Vec<&Path> = target_set
        .iter()
        .map(|&idx| ws_graph.members[idx].path.as_path())
        .collect();
    paths.sort_unstable();
    for pair in paths.windows(2) {
        if pair[1].starts_with(pair[0]) {
            return true;
        }
    }
    false
}

fn forwarded_args_may_escape_member_dir(args: &[String]) -> bool {
    let mut after_sep = false;
    for arg in args {
        if !after_sep && arg == "--" {
            after_sep = true;
            continue;
        }
        if !after_sep && arg.starts_with('-') {
            continue;
        }
        let path = Path::new(arg);
        if path.is_absolute()
            || path.has_root()
            || path.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::Prefix(_)
                        | std::path::Component::RootDir
                        | std::path::Component::ParentDir
                )
            })
        {
            return true;
        }
    }
    false
}

fn should_use_barrier_free_schedule(
    tool: MemberTool,
    args: &[String],
    check: bool,
    ws_graph: &lpm_task::graph::WorkspaceGraph,
    target_set: &HashSet<usize>,
    lint_uses_type_aware: bool,
) -> bool {
    let eligible = tool == MemberTool::Fmt || (tool == MemberTool::Lint && !lint_uses_type_aware);
    if !eligible {
        return false;
    }
    if tool_invocation_mutates_files(tool, args, check)
        && (has_overlapping_member_paths(ws_graph, target_set)
            || forwarded_args_may_escape_member_dir(args))
    {
        return false;
    }
    true
}

#[allow(clippy::too_many_arguments)]
async fn run_selected_members(
    workspace_root: &Path,
    ws_graph: &lpm_task::graph::WorkspaceGraph,
    target_set: &HashSet<usize>,
    tool: MemberTool,
    args: Arc<[String]>,
    check: bool,
    stdio: StdioMode,
    prepared_plugins: &Option<Vec<Option<PreparedPlugin>>>,
    runner_tasks: Option<&[RunnerTask]>,
    workspace_concurrency: usize,
    signals: Arc<lpm_runner::execution::ExecutionSignals>,
) -> Result<Vec<MemberResult>, LpmError> {
    let lint_uses_type_aware = tool == MemberTool::Lint
        && (lint_args_need_tsgolint(&args)
            || prepared_plugins.as_ref().is_some_and(|plugins| {
                plugins
                    .iter()
                    .flatten()
                    .any(|entry| entry.as_ref().is_ok_and(|p| p.type_aware))
            }));
    let serialize_overlapping = tool_invocation_mutates_files(tool, &args, check)
        && (has_overlapping_member_paths(ws_graph, target_set)
            || forwarded_args_may_escape_member_dir(&args));
    let effective_concurrency = if serialize_overlapping {
        1
    } else {
        workspace_concurrency
    };
    let barrier_free = should_use_barrier_free_schedule(
        tool,
        &args,
        check,
        ws_graph,
        target_set,
        lint_uses_type_aware,
    );
    // Validate workspace acyclicity consistently across all tools before
    // releasing barrier-free members simultaneously.
    let (mut unmet, mut ready) = selected_schedule_state(ws_graph, target_set)?;
    if barrier_free {
        let mut selected: Vec<usize> = target_set.iter().copied().collect();
        selected.sort_unstable();
        unmet.fill(0);
        ready = std::collections::VecDeque::from(selected);
    }
    let mut in_flight = FuturesUnordered::new();
    let mut indexed_results = Vec::with_capacity(target_set.len());
    let fmt_thread_budget = if tool == MemberTool::Fmt && target_set.len() > 1 {
        let active = effective_concurrency.min(target_set.len()).max(1);
        if active > 1 {
            let cpus = std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get);
            Some((cpus / active).max(1))
        } else {
            None
        }
    } else {
        None
    };

    loop {
        while in_flight.len() < effective_concurrency {
            let Some(index) = ready.pop_front() else {
                break;
            };
            in_flight.push(run_indexed_member(
                index,
                workspace_root,
                ws_graph,
                tool,
                Arc::clone(&args),
                check,
                fmt_thread_budget,
                stdio,
                prepared_plugins,
                runner_tasks.and_then(|tasks| tasks.get(index)).cloned(),
                Arc::clone(&signals),
            ));
        }

        let Some((index, result)) = in_flight.next().await else {
            break;
        };
        indexed_results.push((index, result));
        if !barrier_free {
            for &dependent in &ws_graph.reverse_edges[index] {
                if !target_set.contains(&dependent) {
                    continue;
                }
                unmet[dependent] -= 1;
                if unmet[dependent] == 0 {
                    ready.push_back(dependent);
                }
            }
        }
    }

    indexed_results.sort_unstable_by_key(|(index, _)| *index);
    Ok(indexed_results
        .into_iter()
        .map(|(_, result)| result)
        .collect())
}

#[allow(clippy::too_many_arguments)]
async fn run_indexed_member(
    index: usize,
    workspace_root: &Path,
    ws_graph: &lpm_task::graph::WorkspaceGraph,
    tool: MemberTool,
    args: Arc<[String]>,
    check: bool,
    fmt_thread_budget: Option<usize>,
    stdio: StdioMode,
    prepared_plugins: &Option<Vec<Option<PreparedPlugin>>>,
    runner_task: Option<RunnerTask>,
    signals: Arc<lpm_runner::execution::ExecutionSignals>,
) -> (usize, MemberResult) {
    let member = &ws_graph.members[index];
    let result = run_one_member(
        workspace_root,
        &member.path,
        &member.name,
        tool,
        args,
        check,
        fmt_thread_budget,
        stdio,
        prepared_plugins
            .as_ref()
            .and_then(|members| members.get(index))
            .cloned()
            .flatten(),
        runner_task,
        signals,
    )
    .await;
    (index, result)
}

/// Execute one member's tool invocation and convert into a `MemberResult`.
#[allow(clippy::too_many_arguments)]
async fn run_one_member(
    workspace_root: &Path,
    member_dir: &Path,
    member_name: &str,
    tool: MemberTool,
    args: Arc<[String]>,
    check: bool,
    fmt_thread_budget: Option<usize>,
    stdio: StdioMode,
    prepared_plugin: Option<PreparedPlugin>,
    runner_task: Option<RunnerTask>,
    signals: Arc<lpm_runner::execution::ExecutionSignals>,
) -> MemberResult {
    let start = std::time::Instant::now();

    if matches!(stdio, StdioMode::Inherit) {
        install_ui::detail_line(crate::install_ui::terminal_line!(
            "  {} {}",
            install_ui::cyan(&format!("[{member_name}]")),
            install_ui::yellow(tool.label())
        ));
    }

    let outcome_result = match tool {
        MemberTool::Lint | MemberTool::Fmt => {
            match prepared_plugin
                .unwrap_or_else(|| Err(LpmError::Internal("tool was not prepared".into()).into()))
            {
                Ok(prepared) => {
                    let (tool_cwd, tool_args) = if tool == MemberTool::Fmt {
                        build_oxfmt_workspace_invocation(
                            workspace_root,
                            member_dir,
                            &args,
                            check,
                            fmt_thread_budget,
                        )
                    } else {
                        (member_dir, args.to_vec())
                    };
                    let extra_env: Vec<(&str, &std::ffi::OsStr)> = prepared
                        .tsgolint_bin
                        .as_deref()
                        .map(|path| (OXLINT_TSGOLINT_PATH_ENV, path.as_os_str()))
                        .into_iter()
                        .collect();
                    run_tool_binary(
                        &prepared.bin,
                        &tool_args,
                        tool_cwd,
                        &extra_env,
                        stdio,
                        signals,
                    )
                    .await
                }
                Err(failure) => Ok(failure.outcome()),
            }
        }
        MemberTool::Runner(_) => Ok(run_runner_member(member_dir, args, stdio, runner_task).await),
    };

    let outcome = outcome_result.unwrap_or_else(|error| ToolOutcome::failed(&error));
    let success = outcome.success();
    let exit_code = outcome.exit_code;
    let error = outcome.error.clone();

    if matches!(stdio, StdioMode::Inherit) && !success {
        if let Some(code) = exit_code {
            install_ui::detail_line(format_member_failure(member_name, &format!("exit {code}")));
        } else if let Some(ref msg) = error {
            install_ui::detail_line(format_member_failure(member_name, msg));
        }
    }

    member_result(member_name.to_string(), outcome, start.elapsed())
}

async fn run_runner_member(
    member_dir: &Path,
    args: Arc<[String]>,
    stdio: StdioMode,
    runner_task: Option<RunnerTask>,
) -> ToolOutcome {
    let Some(task) = runner_task else {
        return ToolOutcome::failed(&LpmError::Internal(
            "runner metadata was not prepared for workspace member".into(),
        ));
    };
    let member_dir = member_dir.to_path_buf();
    lpm_common::own_thread::run_on_own_thread(
        "lpm-tool",
        Some(lpm_common::own_thread::RUNTIME_THREAD_STACK_BYTES),
        move || match (task.runner, task.runtime_hint) {
            (Ok(runner), Ok(runtime_hint)) => execute_runner(
                &member_dir,
                &task.boundary,
                &runner,
                &args,
                stdio,
                &runtime_hint,
                &task.signals,
                task.stage,
            )
            .unwrap_or_else(runner_error),
            (Err(failure), _) | (_, Err(failure)) => failure.outcome(),
        },
    )
    .await
    .unwrap_or_else(|error| {
        ToolOutcome::failed(&LpmError::Internal(format!(
            "workspace runner task: {error}"
        )))
    })
}

/// Top-level dispatcher for `lpm test` and `lpm bench`. Owns the workspace-
/// mode gate, the workspace+`--watch` interaction, and the routing between
/// single-package and orchestrator paths.
///
/// **Watch mode in workspace selectors:** `--watch` is allowed when the
/// selection resolves to exactly one member — the natural "watch this
/// member's tests" workflow. We hand off to the single-package path against
/// the resolved member's directory (inherited stdio, no envelope, the
/// existing vitest `run` → bare `vitest` rewrite kicks in). Resolution to
/// zero members is an error (you asked to watch nothing); resolution to two
/// or more is rejected with the actual count to prevent N parallel
/// watchers. Both `test` and `bench` apply the same rule — `vitest bench
/// --watch` is just as much a footgun as the test runner.
#[allow(clippy::too_many_arguments)]
pub async fn dispatch_test_or_bench(
    project_dir: &Path,
    tool: &str,
    args: &[String],
    all: bool,
    filters: &[String],
    filter_prod: &[String],
    changed_files_ignore_pattern: &[String],
    test_pattern: &[String],
    affected: bool,
    base_ref: &str,
    fail_if_no_match: bool,
    workspace_concurrency: Option<NonZeroUsize>,
    json_output: bool,
) -> Result<(), LpmError> {
    let tool = RunnerTool::from_label(tool)?;
    let label = tool.label();
    let workspace_mode = all || affected || !filters.is_empty() || !filter_prod.is_empty();
    debug_assert!(
        workspace_concurrency.is_none() || workspace_mode,
        "the parser requires a workspace selection for `--workspace-concurrency`"
    );

    // Resolve workspace target selection up-front when watch is requested,
    // so we can hand off to single-package mode for the one-member case
    // before paying the orchestrator setup cost.
    if workspace_mode
        && (enabled_watch_option(args, &["--watch", "-w", "--watchAll"])
            || vitest_implies_watch(args))
    {
        let workspace = lpm_workspace::discover_workspace(project_dir)
            .map_err(|e| LpmError::Workspace(e.to_string()))?
            .ok_or_else(|| {
                LpmError::Workspace(
                    "no workspace found. --all/--filter/--affected require a monorepo".into(),
                )
            })?;
        let ws_graph = lpm_task::graph::WorkspaceGraph::from_workspace(&workspace);
        let affected_ref_for_select = if affected { Some(base_ref) } else { None };
        let target_set = crate::workspace_select::select_workspace_target_set(
            &ws_graph,
            &workspace.root,
            filters,
            filter_prod,
            changed_files_ignore_pattern,
            test_pattern,
            affected,
            affected_ref_for_select.unwrap_or("main"),
        )?;

        let watching = (target_set.is_empty()
            && enabled_watch_option(args, &["--watch", "--watchAll"]))
            || target_set.iter().any(|index| {
                let member = &workspace.members[*index];
                let runner = match tool {
                    RunnerTool::Test => detect_test_runner_for_project(
                        &member.path,
                        &workspace.root,
                        &member.package,
                    ),
                    RunnerTool::Bench => detect_bench_runner_from_package(&member.package),
                };
                runner.map_or_else(
                    |_| args_imply_watch(args),
                    |runner| runner_implies_watch(&runner, args),
                )
            });
        if watching {
            match target_set.len() {
                0 => {
                    return Err(LpmError::NotFound(format!(
                        "no workspace member matched the selection — nothing to watch with `lpm {label} --watch`."
                    )));
                }
                1 => {
                    let idx = *target_set.iter().next().expect("len == 1");
                    let member_dir = ws_graph.members[idx].path.clone();
                    return run_single_runner(tool, &member_dir, args, json_output).await;
                }
                n => {
                    return Err(LpmError::Workspace(format!(
                        "--watch is not supported when the selection resolves to {n} members for `lpm {label}` \
                     (would start one watcher per member). Narrow the selection so it resolves to exactly \
                     one member, e.g. `lpm {label} --filter <single-name> --watch`, or run from the member's \
                     directory with `cd <member> && lpm {label} --watch`."
                    )));
                }
            }
        }
    }

    if workspace_mode {
        let affected_ref = if affected { Some(base_ref) } else { None };
        member_tool_workspace(
            project_dir,
            MemberTool::Runner(tool),
            args,
            false,
            false,
            filters,
            filter_prod,
            changed_files_ignore_pattern,
            test_pattern,
            affected_ref,
            fail_if_no_match,
            WorkspaceConcurrency::Configured {
                cli_value: workspace_concurrency,
            },
            json_output,
        )
        .await
    } else {
        run_single_runner(tool, project_dir, args, json_output).await
    }
}

fn emit_human_summary(
    tool: &str,
    total: usize,
    succeeded: usize,
    failed: usize,
    targeted: usize,
    elapsed: std::time::Duration,
) {
    if failed == 0 {
        tools_ui::done_workspace(tool, total, elapsed);
        if targeted > total {
            // Some level filtering reduced the actual run set; surface that.
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "  {} {} targeted",
                install_ui::dim("·"),
                install_ui::dim(&format!("{targeted} packages"))
            ));
        }
    } else {
        tools_ui::failed_workspace(tool, succeeded, failed, total, elapsed);
    }
}

#[derive(Debug, Eq, PartialEq)]
enum ToolFailureLine {
    Failed(install_ui::TerminalLine),
    Detail(install_ui::TerminalLine),
}

fn emit_prewarm_failure(tool: &str, reason: &str) {
    for line in format_prewarm_failure(tool, reason) {
        match line {
            ToolFailureLine::Failed(message) => install_ui::failed_line(message),
            ToolFailureLine::Detail(message) => install_ui::detail_line(message),
        }
    }
}

fn format_prewarm_failure(tool: &str, reason: &str) -> Vec<ToolFailureLine> {
    vec![
        ToolFailureLine::Failed(install_ui::terminal_line!(
            "{} prewarm failed",
            install_ui::yellow(tool),
        )),
        ToolFailureLine::Detail(install_ui::terminal_line!(
            "  {} {}",
            install_ui::dim("reason"),
            reason,
        )),
    ]
}

fn format_member_failure(member_name: &str, reason: &str) -> install_ui::TerminalLine {
    install_ui::terminal_line!(
        "  {} {}: {}",
        install_ui::red("✗"),
        install_ui::yellow(member_name),
        reason,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prewarm_failure_formats_as_slim_failure_with_reason_detail() {
        let lines = format_prewarm_failure("lint", "download failed");
        let plain: Vec<String> = lines
            .into_iter()
            .map(|line| match line {
                ToolFailureLine::Failed(message) | ToolFailureLine::Detail(message) => {
                    console::strip_ansi_codes(&message).into_owned()
                }
            })
            .collect();

        assert_eq!(
            plain,
            vec!["lint prewarm failed", "  reason download failed"]
        );
    }

    #[test]
    fn member_failure_formats_as_slim_detail_row() {
        assert_eq!(
            console::strip_ansi_codes(&format_member_failure("web", "exit 1")).into_owned(),
            "  ✗ web: exit 1"
        );
    }

    // --- watch detection ---

    #[test]
    fn args_imply_watch_recognizes_long_form() {
        assert!(args_imply_watch(&["--watch".into()]));
        assert!(args_imply_watch(&["--coverage".into(), "--watch".into()]));
    }

    #[test]
    fn args_imply_watch_recognizes_short_form() {
        assert!(args_imply_watch(&["-w".into()]));
    }

    #[test]
    fn args_imply_watch_recognizes_equals_form() {
        assert!(args_imply_watch(&["--watch=true".into()]));
    }

    #[test]
    fn args_imply_watch_rejects_explicit_false_values() {
        for value in ["--watch=false", "-w=false"] {
            assert!(!args_imply_watch(&[value.into()]));
        }
    }

    #[test]
    fn local_runner_args_drop_vitest_run_for_watch() {
        let args = local_runner_args(
            "vitest",
            &["run".into()],
            &["--watch".into(), "; inert".into()],
        );
        assert_eq!(args, vec!["--watch", "; inert"]);
        assert_eq!(
            local_runner_args(
                "vitest",
                &["bench".into(), "--run".into()],
                &["--watch".into()]
            ),
            vec!["bench", "--watch"]
        );
    }

    #[test]
    fn local_runner_args_keep_vitest_run_without_watch() {
        assert_eq!(
            local_runner_args("vitest", &["run".into()], &["--reporter=verbose".into()]),
            vec!["run", "--reporter=verbose"]
        );
        assert_eq!(
            local_runner_args(
                "vitest",
                &["bench".into(), "--run".into()],
                &["--watch=false".into()]
            ),
            vec!["bench", "--run", "--watch=false"]
        );
    }

    #[test]
    fn local_runner_args_do_not_rewrite_other_runners() {
        assert_eq!(
            local_runner_args("jest", &[], &["--watch".into()]),
            vec!["--watch"]
        );
    }

    #[test]
    fn args_imply_watch_ignores_unrelated_args() {
        assert!(!args_imply_watch(&[]));
        assert!(!args_imply_watch(&["--reporter=verbose".into()]));
        assert!(!args_imply_watch(&["src/foo.test.ts".into()]));
        assert!(!args_imply_watch(&["--watchman".into()]));
        assert!(!args_imply_watch(&["-watch".into()]));
    }

    // --- run_tool_binary outcome shape ---

    #[cfg(unix)]
    #[tokio::test]
    async fn run_tool_binary_inherit_returns_exit_code() {
        let outcome = run_tool_binary(
            Path::new("/usr/bin/false"),
            &[],
            Path::new("/tmp"),
            &[],
            StdioMode::Inherit,
            Arc::new(lpm_runner::execution::ExecutionSignals::new().unwrap()),
        )
        .await
        .expect("should not error launching /usr/bin/false");
        assert_eq!(outcome.exit_code, Some(1));
        assert!(!outcome.success());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_tool_binary_capture_collects_stdout() {
        let outcome = run_tool_binary(
            Path::new("/bin/echo"),
            &["hello".to_string()],
            Path::new("/tmp"),
            &[],
            StdioMode::Capture,
            Arc::new(lpm_runner::execution::ExecutionSignals::new().unwrap()),
        )
        .await
        .expect("should run echo");
        assert_eq!(outcome.exit_code, Some(0));
        assert!(outcome.success());
        assert!(outcome.captured.stdout.contains("hello"));
    }

    #[test]
    fn lint_args_need_tsgolint_detects_type_aware_flags_before_separator() {
        assert!(lint_args_need_tsgolint(&["--type-aware".into()]));
        assert!(lint_args_need_tsgolint(&["--type-check".into()]));
        assert!(lint_args_need_tsgolint(&["--type-aware=true".into()]));
        assert!(!lint_args_need_tsgolint(&["--type-aware=false".into()]));
        assert!(!lint_args_need_tsgolint(&[
            "--".into(),
            "--type-aware".into()
        ]));
        assert!(!lint_args_need_tsgolint(&[
            "--type-aware".into(),
            "--help".into()
        ]));
        assert!(!lint_args_need_tsgolint(&["src/".into()]));
    }

    #[test]
    fn fmt_default_targets_current_directory() {
        assert_eq!(build_oxfmt_args(&[], false), vec!["."]);
    }

    #[test]
    fn fmt_check_prepends_check_flag() {
        assert_eq!(build_oxfmt_args(&[], true), vec!["--check", "."]);
    }

    #[test]
    fn fmt_check_respects_existing_check_or_list_different() {
        assert_eq!(
            build_oxfmt_args(&["--list-different".to_string(), "src/".to_string()], true),
            vec!["--list-different", "src/"]
        );
        assert_eq!(
            build_oxfmt_args(&["--".to_string(), "--check".to_string()], true),
            vec!["--check", "--", "--check"]
        );
    }

    #[test]
    fn fmt_with_path_arg_passes_verbatim() {
        assert_eq!(build_oxfmt_args(&["src/".to_string()], false), vec!["src/"]);
    }

    // --- read_tool_version ---

    #[test]
    fn read_tool_version_from_lpm_json() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("lpm.json"),
            r#"{"tools":{"oxlint":"1.55.0","oxfmt":"0.83.0"}}"#,
        )
        .unwrap();
        assert_eq!(
            read_tool_version(dir.path(), "oxlint").unwrap(),
            Some("1.55.0".into())
        );
        assert_eq!(
            read_tool_version(dir.path(), "oxfmt").unwrap(),
            Some("0.83.0".into())
        );
    }

    #[test]
    fn read_tool_version_missing_tool_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("lpm.json"),
            r#"{"tools":{"oxlint":"1.55.0"}}"#,
        )
        .unwrap();
        assert_eq!(read_tool_version(dir.path(), "oxfmt").unwrap(), None);
    }

    #[test]
    fn read_tool_version_no_lpm_json_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read_tool_version(dir.path(), "oxlint").unwrap(), None);
    }

    #[test]
    fn read_tool_version_malformed_json_returns_error() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("lpm.json"), "not valid json{{{").unwrap();
        assert!(read_tool_version(dir.path(), "oxlint").is_err());
    }

    // --- detection ---

    fn write_package_json(dir: &Path, content: &str) {
        std::fs::write(dir.join("package.json"), content).unwrap();
    }

    #[test]
    fn detect_test_runner_vitest_priority() {
        let dir = tempfile::tempdir().unwrap();
        write_package_json(
            dir.path(),
            r#"{"name":"test","devDependencies":{"vitest":"^1.0","jest":"^29.0"}}"#,
        );
        let runner = detect_test_runner(dir.path()).unwrap();
        assert_eq!(runner.label, "vitest");
        assert_eq!(
            runner.invocation,
            RunnerInvocation::LocalBin {
                name: "vitest",
                base_args: vec!["run".into()]
            }
        );
    }

    #[test]
    fn detect_test_runner_jest_when_no_vitest() {
        let dir = tempfile::tempdir().unwrap();
        write_package_json(
            dir.path(),
            r#"{"name":"test","devDependencies":{"jest":"^29.0"}}"#,
        );
        let runner = detect_test_runner(dir.path()).unwrap();
        assert_eq!(runner.label, "jest");
        assert_eq!(
            runner.invocation,
            RunnerInvocation::LocalBin {
                name: "jest",
                base_args: Vec::new()
            }
        );
    }

    #[test]
    fn detect_test_runner_mocha_when_no_vitest_jest() {
        let dir = tempfile::tempdir().unwrap();
        write_package_json(
            dir.path(),
            r#"{"name":"test","devDependencies":{"mocha":"^10.0"}}"#,
        );
        let runner = detect_test_runner(dir.path()).unwrap();
        assert_eq!(runner.label, "mocha");
        assert_eq!(
            runner.invocation,
            RunnerInvocation::LocalBin {
                name: "mocha",
                base_args: Vec::new()
            }
        );
    }

    #[test]
    fn detect_test_runner_scripts_fallback() {
        let dir = tempfile::tempdir().unwrap();
        write_package_json(
            dir.path(),
            r#"{"name":"test","scripts":{"test":"node test.js"}}"#,
        );
        let runner = detect_test_runner(dir.path()).unwrap();
        assert_eq!(runner.label, "scripts.test");
        assert_eq!(
            runner.invocation,
            RunnerInvocation::PackageScript("test".into())
        );
    }

    #[test]
    fn detect_test_runner_deps_not_just_dev_deps() {
        let dir = tempfile::tempdir().unwrap();
        write_package_json(
            dir.path(),
            r#"{"name":"test","dependencies":{"vitest":"^1.0"}}"#,
        );
        assert_eq!(detect_test_runner(dir.path()).unwrap().label, "vitest");
    }

    #[test]
    fn detect_test_runner_no_runner_errors() {
        let dir = tempfile::tempdir().unwrap();
        write_package_json(dir.path(), r#"{"name":"test"}"#);
        let err = detect_test_runner(dir.path()).unwrap_err();
        assert!(err.to_string().contains("no test runner found"));
    }

    #[test]
    fn detect_test_runner_no_package_json() {
        let dir = tempfile::tempdir().unwrap();
        let err = detect_test_runner(dir.path()).unwrap_err();
        assert!(err.to_string().contains("no package.json"));
    }

    // --- bench detection ---

    #[test]
    fn detect_bench_runner_vitest_priority() {
        let dir = tempfile::tempdir().unwrap();
        write_package_json(
            dir.path(),
            r#"{"name":"bench","devDependencies":{"vitest":"^1.0"},"scripts":{"bench":"node bench.js"}}"#,
        );
        let runner = detect_bench_runner(dir.path()).unwrap();
        assert_eq!(runner.label, "vitest");
        assert_eq!(
            runner.invocation,
            RunnerInvocation::LocalBin {
                name: "vitest",
                base_args: vec!["bench".into(), "--run".into()]
            }
        );
    }

    #[test]
    fn detect_bench_runner_scripts_fallback() {
        let dir = tempfile::tempdir().unwrap();
        write_package_json(
            dir.path(),
            r#"{"name":"bench","scripts":{"bench":"node bench.js"}}"#,
        );
        let runner = detect_bench_runner(dir.path()).unwrap();
        assert_eq!(runner.label, "scripts.bench");
        assert_eq!(
            runner.invocation,
            RunnerInvocation::PackageScript("bench".into())
        );
    }

    #[test]
    fn detect_bench_runner_deps_not_just_dev_deps() {
        let dir = tempfile::tempdir().unwrap();
        write_package_json(
            dir.path(),
            r#"{"name":"bench","dependencies":{"vitest":"^1.0"}}"#,
        );
        let runner = detect_bench_runner(dir.path()).unwrap();
        assert_eq!(runner.label, "vitest");
        assert_eq!(
            runner.invocation,
            RunnerInvocation::LocalBin {
                name: "vitest",
                base_args: vec!["bench".into(), "--run".into()]
            }
        );
    }

    #[test]
    fn detect_bench_runner_no_runner_errors() {
        let dir = tempfile::tempdir().unwrap();
        write_package_json(dir.path(), r#"{"name":"bench"}"#);
        let err = detect_bench_runner(dir.path()).unwrap_err();
        assert!(err.to_string().contains("no benchmark runner found"));
    }

    #[test]
    fn detect_bench_runner_no_package_json() {
        let dir = tempfile::tempdir().unwrap();
        let err = detect_bench_runner(dir.path()).unwrap_err();
        assert!(err.to_string().contains("no package.json"));
    }

    // --- CLI parser tests ---

    #[test]
    fn lint_affected_parses() {
        use clap::Parser;
        let cli =
            crate::Cli::try_parse_from(["lpm", "lint", "--affected", "--base", "develop"]).unwrap();
        match cli.command.expect("test parse missing subcommand") {
            crate::Commands::Lint(args) => {
                assert!(!args.all);
                assert!(args.affected);
                assert_eq!(args.base, "develop");
                assert!(args.args.is_empty());
                assert!(args.filter.is_empty());
                assert!(!args.fail_if_no_match);
            }
            _ => panic!("expected Lint command"),
        }
    }

    #[test]
    fn lint_filter_parses_with_grammar() {
        use clap::Parser;
        let cli = crate::Cli::try_parse_from([
            "lpm",
            "lint",
            "--filter",
            "@scope/*",
            "--filter",
            "!web-tests",
            "--fail-if-no-match",
        ])
        .unwrap();
        match cli.command.unwrap() {
            crate::Commands::Lint(args) => {
                assert_eq!(
                    args.filter,
                    vec!["@scope/*".to_string(), "!web-tests".to_string()]
                );
                assert!(args.fail_if_no_match);
            }
            _ => panic!("expected Lint command"),
        }
    }

    #[test]
    fn fmt_filter_and_check_compose() {
        use clap::Parser;
        let cli =
            crate::Cli::try_parse_from(["lpm", "fmt", "--filter", "./apps/*", "--check"]).unwrap();
        match cli.command.unwrap() {
            crate::Commands::Fmt(args) => {
                assert!(args.check);
                assert_eq!(args.filter, vec!["./apps/*".to_string()]);
            }
            _ => panic!("expected Fmt command"),
        }
    }

    #[test]
    fn check_filter_parses() {
        use clap::Parser;
        let cli = crate::Cli::try_parse_from([
            "lpm",
            "check",
            "--filter",
            "{./packages/core}",
            "--fail-if-no-match",
        ])
        .unwrap();
        match cli.command.unwrap() {
            crate::Commands::Check(args) => {
                assert_eq!(args.filter, vec!["{./packages/core}".to_string()]);
                assert!(args.fail_if_no_match);
            }
            _ => panic!("expected Check command"),
        }
    }

    #[test]
    fn lint_all_and_affected_conflict() {
        use clap::Parser;
        let result = crate::Cli::try_parse_from(["lpm", "lint", "--all", "--affected"]);
        assert!(result.is_err(), "--all and --affected should conflict");
    }

    #[test]
    fn lint_all_and_filter_conflict() {
        // --all means "everything"; --filter narrows. Combining them used to
        // silently ignore --all and only honor the filter. Conflict is the
        // explicit fix — users pick one selection mode.
        use clap::Parser;
        let result = crate::Cli::try_parse_from(["lpm", "lint", "--all", "--filter", "foo"]);
        assert!(result.is_err(), "--all and --filter must conflict");
    }

    #[test]
    fn fmt_all_and_filter_conflict() {
        use clap::Parser;
        let result = crate::Cli::try_parse_from(["lpm", "fmt", "--all", "--filter", "foo"]);
        assert!(result.is_err(), "--all and --filter must conflict");
    }

    #[test]
    fn check_all_and_filter_conflict() {
        use clap::Parser;
        let result = crate::Cli::try_parse_from(["lpm", "check", "--all", "--filter", "foo"]);
        assert!(result.is_err(), "--all and --filter must conflict");
    }

    // --- Test/Bench workspace surface ---

    #[test]
    fn test_filter_parses_with_grammar() {
        use clap::Parser;
        let cli = crate::Cli::try_parse_from([
            "lpm",
            "test",
            "--filter",
            "@scope/*",
            "--filter",
            "!web-tests",
            "--fail-if-no-match",
        ])
        .unwrap();
        match cli.command.unwrap() {
            crate::Commands::Test(args) => {
                assert_eq!(
                    args.filter,
                    vec!["@scope/*".to_string(), "!web-tests".to_string()]
                );
                assert!(args.fail_if_no_match);
                assert!(args.args.is_empty());
            }
            _ => panic!("expected Test command"),
        }
    }

    #[test]
    fn test_compat_seam_double_dash_forwards_recognized_flags() {
        // Load-bearing: a user who passes runner-specific flags like --all
        // must be able to keep doing so by adding `--`. The trailing_var_arg
        // capture must claim everything after `--` regardless of name.
        use clap::Parser;
        let cli = crate::Cli::try_parse_from(["lpm", "test", "--", "--all", "--filter", "pattern"])
            .unwrap();
        match cli.command.unwrap() {
            crate::Commands::Test(args) => {
                assert!(!args.all, "--all after `--` must NOT be claimed by clap");
                assert!(
                    args.filter.is_empty(),
                    "--filter after `--` must NOT be claimed by clap"
                );
                assert_eq!(
                    args.args,
                    vec![
                        "--all".to_string(),
                        "--filter".to_string(),
                        "pattern".to_string()
                    ],
                    "all three tokens after `--` must end up in args verbatim"
                );
            }
            _ => panic!("expected Test command"),
        }
    }

    #[test]
    fn bench_compat_seam_double_dash_forwards_recognized_flags() {
        use clap::Parser;
        let cli =
            crate::Cli::try_parse_from(["lpm", "bench", "--", "--all", "--affected"]).unwrap();
        match cli.command.unwrap() {
            crate::Commands::Bench(args) => {
                assert!(!args.all);
                assert!(!args.affected);
                assert_eq!(
                    args.args,
                    vec!["--all".to_string(), "--affected".to_string()]
                );
            }
            _ => panic!("expected Bench command"),
        }
    }

    #[test]
    fn test_all_and_filter_conflict() {
        use clap::Parser;
        let result = crate::Cli::try_parse_from(["lpm", "test", "--all", "--filter", "foo"]);
        assert!(result.is_err(), "--all and --filter must conflict");
    }

    #[test]
    fn test_all_and_affected_conflict() {
        use clap::Parser;
        let result = crate::Cli::try_parse_from(["lpm", "test", "--all", "--affected"]);
        assert!(result.is_err(), "--all and --affected must conflict");
    }

    #[test]
    fn bench_all_and_filter_conflict() {
        use clap::Parser;
        let result = crate::Cli::try_parse_from(["lpm", "bench", "--all", "--filter", "foo"]);
        assert!(result.is_err(), "--all and --filter must conflict");
    }

    #[test]
    fn bench_all_and_affected_conflict() {
        use clap::Parser;
        let result = crate::Cli::try_parse_from(["lpm", "bench", "--all", "--affected"]);
        assert!(result.is_err(), "--all and --affected must conflict");
    }

    #[test]
    fn test_passthrough_args_stay_in_args() {
        // No workspace flag → trailing args still flow through.
        use clap::Parser;
        let cli =
            crate::Cli::try_parse_from(["lpm", "test", "src/foo.test.ts", "--coverage"]).unwrap();
        match cli.command.unwrap() {
            crate::Commands::Test(args) => {
                assert!(!args.all);
                assert_eq!(
                    args.args,
                    vec!["src/foo.test.ts".to_string(), "--coverage".to_string()]
                );
            }
            _ => panic!("expected Test command"),
        }
    }

    // --- prewarm failure → envelope contract ---

    #[test]
    fn prewarm_failure_synthesizes_one_failed_member_per_target() {
        use lpm_task::graph::{GraphNode, WorkspaceGraph};
        use std::collections::{HashMap, HashSet};

        let members = vec![
            GraphNode {
                name: "pkg-a".into(),
                path: PathBuf::from("packages/pkg-a"),
            },
            GraphNode {
                name: "pkg-b".into(),
                path: PathBuf::from("packages/pkg-b"),
            },
            GraphNode {
                name: "pkg-c".into(),
                path: PathBuf::from("packages/pkg-c"),
            },
        ];
        let graph = WorkspaceGraph {
            members,
            edges: vec![vec![], vec![], vec![]],
            reverse_edges: vec![vec![], vec![], vec![]],
            dependency_edges: vec![vec![], vec![], vec![]],
            reverse_dependency_edges: vec![vec![], vec![], vec![]],
            name_to_idx: HashMap::from([
                ("pkg-a".to_string(), 0usize),
                ("pkg-b".to_string(), 1usize),
                ("pkg-c".to_string(), 2usize),
            ]),
        };
        let target_set: HashSet<usize> = HashSet::from([0, 2]);

        let results = synthesize_prewarm_failure_members(
            &graph,
            &target_set,
            &LpmError::Plugin("plugin oxlint not found".into()),
        );

        assert_eq!(results.len(), 2, "one entry per targeted member");
        let names: Vec<&str> = results.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["pkg-a", "pkg-c"], "deterministic order");

        for r in &results {
            assert!(!r.success);
            assert!(
                r.exit_code.is_none(),
                "prewarm failures must surface as exit_code: null, not a fake exit code"
            );
            let err = r.error.as_ref().expect("error must be populated");
            assert!(
                err.contains("plugin prewarm failed") && err.contains("plugin oxlint not found"),
                "error must carry both the wrapper and the original message, got: {err}"
            );
            assert_eq!(r.error_code, Some("plugin"));
        }
    }

    #[test]
    fn prewarm_failure_skips_unselected_members() {
        // Members not in target_set must not appear in the synthesized failure
        // list — the contract is one entry per WHAT WOULD HAVE RUN, not one
        // per workspace member. Filter / affected selections must be honored.
        use lpm_task::graph::{GraphNode, WorkspaceGraph};
        use std::collections::{HashMap, HashSet};

        let members = vec![
            GraphNode {
                name: "pkg-a".into(),
                path: PathBuf::from("packages/pkg-a"),
            },
            GraphNode {
                name: "pkg-b".into(),
                path: PathBuf::from("packages/pkg-b"),
            },
        ];
        let graph = WorkspaceGraph {
            members,
            edges: vec![vec![], vec![]],
            reverse_edges: vec![vec![], vec![]],
            dependency_edges: vec![vec![], vec![]],
            reverse_dependency_edges: vec![vec![], vec![]],
            name_to_idx: HashMap::from([
                ("pkg-a".to_string(), 0usize),
                ("pkg-b".to_string(), 1usize),
            ]),
        };
        let target_set: HashSet<usize> = HashSet::from([0]); // only pkg-a

        let results =
            synthesize_prewarm_failure_members(&graph, &target_set, &LpmError::Plugin("x".into()));
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].name, "pkg-a");
    }

    #[test]
    fn lint_affected_default_base_is_main() {
        use clap::Parser;
        let cli = crate::Cli::try_parse_from(["lpm", "lint", "--affected"]).unwrap();
        match cli.command.unwrap() {
            crate::Commands::Lint(args) => assert_eq!(args.base, "main"),
            _ => panic!("expected Lint command"),
        }
    }

    #[test]
    fn oxfmt_forwarded_check_flags_enable_check_validation_and_suppress_duplicate_flag() {
        let forwarded_check = vec!["--check".to_string(), "src/".to_string()];
        assert!(oxfmt_args_specify_check_mode(&forwarded_check));
        assert_eq!(build_oxfmt_args(&forwarded_check, true), forwarded_check);

        let list_diff = vec!["--list-different".to_string()];
        assert!(oxfmt_args_specify_check_mode(&list_diff));
        assert_eq!(build_oxfmt_args(&list_diff, true), list_diff);

        let after_sep = vec!["--".to_string(), "--check".to_string()];
        assert!(!oxfmt_args_specify_check_mode(&after_sep));

        let conflicting = vec!["--check".to_string(), "--write".to_string()];
        let err = validate_fmt_args(&conflicting, oxfmt_args_specify_check_mode(&conflicting))
            .unwrap_err();
        assert!(err.to_string().contains("--write"));
    }

    #[test]
    fn oxfmt_workspace_invocation_uses_root_prettierignore_and_thread_budget() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let member = root.join("packages").join("app");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(root.join(".prettierignore"), "packages/app/gen/\n").unwrap();
        std::fs::write(member.join(".prettierignore"), "local/\n").unwrap();

        let (cwd, args) = build_oxfmt_workspace_invocation(root, &member, &[], true, Some(2));
        assert_eq!(cwd, root);
        assert_eq!(args[0], "--threads=2");
        assert!(args.contains(&"--check".to_string()));
        assert!(args.contains(&"--ignore-path=.prettierignore".to_string()));
        let rel_member = PathBuf::from("packages").join("app");
        let member_ignore = format!(
            "--ignore-path={}",
            rel_member.join(".prettierignore").display()
        );
        assert!(args.contains(&member_ignore));
        assert_eq!(
            args.last().unwrap(),
            &rel_member.to_string_lossy().into_owned()
        );

        let explicit_threads = vec!["--threads=1".to_string()];
        let (_, args_user_threads) =
            build_oxfmt_workspace_invocation(root, &member, &explicit_threads, false, Some(4));
        assert!(!args_user_threads.contains(&"--threads=4".to_string()));
        assert!(args_user_threads.contains(&"--threads=1".to_string()));
    }

    #[test]
    fn detect_test_runner_never_hijacks_explicit_frameworks_or_scripts_with_bun_or_node() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("bunfig.toml"), "[test]\n").unwrap();
        std::fs::write(
            dir.path().join("lpm.json"),
            r#"{"runtime":{"bun":"1.5.0"}}"#,
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("test")).unwrap();
        std::fs::write(
            dir.path().join("test/a.test.ts"),
            "import { test } from 'node:test';\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"p","devDependencies":{"jest":"^29.0.0","@types/bun":"latest"},"scripts":{"test":"custom"}}"#,
        )
        .unwrap();
        let runner = detect_test_runner(dir.path()).unwrap();
        assert_eq!(runner.label, "jest");

        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"p","devDependencies":{"@types/bun":"latest"},"scripts":{"test":"bun test"}}"#,
        )
        .unwrap();
        let runner = detect_test_runner(dir.path()).unwrap();
        assert_eq!(runner.label, "scripts.test");
    }

    #[test]
    fn detect_test_runner_detects_bun_from_explicit_signals_and_node_test_from_imports() {
        let bun_dir = tempfile::tempdir().unwrap();
        std::fs::write(bun_dir.path().join("package.json"), r#"{"name":"b"}"#).unwrap();
        std::fs::write(bun_dir.path().join("bunfig.toml"), "[test]\n").unwrap();
        let bun_runner = detect_test_runner(bun_dir.path()).unwrap();
        assert_eq!(
            bun_runner.invocation,
            RunnerInvocation::RuntimeBin {
                name: "bun",
                base_args: vec!["test".to_string()],
            }
        );

        let node_dir = tempfile::tempdir().unwrap();
        std::fs::write(node_dir.path().join("package.json"), r#"{"name":"n"}"#).unwrap();
        std::fs::create_dir_all(node_dir.path().join("test")).unwrap();
        std::fs::write(
            node_dir.path().join("test/math.test.mjs"),
            "import test from 'node:test';\n",
        )
        .unwrap();
        let node_runner = detect_test_runner(node_dir.path()).unwrap();
        assert_eq!(
            node_runner.invocation,
            RunnerInvocation::RuntimeBin {
                name: "node",
                base_args: vec!["--test".to_string()],
            }
        );
    }

    #[test]
    fn node_test_detection_matches_only_node_default_globs_and_ignores_comments() {
        let skipped_spec = tempfile::tempdir().unwrap();
        std::fs::write(skipped_spec.path().join("package.json"), r#"{"name":"s"}"#).unwrap();
        std::fs::create_dir_all(skipped_spec.path().join("src")).unwrap();
        std::fs::write(
            skipped_spec.path().join("src/math.spec.mjs"),
            "import test from 'node:test';\n",
        )
        .unwrap();
        assert!(detect_test_runner(skipped_spec.path()).is_err());

        let skipped_tests_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            skipped_tests_dir.path().join("package.json"),
            r#"{"name":"t"}"#,
        )
        .unwrap();
        std::fs::create_dir_all(skipped_tests_dir.path().join("tests")).unwrap();
        std::fs::write(
            skipped_tests_dir.path().join("tests/math.mjs"),
            "import test from 'node:test';\n",
        )
        .unwrap();
        assert!(detect_test_runner(skipped_tests_dir.path()).is_err());

        let hyphen_test = tempfile::tempdir().unwrap();
        std::fs::write(hyphen_test.path().join("package.json"), r#"{"name":"h"}"#).unwrap();
        std::fs::write(
            hyphen_test.path().join("math-test.mjs"),
            "// import { test } from 'bun:test';\n/* require(\"bun:test\") */\nimport test from \"node:test\";\n",
        )
        .unwrap();
        std::fs::write(hyphen_test.path().join("bunfig.toml"), "[install]\n").unwrap();
        let runner = detect_test_runner(hyphen_test.path()).unwrap();
        assert_eq!(runner.label, "node");
    }

    #[test]
    fn node_test_watch_detection_treats_watch_false_and_watch_path_as_watch() {
        let node_runner = DetectedRunner {
            label: "node",
            invocation: RunnerInvocation::RuntimeBin {
                name: "node",
                base_args: vec!["--test".to_string()],
            },
        };
        assert!(runner_implies_watch(
            &node_runner,
            &["--watch=false".into()]
        ));
        assert!(runner_implies_watch(
            &node_runner,
            &["--watch-path=src".into()]
        ));
        assert!(!runner_implies_watch(
            &node_runner,
            &["--".into(), "--watch".into()]
        ));
    }

    #[test]
    fn member_oxlint_type_aware_respects_plugin_nearest_config_extends_and_cli_flag() {
        let dir = tempfile::tempdir().unwrap();
        let member_no_cfg = dir.path().join("packages/a");
        let member_override = dir.path().join("packages/b");
        let member_extends = dir.path().join("packages/c");
        let nested_under_group = dir.path().join("groups/nested/d");
        std::fs::create_dir_all(&member_no_cfg).unwrap();
        std::fs::create_dir_all(&member_override).unwrap();
        std::fs::create_dir_all(&member_extends).unwrap();
        std::fs::create_dir_all(&nested_under_group).unwrap();
        std::fs::write(
            member_override.join(".oxlintrc.json"),
            r#"{"options":{"typeAware":false}}"#,
        )
        .unwrap();
        std::fs::write(
            member_extends.join(".oxlintrc.json"),
            r#"{"extends":["../../.oxlintrc.json"]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("groups/.oxlintrc.json"),
            r#"{"options":{"typeAware":true}}"#,
        )
        .unwrap();

        assert!(should_enable_member_type_aware(
            "oxlint",
            &member_no_cfg,
            dir.path(),
            false,
            true
        ));
        assert!(!should_enable_member_type_aware(
            "oxlint",
            &member_override,
            dir.path(),
            false,
            true
        ));
        assert!(should_enable_member_type_aware(
            "oxlint",
            &member_extends,
            dir.path(),
            false,
            true
        ));
        assert!(should_enable_member_type_aware(
            "oxlint",
            &nested_under_group,
            dir.path(),
            false,
            false
        ));
        assert!(should_enable_member_type_aware(
            "oxlint",
            &member_override,
            dir.path(),
            true,
            false
        ));
        assert!(!should_enable_member_type_aware(
            "oxfmt",
            &member_no_cfg,
            dir.path(),
            true,
            true
        ));
    }

    #[test]
    fn barrier_free_schedule_disables_on_type_aware_lint_and_overlapping_mutating_paths() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_a = dir.path().join("packages/a");
        let pkg_a_sub = pkg_a.join("sub");
        let pkg_b = dir.path().join("packages/b");
        std::fs::create_dir_all(&pkg_a_sub).unwrap();
        std::fs::create_dir_all(&pkg_b).unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*","packages/*/sub"]}"#,
        )
        .unwrap();
        std::fs::write(pkg_a.join("package.json"), r#"{"name":"a"}"#).unwrap();
        std::fs::write(pkg_a_sub.join("package.json"), r#"{"name":"a-sub"}"#).unwrap();
        std::fs::write(pkg_b.join("package.json"), r#"{"name":"b"}"#).unwrap();

        let ws = lpm_workspace::discover_workspace(dir.path())
            .unwrap()
            .unwrap();
        let graph = lpm_task::graph::WorkspaceGraph::from_workspace(&ws);
        let idx_a = graph.members.iter().position(|m| m.name == "a").unwrap();
        let idx_sub = graph
            .members
            .iter()
            .position(|m| m.name == "a-sub")
            .unwrap();
        let idx_b = graph.members.iter().position(|m| m.name == "b").unwrap();

        let disjoint: HashSet<usize> = [idx_a, idx_b].into_iter().collect();
        let overlapping: HashSet<usize> = [idx_a, idx_sub].into_iter().collect();

        assert!(should_use_barrier_free_schedule(
            MemberTool::Fmt,
            &[],
            false,
            &graph,
            &disjoint,
            false,
        ));
        assert!(!should_use_barrier_free_schedule(
            MemberTool::Fmt,
            &[],
            false,
            &graph,
            &overlapping,
            false,
        ));
        assert!(should_use_barrier_free_schedule(
            MemberTool::Fmt,
            &[],
            true,
            &graph,
            &overlapping,
            false,
        ));
        assert!(should_use_barrier_free_schedule(
            MemberTool::Lint,
            &[],
            false,
            &graph,
            &overlapping,
            false,
        ));
        assert!(!should_use_barrier_free_schedule(
            MemberTool::Lint,
            &["--fix".into()],
            false,
            &graph,
            &overlapping,
            false,
        ));
        assert!(!should_use_barrier_free_schedule(
            MemberTool::Lint,
            &["--fix".into(), "/tmp/shared.ts".into()],
            false,
            &graph,
            &disjoint,
            false,
        ));
        assert!(!should_use_barrier_free_schedule(
            MemberTool::Lint,
            &[],
            false,
            &graph,
            &disjoint,
            true,
        ));
    }

    #[test]
    fn fmt_refuses_to_rewrite_when_prettier_config_present() {
        for filename in [
            ".prettierrc",
            ".prettierrc.json",
            ".prettierrc.json5",
            ".prettierrc.yml",
            ".prettierrc.yaml",
            ".prettierrc.js",
            ".prettierrc.cjs",
            ".prettierrc.mjs",
            ".prettierrc.toml",
            "prettier.config.js",
            "prettier.config.cjs",
            "prettier.config.mjs",
        ] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join(filename), "semi: false\n").unwrap();
            std::fs::write(dir.path().join("index.js"), "const a = 'x'\n").unwrap();

            let err = try_fmt_sync(dir.path(), &[], false, false, true)
                .expect_err(&format!("lpm fmt must refuse when {filename} is present"));
            assert_eq!(err.error_code(), "fmt_prettier_config_conflict");
            let json = crate::cli::json_error_value(&err);
            assert_eq!(json["error_code"], "fmt_prettier_config_conflict");
            assert_eq!(json["prettier_config"], filename);
            assert!(err.to_string().contains(".oxfmtrc.json"));
            assert!(err.to_string().contains("--use-oxfmt-defaults"));

            let check_err = try_fmt_sync(dir.path(), &[], true, false, true).expect_err(&format!(
                "lpm fmt --check must refuse when {filename} is present"
            ));
            assert_eq!(check_err.error_code(), "fmt_prettier_config_conflict");
        }

        let pkg_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            pkg_dir.path().join("package.json"),
            r#"{"name":"app","prettier":{"semi":false}}"#,
        )
        .unwrap();
        let pkg_err = try_fmt_sync(pkg_dir.path(), &[], false, false, true)
            .expect_err("lpm fmt must refuse when package.json has a prettier field");
        assert_eq!(pkg_err.error_code(), "fmt_prettier_config_conflict");
        assert_eq!(
            crate::cli::json_error_value(&pkg_err)["prettier_config"],
            "package.json#prettier"
        );
    }

    #[test]
    fn fmt_allows_formatting_when_oxfmt_config_or_explicit_override_present() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".prettierrc"), r#"{"semi":false}"#).unwrap();

        assert!(check_prettier_config_conflict(dir.path(), &[], true).is_ok());
        assert!(
            check_prettier_config_conflict(dir.path(), &["--config=.oxfmtrc.json".into()], false)
                .is_ok()
        );
        assert!(
            check_prettier_config_conflict(dir.path(), &["-c".into(), "fmt.json".into()], false)
                .is_ok()
        );

        let (stripped, saw_flag) = strip_use_oxfmt_defaults_arg(&[
            "src/".into(),
            "--use-oxfmt-defaults".into(),
            "--".into(),
            "--use-oxfmt-defaults".into(),
        ]);
        assert!(saw_flag);
        assert_eq!(stripped, vec!["src/", "--", "--use-oxfmt-defaults"]);

        std::fs::write(dir.path().join(".oxfmtrc.json"), "{}").unwrap();
        assert!(check_prettier_config_conflict(dir.path(), &[], false).is_ok());
    }

    #[test]
    fn biome_warning_still_emits_when_only_prettierrc_is_present() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("biome.json"), "{}").unwrap();
        std::fs::write(dir.path().join(".prettierrc"), "{}").unwrap();
        assert!(
            should_warn_legacy_biome_config(dir.path()),
            ".prettierrc must not be treated as an Oxfmt config"
        );

        std::fs::write(dir.path().join(".oxfmtrc.json"), "{}").unwrap();
        assert!(!should_warn_legacy_biome_config(dir.path()));
    }

    #[test]
    fn fmt_prettier_guard_walks_ancestors_path_args_bare_oxfmtrc_and_help() {
        // 1. Subfolder/member with root `.prettierrc` refuses.
        let ws = tempfile::tempdir().unwrap();
        std::fs::write(
            ws.path().join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(ws.path().join(".prettierrc"), r#"{"semi":false}"#).unwrap();
        let member = ws.path().join("packages/web");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(member.join("package.json"), r#"{"name":"web"}"#).unwrap();
        let member_err = check_prettier_config_conflict(&member, &[], false)
            .expect_err("member under root .prettierrc must refuse");
        assert_eq!(member_err.error_code(), "fmt_prettier_config_conflict");

        // 2. Bare `.oxfmtrc` (not `.oxfmtrc.json` / `.oxfmtrc.jsonc`) does NOT bypass guard.
        std::fs::write(ws.path().join(".oxfmtrc"), "{}").unwrap();
        assert_eq!(
            check_prettier_config_conflict(ws.path(), &[], false)
                .expect_err("bare .oxfmtrc must not bypass Prettier guard")
                .error_code(),
            "fmt_prettier_config_conflict"
        );
        std::fs::remove_file(ws.path().join(".oxfmtrc")).unwrap();

        // 3. `lpm fmt -- --help` (clap strips the first `--`) and `--version` pass through,
        // while `lpm fmt -- sub -- --help` does NOT bypass the Prettier guard.
        assert!(check_prettier_config_conflict(ws.path(), &["--help".into()], false).is_ok());
        assert!(check_prettier_config_conflict(ws.path(), &["--version".into()], false).is_ok());
        assert_eq!(
            check_prettier_config_conflict(
                ws.path(),
                &["sub".into(), "--".into(), "--help".into()],
                false,
            )
            .expect_err("`--help` after `--` must not bypass Prettier guard")
            .error_code(),
            "fmt_prettier_config_conflict"
        );

        // 4. Root with member `.prettierrc` via path argument or glob prefix refuses.
        let root_with_member_prettier = tempfile::tempdir().unwrap();
        std::fs::write(
            root_with_member_prettier.path().join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        let sub = root_with_member_prettier.path().join("packages/app");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join(".prettierrc"), r#"{"semi":false}"#).unwrap();
        std::fs::write(sub.join("index.js"), "const a = 'x'\n").unwrap();
        let path_arg_err = check_prettier_config_conflict(
            root_with_member_prettier.path(),
            &["packages/app/index.js".into()],
            false,
        )
        .expect_err("explicit path inside member with .prettierrc must refuse");
        assert_eq!(path_arg_err.error_code(), "fmt_prettier_config_conflict");

        let glob_arg_err = check_prettier_config_conflict(
            root_with_member_prettier.path(),
            &["packages/app/**/*.js".into()],
            false,
        )
        .expect_err("glob prefix inside member with .prettierrc must refuse");
        assert_eq!(glob_arg_err.error_code(), "fmt_prettier_config_conflict");

        // 5. Relative `..` path pointing into a sibling package with `.prettierrc` refuses.
        let sibling_a = root_with_member_prettier.path().join("packages/clean");
        std::fs::create_dir_all(&sibling_a).unwrap();
        std::fs::write(sibling_a.join("package.json"), r#"{"name":"clean"}"#).unwrap();
        let rel_err =
            check_prettier_config_conflict(&sibling_a, &["../app/index.js".into()], false)
                .expect_err("relative `..` path targeting sibling with .prettierrc must refuse");
        assert_eq!(rel_err.error_code(), "fmt_prettier_config_conflict");

        // 5b. Existing literal path containing bracket segments (`[id]/page.js`) checks
        //     its own directory BEFORE glob detection.
        let dynamic_route = tempfile::tempdir().unwrap();
        std::fs::write(
            dynamic_route.path().join("package.json"),
            r#"{"name":"next-app","version":"1.0.0"}"#,
        )
        .unwrap();
        let bracket_dir = dynamic_route.path().join("app/[id]");
        std::fs::create_dir_all(&bracket_dir).unwrap();
        std::fs::write(bracket_dir.join(".prettierrc"), r#"{"semi":false}"#).unwrap();
        std::fs::write(bracket_dir.join("page.js"), "export default 1\n").unwrap();
        let bracket_err = check_prettier_config_conflict(
            dynamic_route.path(),
            &["app/[id]/page.js".into()],
            false,
        )
        .expect_err("existing literal `[id]/page.js` must inspect app/[id]/.prettierrc");
        assert_eq!(bracket_err.error_code(), "fmt_prettier_config_conflict");

        // 5c. Symlinked path (`link/../page.js`) canonicalizes before `..` normalization
        //     so it checks the symlink target's parent `.prettierrc`.
        #[cfg(unix)]
        {
            let sym_root = tempfile::tempdir().unwrap();
            std::fs::write(
                sym_root.path().join("package.json"),
                r#"{"name":"sym-root","version":"1.0.0"}"#,
            )
            .unwrap();
            let real_dir = sym_root.path().join("real/sub/nested");
            std::fs::create_dir_all(&real_dir).unwrap();
            std::fs::write(
                sym_root.path().join("real/sub/.prettierrc"),
                r#"{"semi":false}"#,
            )
            .unwrap();
            std::fs::write(
                sym_root.path().join("real/sub/page.js"),
                "export default 1\n",
            )
            .unwrap();
            std::os::unix::fs::symlink(&real_dir, sym_root.path().join("link")).unwrap();
            let sym_err =
                check_prettier_config_conflict(sym_root.path(), &["link/../page.js".into()], false)
                    .expect_err("symlinked `link/../page.js` must inspect real/sub/.prettierrc");
            assert_eq!(sym_err.error_code(), "fmt_prettier_config_conflict");

            // 5d. Symlinked file (`src/sym.js -> ../shared/real.js`) must still check
            //     the symlink's own parent directory (`src/.prettierrc`).
            let sym_file_root = tempfile::tempdir().unwrap();
            std::fs::write(
                sym_file_root.path().join("package.json"),
                r#"{"name":"sym-file-root","version":"1.0.0"}"#,
            )
            .unwrap();
            let shared_dir = sym_file_root.path().join("shared");
            let src_dir = sym_file_root.path().join("src");
            std::fs::create_dir_all(&shared_dir).unwrap();
            std::fs::create_dir_all(&src_dir).unwrap();
            std::fs::write(shared_dir.join("real.js"), "export const x = 1\n").unwrap();
            std::fs::write(src_dir.join(".prettierrc"), r#"{"semi":false}"#).unwrap();
            std::os::unix::fs::symlink(shared_dir.join("real.js"), src_dir.join("sym.js")).unwrap();
            let sym_file_err =
                check_prettier_config_conflict(sym_file_root.path(), &["src/sym.js".into()], false)
                    .expect_err("symlinked file `src/sym.js` must inspect src/.prettierrc");
            assert_eq!(sym_file_err.error_code(), "fmt_prettier_config_conflict");
        }

        // 6. Root `.oxfmtrc.json` overrides member `package.json#prettier`.
        let root_oxfmt = tempfile::tempdir().unwrap();
        std::fs::write(
            root_oxfmt.path().join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(root_oxfmt.path().join(".oxfmtrc.json"), "{}").unwrap();
        let m = root_oxfmt.path().join("packages/ui");
        std::fs::create_dir_all(&m).unwrap();
        std::fs::write(
            m.join("package.json"),
            r#"{"name":"ui","prettier":{"semi":false}}"#,
        )
        .unwrap();
        assert!(
            check_prettier_config_conflict(&m, &[], false).is_ok(),
            "root .oxfmtrc.json must allow formatting member with legacy package.json#prettier"
        );
        assert!(
            check_prettier_config_conflict(root_oxfmt.path(), &["packages/ui".into()], false)
                .is_ok(),
            "root .oxfmtrc.json must allow formatting member path argument"
        );
    }

    #[tokio::test]
    async fn fmt_for_doctor_refuses_when_prettier_config_present() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".prettierrc"), r#"{"semi":false}"#).unwrap();
        std::fs::write(dir.path().join("index.js"), "const a = 'x'\n").unwrap();

        let err = fmt_for_doctor(dir.path())
            .await
            .expect_err("fmt_for_doctor must refuse Prettier project");
        assert_eq!(err.error_code(), "fmt_prettier_config_conflict");
        assert_eq!(
            std::fs::read_to_string(dir.path().join("index.js")).unwrap(),
            "const a = 'x'\n"
        );
    }
}
