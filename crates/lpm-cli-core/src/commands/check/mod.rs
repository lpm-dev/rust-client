mod arguments;
mod grouped;

use self::arguments::Arguments;
use super::tool_execution::{
    PreparationFailure, StdioMode, ToolOutcome, emit_envelope, finish_single_tool, member_result,
    selected_schedule_state,
};
use super::tool_runtime::InstalledRuntimes;
use crate::{CheckEngine, install_ui};
use futures::stream::{FuturesUnordered, StreamExt};
use lpm_common::LpmError;
use lpm_runner::execution::ExecutionSignals;
use lpm_runner::lpm_json::CheckEngineConfig;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

struct Prepared {
    entry: PathBuf,
    path: Option<String>,
    arguments: Arguments,
}

fn preflight(cwd: &Path, args: &[String]) -> Result<(), LpmError> {
    if args.is_empty()
        && !cwd
            .ancestors()
            .any(|dir| dir.join("tsconfig.json").is_file())
    {
        return Err(LpmError::NotFound(format!(
            "no tsconfig.json found in {} or its ancestors. Add one or pass `-p <path>`",
            cwd.display()
        )));
    }
    Ok(())
}

fn prepare_tsc(
    cwd: &Path,
    boundary: &Path,
    runtimes: &InstalledRuntimes,
    arguments: Arguments,
) -> Result<Prepared, LpmError> {
    let status = crate::tsc_status::TscStatus::probe_bounded_for_check(cwd, boundary);
    let entry = status.local_bin.or(status.system_bin).ok_or_else(|| {
        LpmError::NotFound(if status.in_deps {
            "typescript declared in package.json but not installed. Run: lpm install".into()
        } else {
            "typescript not installed. Run: lpm install -D typescript".into()
        })
    })?;
    let path = runtimes.path_for(cwd)?;
    if super::tool_runtime::executable_requires_node_runtime(&entry) {
        super::tool_runtime::ensure_node_available_on_path(&path, None, "lpm check (tsc)")?;
    }
    Ok(Prepared {
        entry,
        path: Some(path),
        arguments,
    })
}

fn build_check_command(cwd: &Path, task: &Prepared) -> Command {
    let mut command = Command::new(&task.entry);
    command.args(&task.arguments.values).current_dir(cwd);
    if let Some(path) = &task.path {
        command.env("PATH", path);
    }
    command
}

async fn run(
    cwd: &Path,
    task: &Prepared,
    stdio: StdioMode,
    signals: Arc<ExecutionSignals>,
) -> ToolOutcome {
    let command = build_check_command(cwd, task);
    super::tool_execution::run(command, stdio, signals).await
}

fn is_tsc_build_no_emit_unsupported(outcome: &ToolOutcome) -> bool {
    let check_text = |text: &str| {
        (text.contains("TS5072") && text.contains("noEmit"))
            || text.contains("Option 'noEmit' cannot be specified with option 'build'")
            || (text.contains("noEmit") && text.contains("cannot be specified with option 'build'"))
    };
    check_text(&outcome.captured.stdout) || check_text(&outcome.captured.stderr)
}

fn replay_captured_stdio(outcome: &ToolOutcome) {
    use std::io::Write as _;
    if !outcome.captured.stdout.is_empty() {
        let _ = std::io::stdout().write_all(outcome.captured.stdout.as_bytes());
    }
    if !outcome.captured.stderr.is_empty() {
        let _ = std::io::stderr().write_all(outcome.captured.stderr.as_bytes());
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_check(
    cwd: &Path,
    outcome: ToolOutcome,
    elapsed: std::time::Duration,
    signals: &ExecutionSignals,
    json_output: bool,
    auto_build: bool,
    info_only: bool,
    replayed_capture: bool,
) -> Result<(), LpmError> {
    if auto_build && outcome.exit_code != Some(0) && is_tsc_build_no_emit_unsupported(&outcome) {
        return Err(LpmError::Config(
            "TypeScript < 5.6 does not support `--build --noEmit` for project-references tsconfigs; upgrade TypeScript to >= 5.6 or run `lpm check --engine tsgo`"
                .to_string(),
        ));
    }
    if json_output {
        return finish_single_tool(cwd, outcome, elapsed, signals);
    }
    if replayed_capture {
        replay_captured_stdio(&outcome);
    }
    signals.check()?;
    if let Some(code) = outcome.exit_code
        && code != 0
    {
        super::tools_ui::failed("typecheck", code);
    }
    outcome.into_result()?;
    if !info_only {
        super::tools_ui::done_typecheck(elapsed);
    }
    Ok(())
}

fn ensure_real_subdir(
    parent: &cap_std::fs::Dir,
    name: &str,
    display: &Path,
) -> Result<cap_std::fs::Dir, LpmError> {
    use cap_fs_ext::DirExt as _;

    let refuse = |error: std::io::Error| {
        LpmError::Io(std::io::Error::new(
            error.kind(),
            format!(
                "refusing non-directory or linked check cache path at {}: {error}",
                display.display()
            ),
        ))
    };
    let dir = match parent.open_dir_nofollow(name) {
        Ok(dir) => dir,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match parent.create_dir(name) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(LpmError::Io(error)),
            }
            parent.open_dir_nofollow(name).map_err(refuse)?
        }
        Err(error) => return Err(refuse(error)),
    };
    let meta = dir.dir_metadata().map_err(refuse)?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(LpmError::Io(std::io::Error::other(format!(
            "refusing non-directory or linked check cache path at {}",
            display.display()
        ))));
    }
    if let Ok(std_meta) = std::fs::symlink_metadata(display)
        && (lpm_common::symlink::is_symlink_or_junction(&std_meta) || !std_meta.is_dir())
    {
        return Err(LpmError::Io(std::io::Error::other(format!(
            "refusing linked check cache directory at {}",
            display.display()
        ))));
    }
    Ok(dir)
}

fn ensure_managed_check_cache_dir(arguments: &Arguments) -> Result<(), LpmError> {
    let Some(cache) = &arguments.managed_cache else {
        return Ok(());
    };
    let root_dir =
        cap_std::fs::Dir::open_ambient_dir(&cache.project_root, cap_std::ambient_authority())
            .map_err(LpmError::Io)?;
    let state_dir = lpm_common::ensure_project_state_dir_in(&root_dir, &cache.project_root)?;
    let state_path = lpm_common::project_state_dir(&cache.project_root);
    let cache_path = state_path.join("cache");
    let cache_dir = ensure_real_subdir(&state_dir, "cache", &cache_path)?;
    let check_path = cache_path.join("check");
    let check_dir = ensure_real_subdir(&cache_dir, "check", &check_path)?;

    match check_dir.symlink_metadata(&cache.file_name) {
        Ok(meta) => {
            let leaf_path = check_path.join(&cache.file_name);
            let std_linked = std::fs::symlink_metadata(&leaf_path)
                .is_ok_and(|m| lpm_common::symlink::is_symlink_or_junction(&m));
            if meta.file_type().is_symlink() || !meta.is_file() || std_linked {
                return Err(LpmError::Io(std::io::Error::other(format!(
                    "refusing non-regular or linked check cache file at {}",
                    leaf_path.display()
                ))));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(LpmError::Io(error)),
    }
    Ok(())
}

fn read_configured_check_engine(dir: &Path) -> Result<Option<CheckEngine>, LpmError> {
    if !dir.join("lpm.json").exists() {
        return Ok(None);
    }
    let Some(config) =
        lpm_runner::lpm_json::read_lpm_json_preserving_typed_errors(dir, LpmError::Config)?
    else {
        return Ok(None);
    };
    Ok(config
        .check
        .and_then(|check| check.engine)
        .map(|engine| match engine {
            CheckEngineConfig::Tsc => CheckEngine::Tsc,
            CheckEngineConfig::Tsgo => CheckEngine::Tsgo,
        }))
}

fn effective_configured_check_engine(
    dir: &Path,
    boundary: &Path,
) -> Result<Option<CheckEngine>, LpmError> {
    let mut dirs = vec![dir.to_path_buf()];
    if let Some(project_root) = lpm_workspace::find_project_root(dir)
        && !dirs.iter().any(|existing| existing == &project_root)
    {
        dirs.push(project_root);
    }
    if !dirs.iter().any(|existing| existing == boundary) {
        dirs.push(boundary.to_path_buf());
    }
    for candidate in dirs {
        if let Some(engine) = read_configured_check_engine(&candidate)? {
            return Ok(Some(engine));
        }
    }
    Ok(None)
}

fn typescript_spec_requires_v7_or_newer(spec: &str) -> bool {
    let trimmed = spec.trim();
    let range_str = trimmed.strip_prefix("npm:typescript@").unwrap_or(trimmed);
    lpm_semver::CompactRange::parse(range_str)
        .ok()
        .and_then(|range| range.min_version())
        .is_some_and(|min| min.major() >= 7)
}

fn detect_typescript_v7_in_manifests(dir: &Path, boundary: &Path) -> bool {
    let stop = boundary
        .canonicalize()
        .unwrap_or_else(|_| boundary.to_path_buf());
    let start = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    let within_stop = start.starts_with(&stop);
    let mut peer_spec: Option<String> = None;
    for ancestor in start.ancestors() {
        let pkg_path = ancestor.join("package.json");
        if pkg_path.is_file()
            && let Ok(parsed) = lpm_workspace::read_package_json(&pkg_path)
        {
            for section in [
                &parsed.dev_dependencies,
                &parsed.dependencies,
                &parsed.optional_dependencies,
            ] {
                if let Some(spec) = section.get("typescript") {
                    return typescript_spec_requires_v7_or_newer(spec);
                }
            }
            if peer_spec.is_none()
                && let Some(spec) = parsed.peer_dependencies.get("typescript")
            {
                peer_spec = Some(spec.clone());
            }
        }
        if !within_stop || ancestor == stop {
            break;
        }
    }
    peer_spec
        .as_deref()
        .is_some_and(typescript_spec_requires_v7_or_newer)
}

fn installed_local_typescript_version(dir: &Path, boundary: &Path) -> Option<String> {
    let stop = boundary
        .canonicalize()
        .unwrap_or_else(|_| boundary.to_path_buf());
    let start = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    let within_stop = start.starts_with(&stop);
    for ancestor in start.ancestors() {
        let ts_pkg = ancestor
            .join("node_modules")
            .join("typescript")
            .join("package.json");
        if ts_pkg.is_file()
            && let Ok(parsed) = lpm_workspace::read_package_json(&ts_pkg)
            && let Some(version) = parsed.version
            && !version.is_empty()
        {
            return Some(version);
        }
        if !within_stop || ancestor == stop {
            break;
        }
    }
    None
}

fn should_auto_select_tsgo(dir: &Path, boundary: &Path) -> bool {
    if !detect_typescript_v7_in_manifests(dir, boundary) {
        return false;
    }
    // If the project already has a local `node_modules/.bin/tsc`, keep local `tsc`
    // whenever its installed TypeScript version differs from LPM's managed `tsgo`
    // so we never silently check a project with the wrong TypeScript version.
    if lpm_runner::script::resolve_local_bin_path_bounded(dir, boundary, "tsc").is_ok()
        && let Some(installed) = installed_local_typescript_version(dir, boundary)
    {
        let managed = lpm_plugin::resolve_engine_version_for_current_platform("tsgo", None).ok();
        if managed.as_deref() != Some(installed.as_str()) {
            return false;
        }
    }
    true
}

fn resolve_check_engine(
    dir: &Path,
    boundary: &Path,
    cli_engine: Option<CheckEngine>,
    root_configured: Option<CheckEngine>,
) -> Result<CheckEngine, LpmError> {
    if let Some(engine) = cli_engine {
        return Ok(engine);
    }
    if let Some(engine) = read_configured_check_engine(dir)? {
        return Ok(engine);
    }
    if let Some(engine) = root_configured {
        return Ok(engine);
    }
    if should_auto_select_tsgo(dir, boundary) {
        return Ok(CheckEngine::Tsgo);
    }
    Ok(CheckEngine::Tsc)
}

fn resolve_single_check_engine(
    cwd: &Path,
    boundary: &Path,
    cli_engine: Option<CheckEngine>,
) -> Result<CheckEngine, LpmError> {
    if let Some(engine) = cli_engine {
        return Ok(engine);
    }
    if let Some(engine) = effective_configured_check_engine(cwd, boundary)? {
        return Ok(engine);
    }
    if should_auto_select_tsgo(cwd, boundary) {
        return Ok(CheckEngine::Tsgo);
    }
    Ok(CheckEngine::Tsc)
}

/// Synchronous fast path for single-package `lpm check`. Runs directly on the
/// main thread for `tsc` and for cached `tsgo` hits; returns `Ok(None)` only
/// when `tsgo` must be downloaded asynchronously.
pub fn try_check_sync(
    cwd: &Path,
    args: &[String],
    cli_engine: Option<CheckEngine>,
    json_output: bool,
) -> Result<Option<()>, LpmError> {
    crate::workspace_focus::check_project_dir_within_focus(cwd)?;
    preflight(cwd, args)?;
    let boundary = super::tool_runtime::boundary(cwd)?;
    let engine = resolve_single_check_engine(cwd, &boundary, cli_engine)?;
    let arguments = Arguments::prepare(cwd, args, engine)?;
    validate_watch(arguments.watch, 1, json_output)?;
    let task = match engine {
        CheckEngine::Tsc => prepare_tsc(
            cwd,
            &boundary,
            &InstalledRuntimes::new(&boundary)?,
            arguments,
        )?,
        CheckEngine::Tsgo => {
            let pin = super::tools::effective_tool_version(cwd, "tsgo")?;
            let Some((_, entry)) = lpm_plugin::try_cached_engine_sync("tsgo", pin.as_deref())?
            else {
                return Ok(None);
            };
            Prepared {
                entry,
                path: None,
                arguments,
            }
        }
    };
    ensure_managed_check_cache_dir(&task.arguments)?;
    if !json_output {
        super::tools_ui::using_check_engine(match engine {
            CheckEngine::Tsc => "tsc",
            CheckEngine::Tsgo => "tsgo",
        });
    }
    let signals = ExecutionSignals::new()?;
    let start = std::time::Instant::now();
    let capture_for_build = !json_output
        && task.arguments.auto_build
        && !task.arguments.watch
        && matches!(engine, CheckEngine::Tsc);
    let stdio = if json_output || capture_for_build {
        StdioMode::Capture
    } else {
        StdioMode::Inherit
    };
    let command = build_check_command(cwd, &task);
    let outcome = super::tool_execution::run_sync(command, stdio, &signals);
    finish_check(
        cwd,
        outcome,
        start.elapsed(),
        &signals,
        json_output,
        task.arguments.auto_build,
        task.arguments.info_only,
        capture_for_build,
    )?;
    Ok(Some(()))
}

pub async fn check(
    cwd: &Path,
    args: &[String],
    cli_engine: Option<CheckEngine>,
    json_output: bool,
) -> Result<(), LpmError> {
    crate::workspace_focus::check_project_dir_within_focus(cwd)?;
    preflight(cwd, args)?;
    let boundary = super::tool_runtime::boundary(cwd)?;
    let engine = resolve_single_check_engine(cwd, &boundary, cli_engine)?;
    let arguments = Arguments::prepare(cwd, args, engine)?;
    validate_watch(arguments.watch, 1, json_output)?;
    let task = match engine {
        CheckEngine::Tsc => prepare_tsc(
            cwd,
            &boundary,
            &InstalledRuntimes::new(&boundary)?,
            arguments,
        )?,
        CheckEngine::Tsgo => {
            let pin = super::tools::effective_tool_version(cwd, "tsgo")?;
            Prepared {
                entry: lpm_plugin::ensure_engine("tsgo", pin.as_deref(), json_output).await?,
                path: None,
                arguments,
            }
        }
    };
    ensure_managed_check_cache_dir(&task.arguments)?;
    if !json_output {
        super::tools_ui::using_check_engine(match engine {
            CheckEngine::Tsc => "tsc",
            CheckEngine::Tsgo => "tsgo",
        });
    }
    let signals = Arc::new(ExecutionSignals::new()?);
    let start = std::time::Instant::now();
    let capture_for_build = !json_output
        && task.arguments.auto_build
        && !task.arguments.watch
        && matches!(engine, CheckEngine::Tsc);
    let stdio = if json_output || capture_for_build {
        StdioMode::Capture
    } else {
        StdioMode::Inherit
    };
    let outcome = run(cwd, &task, stdio, Arc::clone(&signals)).await;
    finish_check(
        cwd,
        outcome,
        start.elapsed(),
        &signals,
        json_output,
        task.arguments.auto_build,
        task.arguments.info_only,
        capture_for_build,
    )
}

fn validate_watch(watch: bool, selected: usize, json: bool) -> Result<(), LpmError> {
    if watch && json {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::ArgumentConflict,
            message: "--watch cannot be combined with --json for lpm check".into(),
        });
    }
    if watch && selected != 1 {
        return Err(LpmError::Workspace(format!(
            "check watch mode requires exactly one selected workspace member (selected {selected})"
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn workspace(
    cwd: &Path,
    args: &[String],
    cli_engine: Option<CheckEngine>,
    grouped: bool,
    filters: &[String],
    filter_prod: &[String],
    changed_files_ignore_pattern: &[String],
    test_pattern: &[String],
    affected_base: Option<&str>,
    fail_if_no_match: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    let workspace = lpm_workspace::discover_workspace(cwd)
        .map_err(|error| LpmError::Workspace(error.to_string()))?
        .ok_or_else(|| {
            LpmError::Workspace(
                "no workspace found. --all/--filter/--affected require a monorepo".into(),
            )
        })?;
    let graph = lpm_task::graph::WorkspaceGraph::from_workspace(&workspace);
    let targets = crate::workspace_select::select_workspace_target_set(
        &graph,
        &workspace.root,
        filters,
        filter_prod,
        changed_files_ignore_pattern,
        test_pattern,
        affected_base.is_some(),
        affected_base.unwrap_or("main"),
    )?;
    let focus = crate::workspace_focus::resolve_workspace_focus(&workspace, &graph)?;
    let seeds = affected_base
        .is_some()
        .then(|| crate::workspace_focus::minimal_affected_seeds(&graph, &targets));
    crate::workspace_focus::check_targets_within_focus(
        &workspace,
        &graph,
        &focus,
        &targets,
        seeds.as_ref(),
        filters.is_empty() && filter_prod.is_empty() && affected_base.is_none(),
    )?;
    let root_configured = if cli_engine.is_some() {
        None
    } else {
        read_configured_check_engine(&workspace.root)?
    };
    if targets.is_empty() {
        let fallback_engine =
            resolve_check_engine(cwd, &workspace.root, cli_engine, root_configured)?;
        let arguments = Arguments::prepare(cwd, args, fallback_engine)?;
        validate_watch(arguments.watch, 0, json_output)?;
        if fail_if_no_match {
            return Err(LpmError::Workspace(
                "no workspace packages matched the filter (--fail-if-no-match)".into(),
            ));
        }
        if json_output {
            emit_envelope(
                &[],
                0,
                0,
                0,
                std::time::Duration::ZERO,
                &ExecutionSignals::new()?,
            )?;
        } else {
            install_ui::warn("No packages matched");
            if let Some(hint) = super::filter::format_no_match_hint_for_sets_with_root(
                filters,
                filter_prod,
                workspace.root_package.name.as_deref(),
            ) {
                eprintln!("\n{hint}\n");
            }
        }
        return Ok(());
    }
    let (mut unmet, mut ready) = selected_schedule_state(&graph, &targets)?;
    let root_tsgo_pin = super::tools::read_tool_version(&workspace.root, "tsgo")?;
    struct MemberCheckPlan {
        engine: CheckEngine,
        tsgo_pin: Option<String>,
        arguments: Arguments,
    }
    let mut member_plans: Vec<Result<MemberCheckPlan, PreparationFailure>> =
        Vec::with_capacity(graph.len());
    let mut any_valid_tsc = false;
    let mut tsgo_pins_needed: Vec<Option<String>> = Vec::new();
    for (index, member) in graph.members.iter().enumerate() {
        if !targets.contains(&index) {
            member_plans.push(Err(PreparationFailure::from(LpmError::Internal(
                "member not selected".into(),
            ))));
            continue;
        }
        let member_engine = match resolve_check_engine(
            &member.path,
            &workspace.root,
            cli_engine,
            root_configured,
        ) {
            Ok(engine) => engine,
            Err(error) => {
                member_plans.push(Err(PreparationFailure::from(error)));
                continue;
            }
        };
        let value = Arguments::prepare(&member.path, args, member_engine);
        if let Ok(value) = &value {
            validate_watch(value.watch, targets.len(), json_output)?;
        }
        match value {
            Ok(prepared_args) => {
                let pin = if matches!(member_engine, CheckEngine::Tsgo) {
                    match super::tools::read_tool_version(&member.path, "tsgo") {
                        Ok(member_pin) => {
                            let resolved = member_pin.or_else(|| root_tsgo_pin.clone());
                            if !tsgo_pins_needed.contains(&resolved) {
                                tsgo_pins_needed.push(resolved.clone());
                            }
                            resolved
                        }
                        Err(error) => {
                            member_plans.push(Err(PreparationFailure::from(error)));
                            continue;
                        }
                    }
                } else {
                    any_valid_tsc = true;
                    None
                };
                member_plans.push(Ok(MemberCheckPlan {
                    engine: member_engine,
                    tsgo_pin: pin,
                    arguments: prepared_args,
                }));
            }
            Err(error) => member_plans.push(Err(PreparationFailure::from(error))),
        }
    }
    let mut tsgo_entries: HashMap<Option<String>, Result<PathBuf, PreparationFailure>> =
        HashMap::with_capacity(tsgo_pins_needed.len());
    for pin in tsgo_pins_needed {
        let entry = lpm_plugin::ensure_engine("tsgo", pin.as_deref(), json_output)
            .await
            .map_err(PreparationFailure::from);
        tsgo_entries.insert(pin, entry);
    }

    // Group compatible workspace `tsgo` members into single-program invocations
    // only when explicitly opted in via `--grouped` and no custom args were supplied.
    if grouped && !args.is_empty() && !json_output {
        install_ui::warn_untrusted(
            "`--grouped` is ignored when extra compiler arguments are passed; running per-member checks",
        );
    }
    let tsgo_groups = if grouped && args.is_empty() {
        let candidates: Vec<grouped::GroupedMemberInput> = graph
            .members
            .iter()
            .enumerate()
            .zip(&member_plans)
            .filter_map(|((index, member), plan)| {
                let Ok(plan) = plan else {
                    return None;
                };
                if !matches!(plan.engine, CheckEngine::Tsgo) || plan.arguments.auto_build {
                    return None;
                }
                if !tsgo_entries.get(&plan.tsgo_pin).is_some_and(Result::is_ok) {
                    return None;
                }
                Some(grouped::GroupedMemberInput {
                    index,
                    path: member.path.clone(),
                    tsgo_pin: plan.tsgo_pin.clone(),
                })
            })
            .collect();
        grouped::plan_tsgo_groups(&workspace.root, &candidates)
    } else {
        Vec::new()
    };
    let grouped_indices: std::collections::HashSet<usize> = tsgo_groups
        .iter()
        .flat_map(|group| group.member_indices.iter().copied())
        .collect();

    let runtimes = if any_valid_tsc {
        Some(InstalledRuntimes::new(&workspace.root)?)
    } else {
        None
    };
    let tasks = graph
        .members
        .iter()
        .enumerate()
        .zip(member_plans)
        .map(|((index, member), plan)| {
            if grouped_indices.contains(&index) {
                return Err(PreparationFailure::from(LpmError::Internal(
                    "handled by grouped tsgo invocation".into(),
                )));
            }
            plan.and_then(|plan| {
                let prepared = match plan.engine {
                    CheckEngine::Tsgo => {
                        let entry =
                            tsgo_entries
                                .get(&plan.tsgo_pin)
                                .cloned()
                                .unwrap_or_else(|| {
                                    Err(PreparationFailure::from(LpmError::Internal(
                                        "tsgo engine was not prepared".into(),
                                    )))
                                })?;
                        Prepared {
                            entry,
                            path: None,
                            arguments: plan.arguments,
                        }
                    }
                    CheckEngine::Tsc => runtimes
                        .as_ref()
                        .ok_or_else(|| {
                            LpmError::Internal("runtime selection is unavailable".into())
                        })
                        .and_then(|runtimes| {
                            prepare_tsc(&member.path, &workspace.root, runtimes, plan.arguments)
                        })
                        .map_err(PreparationFailure::from)?,
                };
                ensure_managed_check_cache_dir(&prepared.arguments)
                    .map_err(PreparationFailure::from)?;
                Ok(prepared)
            })
        })
        .collect::<Vec<_>>();
    let signals = Arc::new(ExecutionSignals::new()?);
    let start = std::time::Instant::now();
    let stdio = if json_output {
        StdioMode::Capture
    } else {
        StdioMode::Inherit
    };
    let limit = std::thread::available_parallelism().map_or(4, |count| count.get());
    let mut results = Vec::with_capacity(targets.len());

    if !tsgo_groups.is_empty() {
        let member_paths: HashMap<usize, PathBuf> = graph
            .members
            .iter()
            .enumerate()
            .map(|(idx, member)| (idx, member.path.clone()))
            .collect();
        let mut group_iter = tsgo_groups.iter();
        let mut running_groups = FuturesUnordered::new();
        loop {
            while running_groups.len() < limit {
                if signals.check().is_err() {
                    break;
                }
                let Some(group) = group_iter.next() else {
                    break;
                };
                let Some(Ok(tsgo_entry)) = tsgo_entries.get(&group.tsgo_pin) else {
                    continue;
                };
                if !json_output {
                    let names: Vec<&str> = group
                        .member_indices
                        .iter()
                        .map(|&idx| graph.members[idx].name.as_str())
                        .collect();
                    install_ui::detail_line(crate::install_ui::terminal_line!(
                        "  {} grouped tsgo check ({} packages)",
                        install_ui::bold(&format!("[{}]", names.join(", "))),
                        names.len()
                    ));
                }
                let workspace_root = workspace.root.clone();
                let tsgo_entry = tsgo_entry.clone();
                let group_ref = group;
                let member_paths_ref = &member_paths;
                let signals = Arc::clone(&signals);
                running_groups.push(async move {
                    let started = std::time::Instant::now();
                    let outcomes = grouped::run_grouped_tsgo(
                        &workspace_root,
                        &tsgo_entry,
                        group_ref,
                        member_paths_ref,
                        json_output,
                        signals,
                    )
                    .await;
                    (group_ref, outcomes, started.elapsed())
                });
            }
            let Some((group, mut outcomes, elapsed)) = running_groups.next().await else {
                break;
            };
            for &idx in &group.member_indices {
                let outcome = outcomes.remove(&idx).unwrap_or_default();
                results.push((
                    idx,
                    member_result(graph.members[idx].name.clone(), outcome, elapsed),
                ));
            }
        }
        // Record interrupted/cancelled outcomes for any remaining unlaunched groups.
        if let Err(err) = signals.check() {
            for group in group_iter {
                for &idx in &group.member_indices {
                    results.push((
                        idx,
                        member_result(
                            graph.members[idx].name.clone(),
                            ToolOutcome::failed(&err),
                            std::time::Duration::ZERO,
                        ),
                    ));
                }
            }
        }
    }

    let mut running = FuturesUnordered::new();
    loop {
        while running.len() < limit {
            let Some(index) = ready.pop_front() else {
                break;
            };
            if grouped_indices.contains(&index) {
                for &dependent in &graph.reverse_edges[index] {
                    if targets.contains(&dependent) {
                        unmet[dependent] -= 1;
                        if unmet[dependent] == 0 {
                            ready.push_back(dependent);
                        }
                    }
                }
                continue;
            }
            let member = &graph.members[index];
            let task = &tasks[index];
            let signals = Arc::clone(&signals);
            running.push(async move {
                let started = std::time::Instant::now();
                if !json_output {
                    install_ui::detail_line(crate::install_ui::terminal_line!(
                        "  {} check",
                        install_ui::bold(&format!("[{}]", member.name))
                    ));
                }
                let outcome = match task {
                    Ok(task) => run(&member.path, task, stdio, signals).await,
                    Err(failure) => failure.outcome(),
                };
                (
                    index,
                    member_result(member.name.clone(), outcome, started.elapsed()),
                )
            });
        }
        let Some((index, result)) = running.next().await else {
            break;
        };
        results.push((index, result));
        for &dependent in &graph.reverse_edges[index] {
            if targets.contains(&dependent) {
                unmet[dependent] -= 1;
                if unmet[dependent] == 0 {
                    ready.push_back(dependent);
                }
            }
        }
    }
    results.sort_unstable_by_key(|(index, _)| *index);
    let results = results
        .into_iter()
        .map(|(_, result)| result)
        .collect::<Vec<_>>();
    let succeeded = results.iter().filter(|result| result.success).count();
    let failed = results.len() - succeeded;
    if json_output {
        emit_envelope(
            &results,
            results.len(),
            succeeded,
            failed,
            start.elapsed(),
            &signals,
        )?;
    } else {
        for result in &results {
            if let Some(error) = &result.error {
                install_ui::failed_untrusted(&format!("{}: {error}", result.name));
            }
        }
        if failed == 0 {
            install_ui::done_untrusted(&format!("Typecheck complete: {succeeded} packages passed"));
        } else {
            install_ui::failed_untrusted(&format!(
                "Typecheck failed: {failed} of {} packages failed",
                results.len()
            ));
        }
    }
    signals.check()?;
    if failed > 0 {
        return Err(LpmError::ExitCode(1));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_typescript_v7_handles_bom_and_prefers_root_dev_over_member_peer() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let member = root.join("packages").join("lib");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            root.join("package.json"),
            "\u{feff}{\"name\":\"root\",\"devDependencies\":{\"typescript\":\"^7.1.0\"}}",
        )
        .unwrap();
        std::fs::write(
            member.join("package.json"),
            r#"{"name":"lib","peerDependencies":{"typescript":">=5.0.0"}}"#,
        )
        .unwrap();

        assert!(detect_typescript_v7_in_manifests(&member, root));
    }

    #[cfg(unix)]
    #[test]
    fn ensure_managed_check_cache_refuses_symlinked_leaf_and_directories() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("package.json"), r#"{"name":"t"}"#).unwrap();
        std::fs::write(root.join("tsconfig.json"), "{}").unwrap();
        let target = dir.path().join("outside.txt");
        std::fs::write(&target, "secret").unwrap();

        let arguments = Arguments::prepare(root, &["-i".into()], CheckEngine::Tsc).unwrap();
        let cache = arguments.managed_cache.as_ref().unwrap();
        let check_dir = root.join(".lpm").join("cache").join("check");
        std::fs::create_dir_all(&check_dir).unwrap();
        std::os::unix::fs::symlink(&target, check_dir.join(&cache.file_name)).unwrap();

        let err = ensure_managed_check_cache_dir(&arguments).unwrap_err();
        assert!(err.to_string().contains("refusing"));

        std::fs::remove_dir_all(root.join(".lpm").join("cache")).unwrap();
        std::os::unix::fs::symlink(&target, root.join(".lpm").join("cache")).unwrap();
        let dir_err = ensure_managed_check_cache_dir(&arguments).unwrap_err();
        assert!(dir_err.to_string().contains("refusing"));
    }
}
