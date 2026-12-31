use super::tool_execution::{
    PreparationFailure, StdioMode, ToolOutcome, emit_envelope, finish_single_tool, member_result,
    run_sync, selected_schedule_state,
};
use super::tool_runtime::InstalledRuntimes;
use crate::{BundleFormat, BundlePlatform, install_ui};
use futures::stream::{FuturesUnordered, StreamExt};
use lpm_common::LpmError;
use lpm_common::color::Painted;
use lpm_runner::execution::ExecutionSignals;
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct BundleOptions {
    pub entry: Option<String>,
    pub out_dir: Option<String>,
    pub config: Option<String>,
    pub format: Option<BundleFormat>,
    pub platform: Option<BundlePlatform>,
    pub minify: bool,
    pub sourcemap: bool,
    pub args: Vec<String>,
}

impl BundleOptions {
    fn rolldown_args(&self, project_dir: &Path) -> Vec<String> {
        let mut args = Vec::new();

        if let Some(config) = &self.config {
            args.push("--config".to_string());
            args.push(config.clone());
        }
        if let Some(entry) = &self.entry {
            args.push("--input".to_string());
            args.push(normalize_bundle_entry(entry));
        }
        if let Some(out_dir) = &self.out_dir {
            args.push("--dir".to_string());
            args.push(out_dir.clone());
        }
        if let Some(format) = self.format {
            args.push("--format".to_string());
            args.push(format.as_cli_value().to_string());
        }
        if let Some(platform) = self.platform {
            args.push("--platform".to_string());
            args.push(platform.as_cli_value().to_string());
        }
        if self.minify {
            args.push("--minify".to_string());
        }
        if self.sourcemap {
            args.push("--sourcemap".to_string());
        }

        let mut after_double_dash = false;
        let mut next_is_input = false;
        for arg in &self.args {
            if !after_double_dash && arg == "--" {
                after_double_dash = true;
                continue;
            }
            if next_is_input {
                args.push(normalize_bundle_entry(arg));
                next_is_input = false;
                continue;
            }
            if !after_double_dash {
                if arg == "--input" || arg == "-i" {
                    args.push(arg.clone());
                    next_is_input = true;
                    continue;
                }
                if let Some(value) = arg.strip_prefix("--input=") {
                    args.push("--input".to_string());
                    args.push(normalize_bundle_entry(value));
                    continue;
                }
            }
            if arg.starts_with('-') && project_dir.join(arg).is_file() {
                args.push(normalize_bundle_entry(arg));
                continue;
            }
            args.push(arg.clone());
        }
        args
    }

    fn has_explicit_input_or_passthrough_info(&self, project_dir: &Path) -> bool {
        if self.entry.is_some() || self.config.is_some() {
            return true;
        }
        let mut after_double_dash = false;
        for arg in &self.args {
            if !after_double_dash && arg == "--" {
                after_double_dash = true;
                continue;
            }
            if arg.starts_with('-') && project_dir.join(arg).is_file() {
                return true;
            }
            if matches!(
                arg.as_str(),
                "--help" | "-h" | "--version" | "-V" | "-v" | "--config" | "-c" | "--input" | "-i"
            ) || arg.starts_with("--config=")
                || arg.starts_with("--input=")
                || short_flag_cluster_supplies_input_or_info(arg)
                || !arg.starts_with('-')
            {
                return true;
            }
        }
        false
    }
}

fn short_flag_cluster_supplies_input_or_info(arg: &str) -> bool {
    let Some(rest) = arg.strip_prefix('-') else {
        return false;
    };
    if rest.is_empty() || rest.starts_with('-') {
        return false;
    }
    if rest.len() > 1 && matches!(rest.as_bytes()[0], b'c' | b'i') {
        return true;
    }
    let flags = rest.split('=').next().unwrap_or(rest);
    flags.chars().all(|c| c.is_ascii_alphabetic())
        && flags
            .chars()
            .any(|c| matches!(c, 'c' | 'i' | 'h' | 'v' | 'V'))
}

fn normalize_bundle_entry(entry: &str) -> String {
    if entry.starts_with('-') {
        format!("./{entry}")
    } else {
        entry.to_string()
    }
}

fn find_rolldown_config_in(project_dir: &Path) -> Option<&'static str> {
    const CANDIDATES: &[&str] = &[
        "rolldown.config.ts",
        "rolldown.config.mts",
        "rolldown.config.cts",
        "rolldown.config.js",
        "rolldown.config.mjs",
        "rolldown.config.cjs",
    ];
    CANDIDATES
        .iter()
        .copied()
        .find(|candidate| project_dir.join(candidate).is_file())
}

fn ensure_bundle_has_input(project_dir: &Path, options: &BundleOptions) -> Result<(), LpmError> {
    if options.has_explicit_input_or_passthrough_info(project_dir) {
        return Ok(());
    }
    let hint = match find_rolldown_config_in(project_dir) {
        Some(config) => format!("found {config}; pass --config {config}"),
        None => "pass --entry <file>, --config <file>, or an input path".to_string(),
    };
    Err(LpmError::Usage {
        kind: lpm_common::UsageKind::MissingRequiredArgument,
        message: format!("lpm bundle requires an entry file or config ({hint})"),
    })
}

impl BundleFormat {
    fn as_cli_value(self) -> &'static str {
        match self {
            Self::Esm => "esm",
            Self::Cjs => "cjs",
            Self::Iife => "iife",
        }
    }
}

impl BundlePlatform {
    fn as_cli_value(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Browser => "browser",
            Self::Neutral => "neutral",
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn dispatch(
    project_dir: &Path,
    options: &BundleOptions,
    all: bool,
    filters: &[String],
    filter_prod: &[String],
    changed_files_ignore_pattern: &[String],
    test_pattern: &[String],
    affected: bool,
    base_ref: &str,
    fail_if_no_match: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    let is_workspace = all || affected || !filters.is_empty() || !filter_prod.is_empty();
    if !is_workspace && args_imply_watch(project_dir, &options.args) && json_output {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::ArgumentConflict,
            message: "--watch cannot be combined with --json for lpm bundle".into(),
        });
    }
    ensure_bundle_has_input(project_dir, options)?;
    if is_workspace {
        bundle_workspace(
            project_dir,
            options,
            filters,
            filter_prod,
            changed_files_ignore_pattern,
            test_pattern,
            if affected { Some(base_ref) } else { None },
            fail_if_no_match,
            json_output,
        )
        .await
    } else {
        bundle(project_dir, options, json_output).await
    }
}

fn build_bundle_command(
    project_dir: &Path,
    entry: &Path,
    path: &str,
    options: &BundleOptions,
) -> Command {
    let mut command = Command::new("node");
    command
        .arg(entry)
        .args(options.rolldown_args(project_dir))
        .current_dir(project_dir)
        .env("PATH", path);
    command
}

fn enrich_bundle_error(mut outcome: ToolOutcome) -> ToolOutcome {
    if let Some(error) = &mut outcome.error {
        error.push_str(". Install Node via `lpm use node@22` or ensure `node` is on PATH");
    }
    outcome
}

fn finish_bundle(
    project_dir: &Path,
    outcome: ToolOutcome,
    elapsed: std::time::Duration,
    signals: &ExecutionSignals,
    json_output: bool,
) -> Result<(), LpmError> {
    if json_output {
        return finish_single_tool(project_dir, outcome, elapsed, signals);
    }
    if outcome.success() {
        let duration = install_ui::format_duration(elapsed);
        install_ui::done_line(crate::install_ui::terminal_line!(
            "Done · bundled in {}",
            install_ui::green(&duration)
        ));
    } else if let Some(code) = outcome.exit_code {
        install_ui::failed_untrusted(&format!("bundle failed · exit code {code}"));
    }
    signals.check()?;
    outcome.into_result()
}

/// Synchronous fast path for single-package `lpm bundle` when Rolldown is
/// already cached locally. Returns `Ok(None)` when async download is needed.
pub fn try_bundle_sync(
    project_dir: &Path,
    options: &BundleOptions,
    json_output: bool,
) -> Result<Option<()>, LpmError> {
    crate::workspace_focus::check_project_dir_within_focus(project_dir)?;
    if args_imply_watch(project_dir, &options.args) && json_output {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::ArgumentConflict,
            message: "--watch cannot be combined with --json for lpm bundle".into(),
        });
    }
    ensure_bundle_has_input(project_dir, options)?;
    let pin = super::tools::effective_tool_version(project_dir, "rolldown")?;
    let Some((version, entry)) = lpm_plugin::try_cached_engine_sync("rolldown", pin.as_deref())?
    else {
        return Ok(None);
    };
    let runtimes = InstalledRuntimes::new(&super::tool_runtime::boundary(project_dir)?)?;
    let path = runtimes.path_for(project_dir)?;
    let mut node_cache = super::tool_runtime::path_node_version_cache();
    super::tool_runtime::ensure_node_available_on_path_with_cache(
        project_dir,
        &path,
        Some(super::tool_runtime::ROLLDOWN_NODE_RANGE),
        "lpm bundle (Rolldown)",
        &mut node_cache,
    )?;
    if !json_output {
        install_ui::phase_line(crate::install_ui::terminal_line!(
            "Bundling with {} {}",
            install_ui::yellow("Rolldown"),
            version
        ));
    }
    let start = std::time::Instant::now();
    let signals = ExecutionSignals::new()?;
    let stdio = if json_output {
        StdioMode::Capture
    } else {
        StdioMode::Inherit
    };
    let command = build_bundle_command(project_dir, &entry, &path, options);
    let outcome = enrich_bundle_error(run_sync(command, stdio, &signals));
    finish_bundle(project_dir, outcome, start.elapsed(), &signals, json_output)?;
    Ok(Some(()))
}

pub async fn bundle(
    project_dir: &Path,
    options: &BundleOptions,
    json_output: bool,
) -> Result<(), LpmError> {
    crate::workspace_focus::check_project_dir_within_focus(project_dir)?;
    if args_imply_watch(project_dir, &options.args) && json_output {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::ArgumentConflict,
            message: "--watch cannot be combined with --json for lpm bundle".into(),
        });
    }
    ensure_bundle_has_input(project_dir, options)?;
    let pin = super::tools::effective_tool_version(project_dir, "rolldown")?;
    let version =
        lpm_plugin::resolve_engine_version_for_current_platform("rolldown", pin.as_deref())?;
    let runtimes = InstalledRuntimes::new(&super::tool_runtime::boundary(project_dir)?)?;
    let path = runtimes.path_for(project_dir)?;
    let mut node_cache = super::tool_runtime::path_node_version_cache();
    super::tool_runtime::ensure_node_available_on_path_with_cache(
        project_dir,
        &path,
        Some(super::tool_runtime::ROLLDOWN_NODE_RANGE),
        "lpm bundle (Rolldown)",
        &mut node_cache,
    )?;
    let entry = lpm_plugin::ensure_engine("rolldown", pin.as_deref(), json_output).await?;
    if !json_output {
        install_ui::phase_line(crate::install_ui::terminal_line!(
            "Bundling with {} {}",
            install_ui::yellow("Rolldown"),
            version
        ));
    }
    let start = std::time::Instant::now();
    let signals = Arc::new(ExecutionSignals::new()?);
    let stdio = if json_output {
        StdioMode::Capture
    } else {
        StdioMode::Inherit
    };
    let outcome = run_bundle_process(
        project_dir,
        &entry,
        &path,
        options,
        stdio,
        Arc::clone(&signals),
    )
    .await;
    finish_bundle(project_dir, outcome, start.elapsed(), &signals, json_output)
}

async fn run_bundle_process(
    project_dir: &Path,
    entry: &Path,
    path: &str,
    options: &BundleOptions,
    stdio: StdioMode,
    signals: Arc<ExecutionSignals>,
) -> ToolOutcome {
    let command = build_bundle_command(project_dir, entry, path, options);
    enrich_bundle_error(super::tool_execution::run(command, stdio, signals).await)
}

fn args_imply_watch(project_dir: &Path, args: &[String]) -> bool {
    args_imply_watch_in_dir(Some(project_dir), args)
}

fn args_imply_watch_for_dirs(dirs: &[&Path], args: &[String]) -> bool {
    if dirs.is_empty() {
        return args_imply_watch_in_dir(None, args);
    }
    dirs.iter()
        .any(|dir| args_imply_watch_in_dir(Some(dir), args))
}

fn args_imply_watch_in_dir(dir: Option<&Path>, args: &[String]) -> bool {
    let mut args = args.iter().peekable();
    let mut selected_alias = None;
    let mut watching = false;
    let mut seen_double_dash = false;
    // CAC keeps each spelling separately, then copies the first alias over the others.
    // Repeated values of that spelling use the last value, including short clusters.
    let mut record = |alias, value| {
        if *selected_alias.get_or_insert(alias) == alias {
            watching = value;
        }
    };
    while let Some(arg) = args.next() {
        if arg == "--" {
            if seen_double_dash {
                break;
            }
            seen_double_dash = true;
            continue;
        }
        if arg.starts_with('-') && dir.is_some_and(|dir| dir.join(arg).is_file()) {
            continue;
        }
        let name = arg.trim_start_matches('-');
        let dashes = arg.len() - name.len();
        if dashes == 0 {
            continue;
        }
        if let Some(negated) = name.strip_prefix("no-") {
            match negated {
                "watch" => record("watch", false),
                "w" => record("w", false),
                _ => {}
            }
            continue;
        }
        let (name, assigned) = match name.find('=') {
            Some(idx) if idx > 0 => (&name[..idx], &name[idx + 1..]),
            _ => (name, ""),
        };
        let value = if !assigned.is_empty() {
            assigned
        } else if args.peek().is_some_and(|next| !next.starts_with('-')) {
            args.next().map_or("true", String::as_str)
        } else {
            "true"
        };
        if dashes == 2 {
            match name {
                "watch" => record("watch", !value.is_empty() && value != "false"),
                "w" => record("w", !value.is_empty() && value != "false"),
                _ => {}
            }
        } else {
            let mut chars = name.chars().peekable();
            while let Some(short) = chars.next() {
                if short == 'w' {
                    record(
                        "w",
                        chars.peek().is_some() || !value.is_empty() && value != "false",
                    );
                }
            }
        }
    }
    watching
}

#[allow(clippy::too_many_arguments)]
async fn bundle_workspace(
    project_dir: &Path,
    options: &BundleOptions,
    filters: &[String],
    filter_prod: &[String],
    changed_files_ignore_pattern: &[String],
    test_pattern: &[String],
    affected_base: Option<&str>,
    fail_if_no_match: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    let workspace = lpm_workspace::discover_workspace(project_dir)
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
    let target_dirs: Vec<&Path> = graph
        .members
        .iter()
        .enumerate()
        .filter(|(index, _)| targets.contains(index))
        .map(|(_, member)| member.path.as_path())
        .collect();
    if args_imply_watch_for_dirs(&target_dirs, &options.args) {
        if json_output {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::ArgumentConflict,
                message: "--watch cannot be combined with --json for lpm bundle".into(),
            });
        }
        if targets.len() != 1 {
            return Err(LpmError::Workspace(format!(
                "bundle watch mode requires exactly one selected workspace member (selected {})",
                targets.len()
            )));
        }
    }
    if targets.is_empty() {
        let affected_only = filters.is_empty() && filter_prod.is_empty() && affected_base.is_some();
        if fail_if_no_match {
            let message = if affected_only {
                format!(
                    "no workspace packages affected vs {} (--fail-if-no-match)",
                    affected_base.unwrap_or("main")
                )
            } else {
                let base = "no workspace packages matched the filter (--fail-if-no-match)";
                crate::commands::filter::format_no_match_hint_for_sets_with_root(
                    filters,
                    filter_prod,
                    workspace.root_package.name.as_deref(),
                )
                .map_or_else(|| base.into(), |hint| format!("{base}\n\n{hint}"))
            };
            return Err(LpmError::Workspace(message));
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
        } else if affected_only {
            install_ui::done_untrusted(&format!(
                "no packages affected vs {} — nothing to bundle",
                affected_base.unwrap_or("main")
            ));
        } else {
            install_ui::warn("No packages matched");
            if let Some(hint) = crate::commands::filter::format_no_match_hint_for_sets_with_root(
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
    let root_pin = super::tools::read_tool_version(&workspace.root, "rolldown")?;
    let runtimes = InstalledRuntimes::new(&workspace.root)?;
    let mut engines = HashMap::new();
    let mut node_cache = super::tool_runtime::path_node_version_cache();
    let mut prepared = Vec::with_capacity(graph.len());
    for (index, member) in graph.members.iter().enumerate() {
        if !targets.contains(&index) {
            prepared.push(Err(PreparationFailure::from(LpmError::Internal(
                "member not selected".into(),
            ))));
            continue;
        }
        let result = async {
            let pin = super::tools::read_tool_version(&member.path, "rolldown")?
                .or_else(|| root_pin.clone());
            let path = runtimes.path_for(&member.path)?;
            super::tool_runtime::ensure_node_available_on_path_with_cache(
                &member.path,
                &path,
                Some(super::tool_runtime::ROLLDOWN_NODE_RANGE),
                "lpm bundle (Rolldown)",
                &mut node_cache,
            )?;
            if !engines.contains_key(&pin) {
                let entry = lpm_plugin::ensure_engine("rolldown", pin.as_deref(), json_output)
                    .await
                    .map_err(PreparationFailure::from);
                engines.insert(pin.clone(), entry);
            }
            let entry = engines[&pin].clone()?;
            Ok::<_, PreparationFailure>((entry, path))
        }
        .await;
        prepared.push(result);
    }
    let start = std::time::Instant::now();
    let signals = Arc::new(ExecutionSignals::new()?);
    let stdio = if json_output {
        StdioMode::Capture
    } else {
        StdioMode::Inherit
    };
    let limit = std::thread::available_parallelism().map_or(4, |count| count.get());
    let mut running = FuturesUnordered::new();
    let mut results = Vec::with_capacity(targets.len());
    loop {
        while running.len() < limit {
            let Some(index) = ready.pop_front() else {
                break;
            };
            let member = &graph.members[index];
            let task = &prepared[index];
            let task_signals = Arc::clone(&signals);
            running.push(async move {
                let started = std::time::Instant::now();
                if !json_output {
                    install_ui::detail_line(crate::install_ui::terminal_line!(
                        "  {} bundle",
                        install_ui::bold(&format!("[{}]", member.name))
                    ));
                }
                let outcome = match task {
                    Ok((entry, path)) => {
                        run_bundle_process(&member.path, entry, path, options, stdio, task_signals)
                            .await
                    }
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
        emit_human_summary(
            "bundle",
            results.len(),
            succeeded,
            failed,
            targets.len(),
            start.elapsed(),
        );
    }
    signals.check()?;
    if failed > 0 {
        Err(LpmError::ExitCode(1))
    } else {
        Ok(())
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
        let duration = install_ui::format_duration(elapsed);
        install_ui::done_line(crate::install_ui::terminal_line!(
            "{} passed in {} {} in {}",
            tool,
            install_ui::bold(&total.to_string()),
            install_ui::packages_word(total),
            install_ui::green(&duration)
        ));
        if targeted > total {
            eprintln!(
                "  {} {} targeted",
                "·".dimmed(),
                format!("{targeted} packages").dimmed(),
            );
        }
    } else {
        let duration = install_ui::format_duration(elapsed);
        install_ui::failed_untrusted(&format!(
            "{tool}: {succeeded} passed, {failed} failed out of {total} packages in {duration}"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_options() -> BundleOptions {
        BundleOptions {
            entry: None,
            out_dir: None,
            config: None,
            format: None,
            platform: None,
            minify: false,
            sourcemap: false,
            args: Vec::new(),
        }
    }

    #[test]
    fn bundle_rejects_bare_invocation_and_hints_existing_rolldown_config() {
        let dir = tempfile::tempdir().unwrap();
        let bare_err = ensure_bundle_has_input(dir.path(), &empty_options()).unwrap_err();
        assert_eq!(bare_err.error_code(), "usage");

        std::fs::write(dir.path().join("rolldown.config.mjs"), "export default {}").unwrap();
        let hint_err = ensure_bundle_has_input(dir.path(), &empty_options()).unwrap_err();
        assert_eq!(hint_err.error_code(), "usage");
        assert!(
            hint_err
                .to_string()
                .contains("pass --config rolldown.config.mjs"),
            "{hint_err}"
        );

        let help_opts = BundleOptions {
            args: vec!["--help".to_string()],
            ..empty_options()
        };
        assert!(ensure_bundle_has_input(dir.path(), &help_opts).is_ok());

        for cluster in ["-mc", "-wc", "-cw", "-mi", "-c./rolldown.config.mjs"] {
            let cluster_opts = BundleOptions {
                args: vec![cluster.to_string()],
                ..empty_options()
            };
            assert!(
                ensure_bundle_has_input(dir.path(), &cluster_opts).is_ok(),
                "short-flag cluster {cluster} should satisfy bundle input requirement"
            );
        }
    }

    #[test]
    fn args_imply_watch_detects_forwarded_watch_flags_and_ignores_files_paths_and_second_dash() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("-widget.ts"), "export {}").unwrap();
        std::fs::write(dir.path().join("-preview.ts"), "export {}").unwrap();
        std::fs::write(dir.path().join("-widget"), "export {}").unwrap();

        assert!(args_imply_watch(
            dir.path(),
            &[
                "src/index.ts".to_string(),
                "--".to_string(),
                "--watch".to_string(),
            ]
        ));
        assert!(args_imply_watch(
            dir.path(),
            &[
                "src/index.ts".to_string(),
                "--".to_string(),
                "-wc".to_string(),
            ]
        ));
        assert!(args_imply_watch(
            dir.path(),
            &[
                "src/index.ts".to_string(),
                "--".to_string(),
                "-w".to_string(),
            ]
        ));
        assert!(!args_imply_watch(
            dir.path(),
            &[
                "src/index.ts".to_string(),
                "--".to_string(),
                "--no-watch".to_string(),
            ]
        ));

        // Second `--` stops flag scanning because only the first `--` is stripped before Rolldown.
        assert!(!args_imply_watch(
            dir.path(),
            &[
                "src/index.ts".to_string(),
                "--".to_string(),
                "--".to_string(),
                "--watch".to_string(),
            ]
        ));

        // Leading-dash entry files containing `w` must never be mistaken for watch mode.
        for file in ["-widget.ts", "-preview.ts", "-widget"] {
            assert!(
                !args_imply_watch(dir.path(), &["--".to_string(), file.to_string()]),
                "existing leading-dash file {file} must not imply watch mode"
            );
        }

        // Rolldown's CAC parser splits any non-double-dash option token
        // character-by-character, so short clusters and triple-dash `-w` forms
        // all enter watch mode.
        for watch_cluster in ["-cw", "-cmw", "-iw", "-w1", "---w", "-=w", "---=w"] {
            assert!(
                args_imply_watch(dir.path(), &[watch_cluster.to_string()]),
                "CAC short-flag form {watch_cluster} must be detected as watch mode"
            );
        }

        // Workspace watch admission checks file existence independently per
        // selected member directory, so a root-only `--watch` or single-member
        // `--no-watch` file cannot bypass watch mode for affected members.
        let root_with_watch_file = tempfile::tempdir().unwrap();
        let member_a = tempfile::tempdir().unwrap();
        let member_b = tempfile::tempdir().unwrap();
        std::fs::write(root_with_watch_file.path().join("--watch"), "decoy").unwrap();
        std::fs::write(member_a.path().join("--watch"), "decoy").unwrap();
        assert!(
            args_imply_watch_for_dirs(&[member_a.path(), member_b.path()], &["--watch".into()]),
            "missing --watch file in member_b must still classify --watch as watch mode"
        );
        let member_with_no_watch_file = tempfile::tempdir().unwrap();
        std::fs::write(member_with_no_watch_file.path().join("--no-watch"), "decoy").unwrap();
        assert!(
            args_imply_watch_for_dirs(
                &[member_with_no_watch_file.path(), member_b.path()],
                &["--".into(), "--watch".into(), "--no-watch".into()]
            ),
            "member having a --no-watch file must still flag watch mode when evaluated per member"
        );
        std::fs::write(member_a.path().join("-widget.ts"), "export {}").unwrap();
        std::fs::write(member_b.path().join("-widget.ts"), "export {}").unwrap();
        assert!(
            !args_imply_watch_for_dirs(
                &[member_a.path(), member_b.path()],
                &["--".into(), "-widget.ts".into()]
            ),
            "existing leading-dash file in every selected member must not imply watch mode"
        );
    }

    #[test]
    fn bundle_prefixes_relative_leading_dash_entry_without_rewriting_passthrough_flags() {
        let dir = tempfile::tempdir().unwrap();
        let opts = BundleOptions {
            entry: Some("-entry.ts".to_string()),
            ..empty_options()
        };
        assert_eq!(
            opts.rolldown_args(dir.path()),
            vec!["--input", "./-entry.ts"]
        );

        let passthrough = BundleOptions {
            args: vec![
                "src/index.ts".to_string(),
                "--".to_string(),
                "--external".to_string(),
                "react".to_string(),
            ],
            ..empty_options()
        };
        assert_eq!(
            passthrough.rolldown_args(dir.path()),
            vec!["src/index.ts", "--external", "react"]
        );

        std::fs::write(dir.path().join("-noext"), "export {}").unwrap();
        let file_opts = BundleOptions {
            args: vec!["-noext".to_string()],
            ..empty_options()
        };
        assert!(ensure_bundle_has_input(dir.path(), &file_opts).is_ok());
        assert_eq!(file_opts.rolldown_args(dir.path()), vec!["./-noext"]);
    }
}
