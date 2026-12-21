//! `lpm verify` — single-command verification pipeline for developers and AI agents.
//!
//! Runs read-only install freshness, typecheck, lint, and test stages over the
//! project or selected/affected workspace packages, printing a compact failure
//! summary (~30 lines max per failing target) while streaming full uncapped
//! diagnostics to `.lpm/logs/` when anything fails.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use lpm_common::{LpmError, UsageKind, sanitize_terminal_inline};
use lpm_runner::bin_path::ManagedRuntimeHint;
use lpm_runner::execution::ExecutionSignals;
use lpm_task::graph::WorkspaceGraph;

use crate::commands::run::cache::{
    CacheStoreRequest, WorkspaceCacheContract, is_task_cached_with_config,
    prepare_cache_context_with_config, try_cache_hit_with_context, try_cache_store_with_context,
    watch_task,
};
use crate::commands::run::format::{build_rerun_argv, compact_failure_tail, format_rerun_command};
use crate::commands::run::task::{is_meta_task, run_task_buffered_with_config};
use crate::install_ui;

static LOG_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub affected: Option<String>,
    pub base: Option<String>,
    pub filters: Vec<String>,
    pub no_cache: bool,
    pub json: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
struct VerifyScope {
    mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    base_ref: Option<String>,
    targets: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
struct VerifyStepReport {
    name: &'static str,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    targets_run: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cached: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    duration_ms: u64,
}

#[derive(Debug, Clone, serde::Serialize)]
struct VerifyFailure {
    step: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    script: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<i32>,
    failure_tail: String,
    rerun_command: String,
    rerun_argv: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
struct VerifyRemediation {
    actor: &'static str,
    summary: String,
    command: String,
}

#[derive(Debug, Clone, serde::Serialize)]
struct VerifyReport {
    success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<&'static str>,
    scope: VerifyScope,
    steps: Vec<VerifyStepReport>,
    failures: Vec<VerifyFailure>,
    #[serde(skip_serializing_if = "Option::is_none")]
    log_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remediation: Option<VerifyRemediation>,
    duration_ms: u64,
}

#[derive(Clone)]
struct VerifyTarget {
    name: String,
    filter_spec: Option<String>,
    dir: PathBuf,
    is_workspace_member: bool,
    scripts: HashMap<String, String>,
    lpm_config: Option<lpm_runner::lpm_json::LpmJsonConfig>,
}

struct FailureLogWriter {
    root_dir: PathBuf,
    path: Option<PathBuf>,
    writer: Option<BufWriter<File>>,
}

impl FailureLogWriter {
    fn new(root_dir: PathBuf) -> Self {
        Self {
            root_dir,
            path: None,
            writer: None,
        }
    }

    fn write_entry(&mut self, header: &str, body: &str) {
        if self.writer.is_none() && self.open_lazy().is_none() {
            return;
        }
        if let Some(writer) = self.writer.as_mut() {
            let masked_header = lpm_common::secret_mask::mask_active_str(header);
            let masked_body = lpm_common::secret_mask::mask_active_str(body);
            let _ = writeln!(writer, "=== {masked_header} ===");
            let _ = writeln!(writer, "{masked_body}");
        }
    }

    fn finish(mut self) -> Option<String> {
        if let Some(mut writer) = self.writer.take() {
            let _ = writer.flush();
        }
        self.path.map(|p| normalize_display_path(&p))
    }

    fn open_lazy(&mut self) -> Option<()> {
        let lpm_dir = lpm_common::project_state::ensure_project_state_dir(&self.root_dir).ok()?;
        let logs_dir = lpm_dir.join("logs");
        ensure_private_non_symlink_dir(&logs_dir)?;

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let pid = std::process::id();
        for _ in 0..16 {
            let seq = LOG_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
            let file_name = format!("verify-{ts}-{pid}-{seq}.log");
            let full_path = logs_dir.join(&file_name);
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            match opts.open(&full_path) {
                Ok(file) => {
                    self.path = Some(full_path);
                    self.writer = Some(BufWriter::new(file));
                    return Some(());
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return None,
            }
        }
        None
    }
}

fn ensure_private_non_symlink_dir(dir: &Path) -> Option<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return None;
            }
            Some(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            builder.create(dir).ok()?;
            Some(())
        }
        Err(_) => None,
    }
}

fn normalize_display_path(path: &Path) -> String {
    let canon = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let text = canon.to_string_lossy();
    if let Some(plain) = lpm_common::paths::plain_drive_path(&text) {
        plain.to_string()
    } else {
        text.into_owned()
    }
}

pub async fn run(cwd: &Path, options: VerifyOptions) -> Result<(), LpmError> {
    let total_start = Instant::now();
    let workspace = lpm_workspace::discover_workspace(cwd)
        .map_err(|error| LpmError::Workspace(error.to_string()))?;

    let (root_dir, scope, target_levels) =
        resolve_verify_targets(cwd, workspace.as_ref(), &options)?;
    let mut steps = Vec::with_capacity(4);
    let mut failures = Vec::new();
    let mut log_writer = FailureLogWriter::new(root_dir.clone());

    // Stage 1: Install freshness & config/lockfile integrity (read-only).
    let fresh_start = Instant::now();
    match check_install_freshness(&root_dir, workspace.as_ref()) {
        Ok(()) => {
            steps.push(VerifyStepReport {
                name: "install_freshness",
                status: "passed",
                targets_run: None,
                cached: None,
                reason: None,
                duration_ms: fresh_start.elapsed().as_millis() as u64,
            });
        }
        Err((reason, rerun_argv)) => {
            let rerun_command = format_rerun_command(&rerun_argv);
            log_writer.write_entry("install_freshness", &reason);
            failures.push(VerifyFailure {
                step: "install_freshness",
                package: None,
                script: None,
                exit_code: Some(1),
                failure_tail: reason.clone(),
                rerun_command,
                rerun_argv,
            });
            steps.push(VerifyStepReport {
                name: "install_freshness",
                status: "failed",
                targets_run: None,
                cached: None,
                reason: Some(reason),
                duration_ms: fresh_start.elapsed().as_millis() as u64,
            });
            return finish_verify(
                scope,
                steps,
                failures,
                log_writer,
                total_start,
                options.json,
            );
        }
    }

    let bin_hint = match crate::commands::run::try_prepare_runtime_sync(&root_dir, options.json)? {
        Some(hint) => hint,
        None => crate::commands::run::prepare_runtime(&root_dir, options.json).await?,
    };

    let concurrency = lpm_cli_config::workspace_concurrency_config::resolve_workspace_concurrency(
        &root_dir, None,
    )?
    .get();

    let mut no_cache = options.no_cache;
    let has_cached_task = target_levels.iter().flatten().any(|target| {
        ["typecheck", "check", "lint", "test"]
            .iter()
            .any(|name| is_task_cached_with_config(name, target.lpm_config.as_ref()))
    });
    let workspace_contract = if no_cache || !has_cached_task || workspace.is_none() {
        None
    } else {
        WorkspaceCacheContract::for_cached_run(&root_dir, &mut no_cache)
    };

    let stage_result = tokio::task::spawn_blocking(move || {
        let signals = ExecutionSignals::new()?;
        let mut stage_steps = Vec::with_capacity(3);
        let mut stage_failures = Vec::new();
        let mut interrupted_code: Option<i32> = None;

        for (stage_name, candidate_scripts) in [
            ("typecheck", &["typecheck", "check"][..]),
            ("lint", &["lint"][..]),
            ("test", &["test"][..]),
        ] {
            if let Err(LpmError::ExitCode(code)) = signals.check() {
                interrupted_code = Some(code);
                break;
            }
            if let Some(code) = run_script_stage(
                stage_name,
                candidate_scripts,
                &target_levels,
                &bin_hint,
                workspace_contract.as_ref(),
                no_cache,
                concurrency,
                &signals,
                &mut stage_steps,
                &mut stage_failures,
                &mut log_writer,
            ) {
                interrupted_code = Some(code);
                break;
            }
        }
        Ok::<_, LpmError>((stage_steps, stage_failures, log_writer, interrupted_code))
    })
    .await
    .map_err(|err| LpmError::Internal(format!("verify stage worker panicked: {err}")))??;

    let (stage_steps, stage_failures, log_writer, interrupted_code) = stage_result;
    if let Some(code) = interrupted_code {
        return Err(LpmError::ExitCode(code));
    }
    steps.extend(stage_steps);
    failures.extend(stage_failures);

    finish_verify(
        scope,
        steps,
        failures,
        log_writer,
        total_start,
        options.json,
    )
}

fn resolve_verify_targets(
    cwd: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
    options: &VerifyOptions,
) -> Result<(PathBuf, VerifyScope, Vec<Vec<VerifyTarget>>), LpmError> {
    if workspace.is_none() {
        if options.affected.is_some() || options.base.is_some() || !options.filters.is_empty() {
            return Err(LpmError::Usage {
                kind: UsageKind::InvalidValue,
                message: "`--affected`, `--base`, and `--filter` require a workspace".to_string(),
            });
        }
        let project_dir =
            lpm_workspace::find_project_root(cwd).unwrap_or_else(|| cwd.to_path_buf());
        let pkg_path = project_dir.join("package.json");
        let pkg = lpm_workspace::read_package_json(&pkg_path).map_err(|error| {
            LpmError::PackageJson(format!("failed to read {}: {error}", pkg_path.display()))
        })?;
        let name = pkg.name.clone().unwrap_or_else(|| "project".to_string());
        let lpm_config =
            lpm_runner::lpm_json::read_lpm_json(&project_dir).map_err(LpmError::Task)?;
        let target = VerifyTarget {
            name: name.clone(),
            filter_spec: None,
            dir: project_dir.clone(),
            is_workspace_member: false,
            scripts: pkg.scripts,
            lpm_config,
        };
        return Ok((
            project_dir,
            VerifyScope {
                mode: "project",
                base_ref: None,
                targets: vec![name],
            },
            vec![vec![target]],
        ));
    }

    let ws = workspace.expect("workspace checked above");
    if options.base.is_some() && options.affected.is_none() {
        return Err(LpmError::Usage {
            kind: UsageKind::InvalidValue,
            message: "`--base` requires `--affected`".to_string(),
        });
    }

    let graph = WorkspaceGraph::from_workspace(ws);
    let root_lpm_json = lpm_runner::lpm_json::read_lpm_json(&ws.root)
        .map_err(|error| LpmError::Task(format!("failed to read root lpm.json: {error}")))?;
    let topo_levels = graph
        .topological_levels()
        .map_err(|error| LpmError::Workspace(error.to_string()))?;

    let mut name_counts: HashMap<&str, usize> = HashMap::with_capacity(graph.members.len());
    for member in &graph.members {
        *name_counts.entry(member.name.as_str()).or_default() += 1;
    }

    let (mode, base_ref, selected_set, include_root_candidate): (
        &'static str,
        Option<String>,
        HashSet<usize>,
        bool,
    ) = if let Some(raw_affected) = &options.affected {
        let explicit_affected = raw_affected.trim();
        let explicit_base = options.base.as_deref().map_or("", str::trim);
        if !explicit_affected.is_empty()
            && !explicit_base.is_empty()
            && explicit_affected != explicit_base
        {
            return Err(LpmError::Usage {
                kind: UsageKind::InvalidValue,
                message: format!(
                    "conflicting base refs passed via `--affected={explicit_affected}` and `--base {explicit_base}`"
                ),
            });
        }
        let resolved_ref = if !explicit_affected.is_empty() {
            explicit_affected.to_string()
        } else if !explicit_base.is_empty() {
            explicit_base.to_string()
        } else {
            detect_default_base_ref(&ws.root)?
        };

        let (affected_set, root_changed) =
            select_affected_with_untracked(&graph, &ws.root, &resolved_ref)?;

        if !options.filters.is_empty() {
            let filter_set = crate::workspace_select::select_workspace_target_set(
                &graph,
                &ws.root,
                &options.filters,
                &[],
                &[],
                &[],
                false,
                "HEAD",
            )?;
            let intersected: HashSet<usize> =
                affected_set.intersection(&filter_set).copied().collect();
            ("affected+filter", Some(resolved_ref), intersected, false)
        } else {
            ("affected", Some(resolved_ref), affected_set, root_changed)
        }
    } else if !options.filters.is_empty() {
        let filter_set = crate::workspace_select::select_workspace_target_set(
            &graph,
            &ws.root,
            &options.filters,
            &[],
            &[],
            &[],
            false,
            "HEAD",
        )?;
        ("filter", None, filter_set, false)
    } else {
        ("all", None, (0..graph.members.len()).collect(), true)
    };

    let mut target_names = Vec::new();
    let mut target_levels: Vec<Vec<VerifyTarget>> = Vec::new();

    for level in topo_levels {
        let mut level_indices: Vec<usize> = level
            .into_iter()
            .filter(|idx| selected_set.contains(idx))
            .collect();
        level_indices.sort_by(|&a, &b| {
            ws.members[a]
                .path
                .cmp(&ws.members[b].path)
                .then_with(|| graph.members[a].name.cmp(&graph.members[b].name))
        });
        if level_indices.is_empty() {
            continue;
        }
        let mut level_targets = Vec::with_capacity(level_indices.len());
        for idx in level_indices {
            let member = &ws.members[idx];
            let member_name = graph.members[idx].name.clone();
            let filter_spec = if name_counts.get(member_name.as_str()).copied().unwrap_or(0) > 1 {
                let rel = member
                    .path
                    .strip_prefix(&ws.root)
                    .unwrap_or(&member.path)
                    .to_string_lossy()
                    .replace('\\', "/");
                Some(format!("./{rel}"))
            } else {
                Some(member_name.clone())
            };
            target_names.push(member_name.clone());
            let member_lpm = lpm_runner::lpm_json::read_lpm_json(&member.path).map_err(|err| {
                LpmError::Task(format!(
                    "failed to read {}: {err}",
                    member.path.join("lpm.json").display()
                ))
            })?;
            let effective_lpm = match root_lpm_json.as_ref() {
                Some(root_cfg) if !lpm_workspace::is_same_directory(&ws.root, &member.path) => {
                    lpm_runner::lpm_json::inherit_workspace_root_tasks(
                        &ws.root,
                        root_cfg,
                        member_lpm,
                        &member.package.scripts,
                    )
                }
                _ => member_lpm,
            };
            level_targets.push(VerifyTarget {
                name: member_name,
                filter_spec,
                dir: member.path.clone(),
                is_workspace_member: true,
                scripts: member.package.scripts.clone(),
                lpm_config: effective_lpm,
            });
        }
        target_levels.push(level_targets);
    }

    if include_root_candidate {
        let root_already_member = ws
            .members
            .iter()
            .any(|m| lpm_workspace::is_same_directory(&ws.root, &m.path));
        if !root_already_member {
            let root_target = VerifyTarget {
                name: ws
                    .root_package
                    .name
                    .clone()
                    .unwrap_or_else(|| "workspace".to_string()),
                filter_spec: None,
                dir: ws.root.clone(),
                is_workspace_member: false,
                scripts: ws.root_package.scripts.clone(),
                lpm_config: root_lpm_json,
            };
            if target_has_any_verify_stage(&root_target) {
                target_names.push(root_target.name.clone());
                target_levels.push(vec![root_target]);
            }
        }
    }

    Ok((
        ws.root.clone(),
        VerifyScope {
            mode,
            base_ref,
            targets: target_names,
        },
        target_levels,
    ))
}

fn select_affected_with_untracked(
    graph: &WorkspaceGraph,
    workspace_root: &Path,
    base_ref: &str,
) -> Result<(HashSet<usize>, bool), LpmError> {
    let ignore_patterns =
        crate::workspace_filter_config::resolve_changed_files_ignore_patterns(workspace_root, &[])?;
    let test_patterns = crate::workspace_filter_config::resolve_test_patterns(workspace_root, &[])?;

    lpm_task::affected::find_affected_including_untracked_with_options(
        graph,
        workspace_root,
        base_ref,
        lpm_task::affected::AffectedOptions {
            changed_files_ignore_patterns: &ignore_patterns,
            test_patterns: &test_patterns,
        },
    )
    .map_err(LpmError::Workspace)
}

fn check_install_freshness(
    root_dir: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
) -> Result<(), (String, Vec<String>)> {
    if let Err(err) = lpm_cli_config::project_config::validate_project_toml_dir(root_dir) {
        return Err((
            err.to_string(),
            vec!["lpm".into(), "schema".into(), "lpm.toml".into()],
        ));
    }

    let install_argv = || vec!["lpm".into(), "install".into()];

    if crate::install_recovery::pending(root_dir)
        || workspace.is_some_and(|ws| {
            ws.members
                .iter()
                .any(|m| crate::install_recovery::pending(&m.path))
        })
    {
        return Err((
            "an interrupted install left pending recovery state in .lpm/install-recovery."
                .to_string(),
            install_argv(),
        ));
    }

    let lockfile_path = root_dir.join(lpm_lockfile::LOCKFILE_NAME);
    if lockfile_path.exists() {
        let validated = match lpm_lockfile::ValidatedLockfile::read_fast(&lockfile_path) {
            Ok(lf) => lf,
            Err(err) => {
                if lpm_lockfile::file_has_git_conflict_markers(&lockfile_path) {
                    return Err((
                        format!(
                            "{} contains unresolved git merge conflict markers.",
                            lockfile_path.display()
                        ),
                        install_argv(),
                    ));
                }
                return Err((
                    format!("failed to validate {}: {err}", lockfile_path.display()),
                    install_argv(),
                ));
            }
        };
        if let Err(err) = lpm_lockfile::verify_frozen_fixed_point_for_layout(
            validated.as_lockfile(),
            Some(workspace.is_some()),
        ) {
            return Err((err.to_string(), install_argv()));
        }
        if !crate::verify_deps::is_install_fresh_read_only(root_dir, workspace, &validated) {
            return Err((
                "installed dependencies are missing or out of sync with package.json and lpm.lock."
                    .to_string(),
                install_argv(),
            ));
        }
    } else if project_declares_any_deps(root_dir, workspace) {
        return Err((
            "dependencies are declared in package.json but lpm.lock is missing.".to_string(),
            install_argv(),
        ));
    }

    Ok(())
}

fn project_declares_any_deps(
    root_dir: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
) -> bool {
    let pkg_has_deps = |pkg: &lpm_workspace::PackageJson| {
        !pkg.dependencies.is_empty()
            || !pkg.dev_dependencies.is_empty()
            || !pkg.optional_dependencies.is_empty()
    };
    if let Some(ws) = workspace {
        if pkg_has_deps(&ws.root_package) {
            return true;
        }
        return ws.members.iter().any(|m| pkg_has_deps(&m.package));
    }
    lpm_workspace::read_package_json(&root_dir.join("package.json"))
        .ok()
        .is_some_and(|pkg| pkg_has_deps(&pkg))
}

fn target_has_any_verify_stage(target: &VerifyTarget) -> bool {
    pick_stage_task(target, "typecheck", &["typecheck", "check"]).is_some()
        || pick_stage_task(target, "lint", &["lint"]).is_some()
        || pick_stage_task(target, "test", &["test"]).is_some()
}

fn pick_stage_task<'a>(
    target: &VerifyTarget,
    stage_name: &str,
    candidate_scripts: &[&'a str],
) -> Option<&'a str> {
    let tasks = target.lpm_config.as_ref().map(|cfg| &cfg.tasks);
    for &candidate in candidate_scripts {
        let has_lpm_task = tasks
            .and_then(|t| t.get(candidate))
            .is_some_and(|tc| tc.command.is_some() || !tc.depends_on.is_empty());
        if has_lpm_task {
            return Some(candidate);
        }
        if let Some(cmd) = target.scripts.get(candidate) {
            if stage_name == "test" && is_npm_placeholder_test_script(cmd) {
                continue;
            }
            return Some(candidate);
        }
    }
    None
}

enum TargetStageOutcome {
    Passed {
        cached: bool,
    },
    Failed {
        failure: VerifyFailure,
        log_header: String,
        log_body: String,
    },
    Interrupted(i32),
}

#[expect(
    clippy::too_many_arguments,
    reason = "stage runner threads runtime hint, cache contract, signals, concurrency, and outputs"
)]
fn run_script_stage(
    stage_name: &'static str,
    candidate_scripts: &[&str],
    target_levels: &[Vec<VerifyTarget>],
    bin_hint: &ManagedRuntimeHint,
    workspace_contract: Option<&WorkspaceCacheContract>,
    no_cache: bool,
    concurrency: usize,
    signals: &ExecutionSignals,
    steps: &mut Vec<VerifyStepReport>,
    failures: &mut Vec<VerifyFailure>,
    log_writer: &mut FailureLogWriter,
) -> Option<i32> {
    let stage_start = Instant::now();
    let total_targets: usize = target_levels.iter().map(Vec::len).sum();
    if total_targets == 0 {
        steps.push(VerifyStepReport {
            name: stage_name,
            status: "skipped",
            targets_run: None,
            cached: None,
            reason: Some("no targets selected".to_string()),
            duration_ms: stage_start.elapsed().as_millis() as u64,
        });
        return None;
    }

    let matched_levels: Vec<Vec<(&VerifyTarget, &str)>> = target_levels
        .iter()
        .map(|level| {
            level
                .iter()
                .filter_map(|target| {
                    pick_stage_task(target, stage_name, candidate_scripts)
                        .map(|script| (target, script))
                })
                .collect::<Vec<_>>()
        })
        .filter(|level| !level.is_empty())
        .collect();

    let total_matched: usize = matched_levels.iter().map(Vec::len).sum();
    if total_matched == 0 {
        steps.push(VerifyStepReport {
            name: stage_name,
            status: "skipped",
            targets_run: None,
            cached: None,
            reason: Some(format!("no {stage_name} script declared")),
            duration_ms: stage_start.elapsed().as_millis() as u64,
        });
        return None;
    }

    let mut stage_failed = false;
    let mut cached_count = 0usize;

    for level in matched_levels {
        if let Err(LpmError::ExitCode(code)) = signals.check() {
            return Some(code);
        }
        let outcomes = if level.len() <= 1 || concurrency <= 1 {
            level
                .iter()
                .map(|&(target, script)| {
                    if let Err(LpmError::ExitCode(code)) = signals.check() {
                        return TargetStageOutcome::Interrupted(code);
                    }
                    execute_target_stage_task(
                        stage_name,
                        target,
                        script,
                        bin_hint,
                        workspace_contract,
                        no_cache,
                        signals,
                    )
                })
                .collect::<Vec<_>>()
        } else {
            let workers = concurrency.min(level.len());
            let next_idx = AtomicUsize::new(0);
            let slots: Mutex<Vec<Option<TargetStageOutcome>>> =
                Mutex::new((0..level.len()).map(|_| None).collect());

            std::thread::scope(|scope| {
                for _ in 0..workers {
                    scope.spawn(|| {
                        loop {
                            if signals.is_stopped() {
                                break;
                            }
                            let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                            if idx >= level.len() {
                                break;
                            }
                            let (target, script) = level[idx];
                            let outcome = execute_target_stage_task(
                                stage_name,
                                target,
                                script,
                                bin_hint,
                                workspace_contract,
                                no_cache,
                                signals,
                            );
                            if let Ok(mut guard) = slots.lock() {
                                guard[idx] = Some(outcome);
                            }
                        }
                    });
                }
            });

            slots
                .into_inner()
                .unwrap_or_default()
                .into_iter()
                .flatten()
                .collect()
        };

        for outcome in outcomes {
            match outcome {
                TargetStageOutcome::Passed { cached } => {
                    if cached {
                        cached_count += 1;
                    }
                }
                TargetStageOutcome::Failed {
                    failure,
                    log_header,
                    log_body,
                } => {
                    stage_failed = true;
                    log_writer.write_entry(&log_header, &log_body);
                    failures.push(failure);
                }
                TargetStageOutcome::Interrupted(code) => {
                    return Some(code);
                }
            }
        }
    }

    steps.push(VerifyStepReport {
        name: stage_name,
        status: if stage_failed { "failed" } else { "passed" },
        targets_run: Some(total_matched),
        cached: (cached_count > 0).then_some(cached_count),
        reason: None,
        duration_ms: stage_start.elapsed().as_millis() as u64,
    });
    None
}

fn execute_target_stage_task(
    stage_name: &'static str,
    target: &VerifyTarget,
    script: &str,
    bin_hint: &ManagedRuntimeHint,
    workspace_contract: Option<&WorkspaceCacheContract>,
    no_cache: bool,
    signals: &ExecutionSignals,
) -> TargetStageOutcome {
    let empty_tasks = HashMap::new();
    let tasks = target
        .lpm_config
        .as_ref()
        .map_or(&empty_tasks, |cfg| &cfg.tasks);

    let ordered_tasks = match expand_local_task_plan(script, tasks) {
        Ok(list) => list,
        Err(err) => {
            let rerun_argv = build_rerun_argv(target.filter_spec.as_deref(), script, None, &[]);
            let rerun_command = format_rerun_command(&rerun_argv);
            return TargetStageOutcome::Failed {
                failure: VerifyFailure {
                    step: stage_name,
                    package: target.is_workspace_member.then(|| target.name.clone()),
                    script: Some(script.to_string()),
                    exit_code: Some(1),
                    failure_tail: err.to_string(),
                    rerun_command,
                    rerun_argv,
                },
                log_header: format!("{stage_name} ({}:{script})", target.name),
                log_body: err.to_string(),
            };
        }
    };

    let mut target_all_cached = true;
    for task_name in &ordered_tasks {
        if let Err(LpmError::ExitCode(code)) = signals.check() {
            return TargetStageOutcome::Interrupted(code);
        }
        if is_meta_task(task_name, tasks, Some(&target.scripts)) {
            target_all_cached = false;
            continue;
        }

        let is_final = task_name == script;
        let run_result = run_single_task_with_cache(
            target,
            task_name,
            tasks,
            bin_hint,
            workspace_contract,
            no_cache,
        );

        match run_result {
            Ok(cached) => {
                if !cached {
                    target_all_cached = false;
                }
            }
            Err(err) => {
                if let Err(LpmError::ExitCode(code)) = signals.check() {
                    return TargetStageOutcome::Interrupted(code);
                }
                let (exit_code, stdout, stderr) = extract_error_output(&err);
                if matches!(exit_code, Some(130 | 143)) && signals.is_stopped() {
                    return TargetStageOutcome::Interrupted(exit_code.unwrap_or(130));
                }
                let failed_script = if is_final { script } else { task_name.as_str() };
                let rerun_argv =
                    build_rerun_argv(target.filter_spec.as_deref(), failed_script, None, &[]);
                let rerun_command = format_rerun_command(&rerun_argv);
                let tail = compact_failure_tail(&stdout, &stderr).unwrap_or_else(|| {
                    lpm_common::sanitize_terminal_multiline(&err.to_string()).into_owned()
                });
                let full_body = combine_output(&stdout, &stderr);
                return TargetStageOutcome::Failed {
                    failure: VerifyFailure {
                        step: stage_name,
                        package: target.is_workspace_member.then(|| target.name.clone()),
                        script: Some(failed_script.to_string()),
                        exit_code,
                        failure_tail: tail,
                        rerun_command,
                        rerun_argv,
                    },
                    log_header: format!("{stage_name} ({}:{failed_script})", target.name),
                    log_body: if full_body.is_empty() {
                        err.to_string()
                    } else {
                        full_body
                    },
                };
            }
        }
    }

    TargetStageOutcome::Passed {
        cached: target_all_cached && !ordered_tasks.is_empty() && !no_cache,
    }
}

fn expand_local_task_plan(
    root_task: &str,
    tasks: &HashMap<String, lpm_runner::lpm_json::TaskConfig>,
) -> Result<Vec<String>, LpmError> {
    let mut visited = HashSet::new();
    let mut visiting = HashSet::new();
    let mut order = Vec::new();

    fn visit(
        name: &str,
        tasks: &HashMap<String, lpm_runner::lpm_json::TaskConfig>,
        visited: &mut HashSet<String>,
        visiting: &mut HashSet<String>,
        order: &mut Vec<String>,
    ) -> Result<(), LpmError> {
        if visited.contains(name) {
            return Ok(());
        }
        if !visiting.insert(name.to_string()) {
            return Err(LpmError::Task(format!(
                "cyclic local task dependency detected involving '{name}'"
            )));
        }
        if let Some(cfg) = tasks.get(name) {
            for dep in &cfg.depends_on {
                if dep.starts_with('^') {
                    continue;
                }
                visit(dep, tasks, visited, visiting, order)?;
            }
        }
        visiting.remove(name);
        visited.insert(name.to_string());
        order.push(name.to_string());
        Ok(())
    }

    visit(root_task, tasks, &mut visited, &mut visiting, &mut order)?;
    Ok(order)
}

fn run_single_task_with_cache(
    target: &VerifyTarget,
    task_name: &str,
    tasks: &HashMap<String, lpm_runner::lpm_json::TaskConfig>,
    bin_hint: &ManagedRuntimeHint,
    workspace_contract: Option<&WorkspaceCacheContract>,
    no_cache: bool,
) -> Result<bool, LpmError> {
    let env_access = lpm_runner::env_access::EnvAccessScope::current_or_new();
    let _env_binding = env_access.bind();
    let _pinned = lpm_runner::env_access::pin_vault_reads();

    let cache_context =
        if !no_cache && is_task_cached_with_config(task_name, target.lpm_config.as_ref()) {
            prepare_cache_context_with_config(
                &target.dir,
                workspace_contract,
                &[],
                task_name,
                None,
                &[],
                bin_hint,
                target.lpm_config.as_ref(),
                None,
            )?
        } else {
            None
        };
    let _mask_guard = cache_context
        .as_ref()
        .map(crate::commands::run::cache::CacheContext::activate_masking);

    if let Some(ctx) = cache_context.as_ref()
        && try_cache_hit_with_context(&target.dir, ctx)?.is_some()
    {
        return Ok(true);
    }

    let start = Instant::now();
    let task_marker = if cache_context.is_some() {
        Some(watch_task()?)
    } else {
        None
    };

    let output = run_task_buffered_with_config(
        &target.dir,
        task_name,
        &[],
        None,
        tasks,
        bin_hint,
        target.lpm_config.as_ref(),
    )?;

    if let (Some(ctx), Some(marker)) = (cache_context.as_ref(), task_marker.as_ref()) {
        let _ = try_cache_store_with_context(
            CacheStoreRequest {
                task: marker,
                project_dir: &target.dir,
                workspace_contract,
                script_name: task_name,
                env_mode: None,
                extra_args: &[],
                bin_hint,
                duration_ms: start.elapsed().as_millis() as u64,
                stdout: &output.stdout,
                stderr: &output.stderr,
            },
            ctx,
        );
    }

    Ok(false)
}

fn extract_error_output(err: &LpmError) -> (Option<i32>, String, String) {
    match err {
        LpmError::ScriptWithOutput {
            code,
            stdout,
            stderr,
        }
        | LpmError::ScriptPhase {
            code,
            stdout,
            stderr,
            ..
        } => (Some(*code), stdout.clone(), stderr.clone()),
        LpmError::ExitCode(code) => (Some(*code), String::new(), String::new()),
        other => (Some(1), String::new(), other.to_string()),
    }
}

fn is_npm_placeholder_test_script(cmd: &str) -> bool {
    let normalized: String = cmd.split_whitespace().collect::<Vec<_>>().join(" ");
    let lowered = normalized.to_ascii_lowercase();
    matches!(
        lowered.as_str(),
        "echo \"error: no test specified\" && exit 1" | "echo 'error: no test specified' && exit 1"
    )
}

fn combine_output(stdout: &str, stderr: &str) -> String {
    match (stderr.trim().is_empty(), stdout.trim().is_empty()) {
        (false, false) => format!("{stderr}\n{stdout}"),
        (false, true) => stderr.to_string(),
        (true, false) => stdout.to_string(),
        (true, true) => String::new(),
    }
}

fn detect_default_base_ref(workspace_root: &Path) -> Result<String, LpmError> {
    if let Some(origin_head) = git_stdout(
        workspace_root,
        &[
            "symbolic-ref",
            "--quiet",
            "--short",
            "refs/remotes/origin/HEAD",
        ],
    ) && let Some(merge_base) = git_stdout(workspace_root, &["merge-base", "HEAD", &origin_head])
    {
        return Ok(merge_base);
    }
    for candidate in ["origin/main", "origin/master", "main", "master"] {
        if let Some(merge_base) = git_stdout(workspace_root, &["merge-base", "HEAD", candidate]) {
            return Ok(merge_base);
        }
    }
    if git_stdout(
        workspace_root,
        &["rev-parse", "--verify", "--quiet", "HEAD~1"],
    )
    .is_some()
    {
        return Ok("HEAD~1".to_string());
    }
    Err(LpmError::Workspace(
        "cannot determine a default git base ref for `--affected` (no origin/HEAD, main/master, or HEAD~1 found); pass `--base <REF>` explicitly."
            .to_string(),
    ))
}

fn git_command(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("--no-optional-locks")
        .current_dir(dir)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE");
    cmd
}

fn git_stdout(dir: &Path, args: &[&str]) -> Option<String> {
    let bytes = git_stdout_bytes(dir, args)?;
    let text = String::from_utf8_lossy(&bytes);
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn git_stdout_bytes(dir: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let output = git_command(dir).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(output.stdout)
}

fn finish_verify(
    scope: VerifyScope,
    steps: Vec<VerifyStepReport>,
    failures: Vec<VerifyFailure>,
    log_writer: FailureLogWriter,
    total_start: Instant,
    json_output: bool,
) -> Result<(), LpmError> {
    let success = failures.is_empty();
    let log_path = if success { None } else { log_writer.finish() };
    let error = (!success).then(|| {
        let failed_steps: Vec<&str> = steps
            .iter()
            .filter(|s| s.status == "failed")
            .map(|s| s.name)
            .collect();
        format!("verification failed in {}", failed_steps.join(", "))
    });
    let remediation = failures.first().map(|first| VerifyRemediation {
        actor: "agent",
        summary: format!(
            "Fix the failing `{}` verification step and re-run `lpm verify`.",
            first.step
        ),
        command: first.rerun_command.clone(),
    });
    let report = VerifyReport {
        success,
        error,
        error_code: (!success).then_some("verify_failed"),
        scope,
        steps,
        failures,
        log_path,
        remediation,
        duration_ms: total_start.elapsed().as_millis() as u64,
    };

    if json_output {
        let mut value = serde_json::to_value(&report)?;
        lpm_common::secret_mask::mask_json_values_only(&mut value);
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        print_human_verify(&report);
    }

    if success {
        Ok(())
    } else {
        Err(LpmError::ExitCode(1))
    }
}

fn print_human_verify(report: &VerifyReport) {
    for step in &report.steps {
        let icon = match step.status {
            "passed" => install_ui::status_ok("✓"),
            "skipped" => install_ui::dim("⊘"),
            _ => install_ui::red("✗"),
        };
        let detail = match (&step.targets_run, &step.cached, &step.reason) {
            (Some(n), Some(c), _) if *c > 0 => format!(
                "({n} target{}, {c} cached, {}ms)",
                if *n == 1 { "" } else { "s" },
                step.duration_ms
            ),
            (Some(n), _, _) => format!(
                "({n} target{}, {}ms)",
                if *n == 1 { "" } else { "s" },
                step.duration_ms
            ),
            (None, _, Some(reason)) => {
                let masked = lpm_common::secret_mask::mask_active_str(reason);
                format!("({})", sanitize_terminal_inline(&masked))
            }
            (None, _, None) => format!("({}ms)", step.duration_ms),
        };
        println!("  {icon} {} {}", step.name, install_ui::dim(&detail));
    }
    if !report.failures.is_empty() {
        println!();
        for failure in &report.failures {
            let label = match (&failure.package, &failure.script) {
                (Some(pkg), Some(script)) => format!(
                    "{}:{}",
                    sanitize_terminal_inline(pkg),
                    sanitize_terminal_inline(script)
                ),
                (None, Some(script)) => sanitize_terminal_inline(script).into_owned(),
                _ => failure.step.to_string(),
            };
            println!(
                "{} {}:",
                install_ui::red("FAIL"),
                install_ui::yellow(&label)
            );
            let masked_tail = lpm_common::secret_mask::mask_active_str(&failure.failure_tail);
            let sanitized_tail = lpm_common::sanitize_terminal_multiline(&masked_tail);
            for line in sanitized_tail.lines() {
                println!("  {line}");
            }
            println!(
                "  {} {}",
                install_ui::dim("rerun:"),
                sanitize_terminal_inline(&failure.rerun_command)
            );
        }
        if let Some(log_path) = &report.log_path {
            println!(
                "  {} {}",
                install_ui::dim("full log:"),
                sanitize_terminal_inline(log_path)
            );
        }
    }
}
