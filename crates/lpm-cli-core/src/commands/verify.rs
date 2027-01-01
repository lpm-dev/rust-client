//! `lpm verify` — single-command verification pipeline for developers and AI agents.
//!
//! Runs read-only install freshness, typecheck, lint, and test stages over the
//! project or selected/affected workspace packages, printing a compact failure
//! summary (~30 lines max per failing target) while streaming full diagnostics
//! to `.lpm/logs/` when anything fails.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use lpm_common::{LpmError, UsageKind, sanitize_terminal_inline};
use lpm_runner::bin_path::ManagedRuntimeHint;
use lpm_runner::env_access::EnvAccessScope;
use lpm_runner::execution::ExecutionSignals;
use lpm_task::graph::WorkspaceGraph;

use crate::commands::run::cache::{
    CacheLookupOutcome, CacheStoreRequest, CompletedTaskCacheIdentity, TaskDependencyIdentity,
    WorkspaceCacheContract, WorkspaceDependencyIdentities, capture_pre_execution_outputs_for_task,
    complete_task_cache_identity, is_task_cached_with_config, prepare_cache_context_with_config,
    record_uncached_outputs_for_task, resolve_task_dependency_identities,
    try_cache_hit_with_context, try_cache_store_with_context, watch_task,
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
    pub fail_if_no_match: bool,
    pub no_cache: bool,
    pub json: bool,
    pub registry_url: Option<String>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    focus: Option<crate::workspace_focus::WorkspaceFocusEnvelope>,
    scope: VerifyScope,
    steps: Vec<VerifyStepReport>,
    failures: Vec<VerifyFailure>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<serde_json::Value>,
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
    is_workspace_root_non_member: bool,
    scripts: HashMap<String, String>,
    /// `None` means `lpm.json` has not been loaded yet for this member;
    /// `Some(cfg)` is the loaded (and workspace-root-inherited) config.
    loaded_lpm_config: Option<Option<lpm_runner::lpm_json::LpmJsonConfig>>,
}

impl VerifyTarget {
    fn lpm_config(&self) -> Option<&lpm_runner::lpm_json::LpmJsonConfig> {
        self.loaded_lpm_config.as_ref().and_then(Option::as_ref)
    }

    fn has_task(&self, task_name: &str) -> bool {
        self.scripts.contains_key(task_name)
            || self
                .lpm_config()
                .and_then(|cfg| cfg.tasks.get(task_name))
                .is_some_and(|tc| tc.command.is_some() || !tc.depends_on.is_empty())
    }

    fn task_config(&self, task_name: &str) -> Option<&lpm_runner::lpm_json::TaskConfig> {
        self.lpm_config().and_then(|cfg| cfg.tasks.get(task_name))
    }
}

struct VerifyPlan {
    workspace_root: Option<PathBuf>,
    focus: Option<crate::workspace_focus::WorkspaceFocusEnvelope>,
    root_lpm_json: Option<lpm_runner::lpm_json::LpmJsonConfig>,
    targets: Vec<VerifyTarget>,
    selected_indices: Vec<usize>,
    topo_levels: Vec<Vec<usize>>,
    graph_edges: Vec<Vec<usize>>,
    has_selected_workspace_members: bool,
    workspace_member_count: usize,
    scoped_freshness_dirs: Option<Vec<PathBuf>>,
    topo_cycle_error: Option<String>,
}

impl VerifyPlan {
    fn ensure_target_config_loaded(&mut self, idx: usize) -> Result<(), LpmError> {
        if self.targets[idx].loaded_lpm_config.is_some() {
            return Ok(());
        }
        let dir = &self.targets[idx].dir;
        let member_lpm = lpm_runner::lpm_json::read_lpm_json_preserving_typed_errors(dir, |err| {
            LpmError::Task(format!(
                "failed to read {}: {err}",
                dir.join("lpm.json").display()
            ))
        })?;
        let effective = match (self.workspace_root.as_deref(), self.root_lpm_json.as_ref()) {
            (Some(ws_root), Some(root_cfg)) if !lpm_workspace::is_same_directory(ws_root, dir) => {
                lpm_runner::lpm_json::inherit_workspace_root_tasks(
                    ws_root,
                    root_cfg,
                    member_lpm,
                    &self.targets[idx].scripts,
                )
            }
            _ => member_lpm,
        };
        self.targets[idx].loaded_lpm_config = Some(effective);
        Ok(())
    }
}

struct VerifyActiveGuard;

impl Drop for VerifyActiveGuard {
    fn drop(&mut self) {
        lpm_runner::script::set_verify_active_root(None);
    }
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
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let pid = std::process::id();
        for _ in 0..16 {
            let seq = LOG_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
            let file_name = format!("verify-{ts}-{pid}-{seq}.log");
            match lpm_common::project_state::create_project_state_subdir_file(
                &self.root_dir,
                "logs",
                &file_name,
            ) {
                Ok((full_path, file)) => {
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
    lpm_runner::shell::set_strict_scrub_env(false);
    let total_start = Instant::now();
    let workspace = lpm_workspace::discover_workspace(cwd)
        .map_err(|error| LpmError::Workspace(error.to_string()))?;

    let (root_dir, scope, mut plan) = match resolve_verify_plan(cwd, workspace.as_ref(), &options)?
    {
        VerifyPlanResolution::Ready(ready) => *ready,
        VerifyPlanResolution::FocusExcluded { scope, exclusion } => {
            return emit_focus_exclusion_verify(scope, *exclusion, total_start, options.json);
        }
    };

    let mut initial_warnings: Vec<serde_json::Value> = Vec::new();
    if !options.filters.is_empty() && plan.selected_indices.is_empty() {
        let root_name = workspace
            .as_ref()
            .and_then(|ws| ws.root_package.name.as_deref());
        let hint = super::filter::format_no_match_hint_for_sets_with_root(
            &options.filters,
            &[],
            root_name,
        );
        let mut warning = serde_json::json!({
            "code": "no_packages_matched",
            "message": "No packages matched",
            "filters": options.filters,
        });
        if let Some(hint_text) = hint.as_deref() {
            warning["hint"] = serde_json::json!(hint_text);
        }
        if options.fail_if_no_match {
            if options.json {
                let report = VerifyReport {
                    success: false,
                    error: Some(
                        "no workspace packages matched the filter (--fail-if-no-match)".to_string(),
                    ),
                    error_code: Some("no_packages_matched"),
                    focus: plan.focus.clone(),
                    scope,
                    steps: Vec::new(),
                    failures: Vec::new(),
                    warnings: vec![warning],
                    log_path: None,
                    remediation: None,
                    duration_ms: total_start.elapsed().as_millis() as u64,
                };
                let serialized = serde_json::to_string_pretty(&report)?;
                println!("{serialized}");
                return Err(LpmError::ExitCode(1));
            }
            install_ui::warn("No packages matched");
            if let Some(hint_text) = hint {
                eprintln!("\n{hint_text}\n");
            }
            return Err(LpmError::ExitCode(1));
        }
        if !options.json {
            install_ui::warn("No packages matched");
            if let Some(hint_text) = hint {
                eprintln!("\n{hint_text}\n");
            }
        }
        initial_warnings.push(warning);
    }

    if lpm_runner::script::verify_active_matches_root(&root_dir) {
        return Err(LpmError::Task(
            "recursive `lpm verify` invocation detected (LPM_VERIFY_ACTIVE is already set for this project); avoid calling `lpm verify` from a verification script"
                .to_string(),
        ));
    }
    let canon_root = root_dir
        .canonicalize()
        .unwrap_or_else(|_| root_dir.clone())
        .to_string_lossy()
        .into_owned();
    lpm_runner::script::set_verify_active_root(Some(canon_root));
    let _verify_active_guard = VerifyActiveGuard;

    let mut steps = Vec::with_capacity(4);
    let mut failures = Vec::new();
    let mut log_writer = FailureLogWriter::new(root_dir.clone());

    // Stage 1: Install freshness & config/lockfile integrity (read-only).
    let fresh_start = Instant::now();
    match check_install_freshness(
        &root_dir,
        workspace.as_ref(),
        plan.scoped_freshness_dirs.as_deref(),
        options.registry_url.as_deref(),
    ) {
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
                plan.focus.clone(),
                steps,
                failures,
                Vec::new(),
                log_writer,
                total_start,
                options.json,
            );
        }
    }

    // Workspace governance (`lpm workspace check`) when rules are configured
    // in head `lpm.toml` or in the `--affected` baseline commit.
    let mut circular_warn_allowed = false;
    if let Some(ws) = workspace.as_ref() {
        let head_cfg = lpm_cli_config::project_config::load_project_config_dir(&ws.root)?;
        circular_warn_allowed = head_cfg
            .as_ref()
            .and_then(|c| c.workspace.as_ref())
            .and_then(|w| w.rules.as_ref())
            .and_then(|r| r.no_circular_workspace_deps)
            == Some(lpm_cli_config::project_config::WorkspaceRuleSeverity::Warn);
        // Honor `scope.base_ref` for BOTH `"affected"` and `"affected+filter"`
        // so adding `--filter` never disables baseline anti-tampering checks.
        let against_ref = scope.base_ref.as_deref();
        let gov_start = Instant::now();
        let make_gov_rerun_argv = |base: Option<&str>| {
            let mut argv = vec![
                "lpm".to_string(),
                "workspace".to_string(),
                "check".to_string(),
            ];
            if let Some(base_ref) = base {
                argv.push("--against".to_string());
                argv.push(base_ref.to_string());
            }
            argv.push("--json".to_string());
            argv
        };
        let gov_outcome =
            match crate::commands::workspace_check::prepare_workspace_governance_for_verify(
                ws,
                head_cfg.as_ref(),
                against_ref,
            ) {
                Ok(Some(prepared)) => Some(
                    crate::commands::workspace_check::evaluate_prepared_workspace_check(
                        ws,
                        head_cfg.as_ref(),
                        prepared,
                    ),
                ),
                Ok(None) => None,
                Err(err) => Some(Err(err)),
            };
        if let Some(result) = gov_outcome {
            match result {
                Ok(gov_report) if gov_report.success => {
                    let warn_reason =
                        crate::commands::workspace_check::format_governance_warnings(&gov_report);
                    steps.push(VerifyStepReport {
                        name: "workspace_governance",
                        status: "passed",
                        targets_run: None,
                        cached: None,
                        reason: warn_reason,
                        duration_ms: gov_start.elapsed().as_millis() as u64,
                    });
                }
                Ok(gov_report) => {
                    let tail = crate::commands::workspace_check::format_compact_governance_failure(
                        &gov_report,
                    );
                    let reason = gov_report
                        .error
                        .unwrap_or_else(|| "workspace governance check failed".to_string());
                    let rerun_argv = make_gov_rerun_argv(against_ref);
                    let rerun_command = format_rerun_command(&rerun_argv);
                    log_writer.write_entry("workspace_governance", &tail);
                    failures.push(VerifyFailure {
                        step: "workspace_governance",
                        package: None,
                        script: None,
                        exit_code: Some(1),
                        failure_tail: tail,
                        rerun_command,
                        rerun_argv,
                    });
                    steps.push(VerifyStepReport {
                        name: "workspace_governance",
                        status: "failed",
                        targets_run: None,
                        cached: None,
                        reason: Some(reason),
                        duration_ms: gov_start.elapsed().as_millis() as u64,
                    });
                    return finish_verify(
                        scope,
                        plan.focus.clone(),
                        steps,
                        failures,
                        Vec::new(),
                        log_writer,
                        total_start,
                        options.json,
                    );
                }
                Err(err) => {
                    let reason = err.to_string();
                    let rerun_argv = make_gov_rerun_argv(against_ref);
                    let rerun_command = format_rerun_command(&rerun_argv);
                    log_writer.write_entry("workspace_governance", &reason);
                    failures.push(VerifyFailure {
                        step: "workspace_governance",
                        package: None,
                        script: None,
                        exit_code: Some(1),
                        failure_tail: reason.clone(),
                        rerun_command,
                        rerun_argv,
                    });
                    steps.push(VerifyStepReport {
                        name: "workspace_governance",
                        status: "failed",
                        targets_run: None,
                        cached: None,
                        reason: Some(reason),
                        duration_ms: gov_start.elapsed().as_millis() as u64,
                    });
                    return finish_verify(
                        scope,
                        plan.focus.clone(),
                        steps,
                        failures,
                        Vec::new(),
                        log_writer,
                        total_start,
                        options.json,
                    );
                }
            }
        }
    }

    if !circular_warn_allowed && let Some(cycle_err) = plan.topo_cycle_error.take() {
        return Err(LpmError::Workspace(cycle_err));
    }

    // Lazily expand all 3 stage plans so only selected + traversed `^task`
    // members have their `lpm.json` parsed, runtimes probed, and cache checked.
    let stage_specs: [(&'static str, &[&str]); 3] = [
        ("typecheck", &["typecheck", "check"]),
        ("lint", &["lint"]),
        ("test", &["test"]),
    ];
    let mut stage_expansions = Vec::with_capacity(stage_specs.len());
    for &(stage_name, candidate_scripts) in &stage_specs {
        stage_expansions.push((
            stage_name,
            expand_stage_plan(stage_name, candidate_scripts, &mut plan)?,
        ));
    }

    let mut scheduled_members = vec![false; plan.targets.len()];
    for (_, expansion) in &stage_expansions {
        for (idx, tasks) in expansion.scheduled_tasks.iter().enumerate() {
            if !tasks.is_empty() {
                scheduled_members[idx] = true;
            }
        }
    }

    if let Some(ws) = workspace.as_ref() {
        let resolver = lpm_runner::lpm_json::WorkspaceEnvContractResolver::new(ws);
        for (idx, &scheduled) in scheduled_members.iter().enumerate() {
            if !scheduled {
                continue;
            }
            let current = plan.targets[idx].loaded_lpm_config.take().flatten();
            let composed = resolver
                .apply(&plan.targets[idx].dir, current)
                .map_err(LpmError::EnvValidation)?;
            plan.targets[idx].loaded_lpm_config = Some(composed);
        }
    }

    let root_hint = Arc::new(
        match crate::commands::run::try_prepare_runtime_sync(&root_dir, options.json)? {
            Some(hint) => hint,
            None => crate::commands::run::prepare_runtime(&root_dir, options.json).await?,
        },
    );
    let target_bin_hints = prepare_target_runtime_hints(
        &root_dir,
        workspace.as_ref(),
        &plan,
        &scheduled_members,
        &root_hint,
        options.json,
    )
    .await?;

    let concurrency = lpm_cli_config::workspace_concurrency_config::resolve_workspace_concurrency(
        &root_dir, None,
    )?
    .get();

    let mut no_cache = options.no_cache;
    let has_cached_task = stage_expansions.iter().any(|(_, expansion)| {
        expansion
            .scheduled_tasks
            .iter()
            .enumerate()
            .any(|(idx, scheduled)| {
                let target = &plan.targets[idx];
                let Some(cfg) = target.lpm_config() else {
                    return false;
                };
                if scheduled
                    .iter()
                    .any(|task| is_task_cached_with_config(task, Some(cfg)))
                {
                    return true;
                }
                // Also inspect local prerequisite tasks reachable from scheduled tasks.
                lpm_runner::task_graph::task_schedule(&target.scripts, &cfg.tasks, scheduled)
                    .ok()
                    .is_some_and(|sched| {
                        sched
                            .sequential
                            .iter()
                            .any(|task| is_task_cached_with_config(task, Some(cfg)))
                    })
            })
    });
    let workspace_contract = if no_cache || !has_cached_task || workspace.is_none() {
        None
    } else {
        WorkspaceCacheContract::for_cached_run(&root_dir, &mut no_cache)
    };

    let focus_envelope = plan.focus.clone();
    let json_output = options.json;
    let stage_result = tokio::task::spawn_blocking(move || {
        let signals = ExecutionSignals::new()?;
        let env_access = EnvAccessScope::current_or_new();
        let log_writer = Mutex::new(log_writer);
        let mut stage_steps = Vec::with_capacity(3);
        let mut stage_failures = Vec::new();
        let mut stage_warnings = Vec::new();
        let mut interrupted_code: Option<i32> = None;

        for (stage_name, expansion) in stage_expansions {
            if let Err(LpmError::ExitCode(code)) = signals.check() {
                interrupted_code = Some(code);
                break;
            }
            if env_access.check().is_err() {
                break;
            }
            if let Some(code) = run_script_stage(
                stage_name,
                expansion,
                &plan,
                &target_bin_hints,
                workspace_contract.as_ref(),
                no_cache,
                json_output,
                concurrency,
                &signals,
                &env_access,
                &mut stage_steps,
                &mut stage_failures,
                &mut stage_warnings,
                &log_writer,
            ) {
                interrupted_code = Some(code);
                break;
            }
        }
        if interrupted_code.is_none()
            && let Err(LpmError::ExitCode(code)) = signals.check()
        {
            interrupted_code = Some(code);
        }
        let log_writer = log_writer
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if interrupted_code.is_none() {
            env_access.check()?;
        }
        Ok::<_, LpmError>((
            stage_steps,
            stage_failures,
            stage_warnings,
            log_writer,
            interrupted_code,
        ))
    })
    .await
    .map_err(|err| LpmError::Internal(format!("verify stage worker panicked: {err}")))??;

    let (stage_steps, stage_failures, stage_warnings, log_writer, interrupted_code) = stage_result;
    if let Some(code) = interrupted_code {
        return Err(LpmError::ExitCode(code));
    }
    steps.extend(stage_steps);
    failures.extend(stage_failures);
    initial_warnings.extend(stage_warnings);

    finish_verify(
        scope,
        focus_envelope,
        steps,
        failures,
        initial_warnings,
        log_writer,
        total_start,
        options.json,
    )
}

async fn prepare_target_runtime_hints(
    root_dir: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
    plan: &VerifyPlan,
    scheduled_members: &[bool],
    root_hint: &Arc<ManagedRuntimeHint>,
    json_output: bool,
) -> Result<Vec<Arc<ManagedRuntimeHint>>, LpmError> {
    let mut hints = vec![Arc::clone(root_hint); plan.targets.len()];
    let Some(ws) = workspace else {
        return Ok(hints);
    };

    let has_any_node_engine = ws.root_package.engines.contains_key("node")
        || ws.members.iter().enumerate().any(|(idx, member)| {
            scheduled_members.get(idx).copied().unwrap_or(false)
                && member.package.engines.contains_key("node")
        });
    let engine_strict = if has_any_node_engine {
        crate::engine_strict_config::resolve_for_root_in_dir(false, &ws.root, &ws.root_package)
    } else {
        true
    };

    let mut node_versions = crate::engine_check::path_node_versions();
    let mut bun_versions = lpm_runtime::effective::PathBunVersionCache::default();
    let root_dev_engine_constraints =
        lpm_runtime::detect::detect_dev_engine_runtime_constraints(&ws.root, None)?;
    let mut cached_locked_runtimes: Option<
        std::collections::BTreeMap<lpm_runtime::detect::RuntimeKind, lpm_runtime::LockedRuntimePin>,
    > = None;
    let mut cached_root_selectors: Option<Vec<lpm_runtime::detect::DetectedRuntimeVersion>> = None;

    for (idx, hint_slot) in hints
        .iter_mut()
        .enumerate()
        .take(plan.workspace_member_count)
    {
        if !scheduled_members.get(idx).copied().unwrap_or(false) {
            continue;
        }
        let member_dir = &plan.targets[idx].dir;
        let member_engine_requirements = crate::engine_check::workspace_node_engine_requirements(
            &ws.root_package,
            Some(&ws.members[idx].package),
            engine_strict,
        );
        let member_selectors = lpm_runtime::detect::detect_runtime_versions(member_dir)?;
        let member_has_local_lock = member_dir.join(lpm_lockfile::LOCKFILE_NAME).is_file();
        if !member_selectors.is_empty() {
            let member_owned_locked;
            let locked_runtimes = if member_has_local_lock {
                member_owned_locked =
                    crate::commands::run::load_locked_runtimes_for_project(member_dir)?;
                &member_owned_locked
            } else {
                match cached_locked_runtimes.as_ref() {
                    Some(cached) => cached,
                    None => {
                        let loaded =
                            crate::commands::run::load_locked_runtimes_for_project(root_dir)?;
                        cached_locked_runtimes.insert(loaded)
                    }
                }
            };
            let member_hint = crate::commands::run::ensure_member_runtimes_with_root(
                member_dir,
                root_dir,
                member_selectors,
                root_hint.as_ref(),
                locked_runtimes,
                Some(&root_dev_engine_constraints),
                None,
                &mut cached_root_selectors,
                &mut node_versions,
                &mut bun_versions,
            )
            .await?;
            *hint_slot = Arc::new(member_hint);
            crate::commands::run::validate_runtime_requirements_with_cache_and_root_constraints(
                member_dir,
                hint_slot.as_ref(),
                json_output,
                &mut node_versions,
                &mut bun_versions,
                &member_engine_requirements,
                &root_dev_engine_constraints,
            )?;
        } else {
            if member_has_local_lock {
                let member_locked =
                    crate::commands::run::load_locked_runtimes_for_project(member_dir)?;
                crate::commands::run::verify_runtime_hint_against_locked(
                    root_dir,
                    &[],
                    root_hint.as_ref(),
                    &member_locked,
                    &mut cached_root_selectors,
                )?;
            }
            crate::commands::run::validate_runtime_requirements_with_cache_and_root_constraints(
                member_dir,
                root_hint.as_ref(),
                json_output,
                &mut node_versions,
                &mut bun_versions,
                &member_engine_requirements,
                &root_dev_engine_constraints,
            )?;
        }
    }

    Ok(hints)
}

enum VerifyPlanResolution {
    Ready(Box<(PathBuf, VerifyScope, VerifyPlan)>),
    FocusExcluded {
        scope: VerifyScope,
        exclusion: Box<crate::workspace_focus::FocusExclusionError>,
    },
}

fn emit_focus_exclusion_verify(
    scope: VerifyScope,
    exclusion: crate::workspace_focus::FocusExclusionError,
    total_start: Instant,
    json_output: bool,
) -> Result<(), LpmError> {
    let report = VerifyReport {
        success: false,
        error: Some(exclusion.message.clone()),
        error_code: Some(crate::workspace_focus::FOCUS_EXCLUDES_TARGET_CODE),
        focus: Some(exclusion.focus),
        scope,
        steps: Vec::new(),
        failures: Vec::new(),
        warnings: Vec::new(),
        log_path: None,
        remediation: Some(VerifyRemediation {
            actor: "agent",
            summary: format!(
                "Expand worktree focus to cover excluded target(s) ({}) and re-run `lpm verify`.",
                exclusion.excluded_paths.join(", ")
            ),
            command: exclusion.expand_command.clone(),
        }),
        duration_ms: total_start.elapsed().as_millis() as u64,
    };

    if json_output {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        install_ui::failed_untrusted(&exclusion.message);
    }

    Err(LpmError::ExitCode(1))
}

fn resolve_verify_plan(
    cwd: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
    options: &VerifyOptions,
) -> Result<VerifyPlanResolution, LpmError> {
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
        let lpm_config = lpm_runner::lpm_json::read_lpm_json_for_task(&project_dir)?;
        let target = VerifyTarget {
            name: name.clone(),
            filter_spec: None,
            dir: project_dir.clone(),
            is_workspace_member: false,
            is_workspace_root_non_member: false,
            scripts: pkg.scripts,
            loaded_lpm_config: Some(lpm_config),
        };
        return Ok(VerifyPlanResolution::Ready(Box::new((
            project_dir,
            VerifyScope {
                mode: "project",
                base_ref: None,
                targets: vec![name],
            },
            VerifyPlan {
                workspace_root: None,
                focus: None,
                root_lpm_json: None,
                targets: vec![target],
                selected_indices: vec![0],
                topo_levels: vec![vec![0]],
                graph_edges: vec![Vec::new()],
                has_selected_workspace_members: false,
                workspace_member_count: 0,
                scoped_freshness_dirs: None,
                topo_cycle_error: None,
            },
        ))));
    }

    let ws = workspace.expect("workspace checked above");
    if options.base.is_some() && options.affected.is_none() {
        return Err(LpmError::Usage {
            kind: UsageKind::InvalidValue,
            message: "`--base` requires `--affected`".to_string(),
        });
    }

    let graph = WorkspaceGraph::from_workspace(ws);
    let focus = crate::workspace_focus::resolve_workspace_focus(ws, &graph)?;
    let root_lpm_json = crate::commands::run::read_workspace_root_tasks_config(&ws.root)?;
    let (raw_topo_levels, topo_cycle_error) = match graph.topological_levels() {
        Ok(levels) => (levels, None),
        Err(error) => (
            graph.condensation_topological_levels(),
            Some(error.to_string()),
        ),
    };

    let mut name_counts: HashMap<&str, usize> = HashMap::with_capacity(graph.members.len());
    for member in &graph.members {
        *name_counts.entry(member.name.as_str()).or_default() += 1;
    }

    let (mode, base_ref, selected_set, affected_seeds, include_root_candidate): (
        &'static str,
        Option<String>,
        HashSet<usize>,
        Option<HashSet<usize>>,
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
        let seeds = crate::workspace_focus::minimal_affected_seeds(&graph, &affected_set);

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
            (
                "affected+filter",
                Some(resolved_ref),
                intersected,
                Some(seeds),
                false,
            )
        } else {
            (
                "affected",
                Some(resolved_ref),
                affected_set,
                Some(seeds),
                root_changed,
            )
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
        ("filter", None, filter_set, None, false)
    } else if focus.active {
        ("focus", None, focus.member_indices.clone(), None, true)
    } else {
        ("all", None, (0..graph.members.len()).collect(), None, true)
    };

    if let Err(exclusion) = crate::workspace_focus::check_targets_within_focus(
        ws,
        &graph,
        &focus,
        &selected_set,
        affected_seeds.as_ref(),
        mode == "all",
    ) {
        let mut target_names: Vec<String> = selected_set
            .iter()
            .filter_map(|&idx| graph.members.get(idx).map(|m| m.name.clone()))
            .collect();
        target_names.sort();
        return Ok(VerifyPlanResolution::FocusExcluded {
            scope: VerifyScope {
                mode,
                base_ref,
                targets: target_names,
            },
            exclusion,
        });
    }

    let member_count = ws.members.len();
    let mut targets = Vec::with_capacity(member_count + 1);
    for idx in 0..member_count {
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
        targets.push(VerifyTarget {
            name: member_name,
            filter_spec,
            dir: member.path.clone(),
            is_workspace_member: true,
            is_workspace_root_non_member: false,
            scripts: member.package.scripts.clone(),
            loaded_lpm_config: None,
        });
    }

    let mut topo_levels: Vec<Vec<usize>> = Vec::with_capacity(raw_topo_levels.len() + 1);
    let mut selected_indices = Vec::new();
    let mut target_names = Vec::new();
    for mut level in raw_topo_levels {
        level.sort_by(|&a, &b| {
            ws.members[a]
                .path
                .cmp(&ws.members[b].path)
                .then_with(|| graph.members[a].name.cmp(&graph.members[b].name))
        });
        for &idx in &level {
            if selected_set.contains(&idx) {
                selected_indices.push(idx);
                target_names.push(targets[idx].name.clone());
            }
        }
        topo_levels.push(level);
    }

    let has_selected_workspace_members = !selected_indices.is_empty();
    let mut graph_edges = graph.edges;
    let mut include_root_in_scope = false;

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
                is_workspace_root_non_member: true,
                scripts: ws.root_package.scripts.clone(),
                loaded_lpm_config: Some(root_lpm_json.clone()),
            };
            if target_has_any_verify_stage(&root_target, has_selected_workspace_members) {
                let root_idx = targets.len();
                target_names.push(root_target.name.clone());
                targets.push(root_target);
                selected_indices.push(root_idx);
                topo_levels.push(vec![root_idx]);
                graph_edges.push(Vec::new());
                include_root_in_scope = true;
            }
        }
    }

    // For filtered / affected runs, scope install freshness to the selected
    // members and their transitive workspace dependency closure (plus root when
    // root itself is selected) so `lpm install --filter @app && lpm verify --filter @app` passes.
    let scoped_freshness_dirs = if mode == "all" {
        None
    } else {
        let mut closure_seen = HashSet::new();
        let mut queue = VecDeque::new();
        let mut dirs = Vec::new();
        if include_root_in_scope {
            dirs.push(ws.root.clone());
        }
        for &idx in &selected_indices {
            if idx < member_count && closure_seen.insert(idx) {
                queue.push_back(idx);
            }
        }
        while let Some(idx) = queue.pop_front() {
            dirs.push(targets[idx].dir.clone());
            for &up_idx in &graph_edges[idx] {
                if up_idx < member_count && closure_seen.insert(up_idx) {
                    queue.push_back(up_idx);
                }
            }
        }
        Some(dirs)
    };

    Ok(VerifyPlanResolution::Ready(Box::new((
        ws.root.clone(),
        VerifyScope {
            mode,
            base_ref,
            targets: target_names,
        },
        VerifyPlan {
            workspace_root: Some(ws.root.clone()),
            focus: Some(focus.to_envelope()),
            root_lpm_json,
            targets,
            selected_indices,
            topo_levels,
            graph_edges,
            has_selected_workspace_members,
            workspace_member_count: member_count,
            scoped_freshness_dirs,
            topo_cycle_error,
        },
    ))))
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
    .map_err(|err| match err {
        lpm_task::affected::AffectedError::BaseRefNotFound { base_ref, detail } => {
            LpmError::AffectedBaseNotFound { base_ref, detail }
        }
        lpm_task::affected::AffectedError::Other(msg) => LpmError::Workspace(msg),
    })
}

fn check_install_freshness(
    root_dir: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
    scoped_targets: Option<&[PathBuf]>,
    lpm_registry_url: Option<&str>,
) -> Result<(), (String, Vec<String>)> {
    if let Err(err) = lpm_cli_config::project_config::validate_project_toml_dir(root_dir) {
        return Err((
            err.to_string(),
            vec!["lpm".into(), "schema".into(), "lpm.toml".into()],
        ));
    }

    let install_argv = || vec!["lpm".into(), "install".into()];

    let has_pending_recovery = if let Some(scoped) = scoped_targets {
        scoped
            .iter()
            .any(|dir| crate::install_recovery::pending(dir))
    } else {
        crate::install_recovery::pending(root_dir)
            || workspace.is_some_and(|ws| {
                ws.members
                    .iter()
                    .any(|m| crate::install_recovery::pending(&m.path))
            })
    };
    if has_pending_recovery {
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
        if !crate::verify_deps::is_install_fresh_read_only(
            root_dir,
            workspace,
            &validated,
            scoped_targets,
            lpm_registry_url,
        ) {
            return Err((
                "installed dependencies are missing or out of sync with package.json and lpm.lock."
                    .to_string(),
                install_argv(),
            ));
        }
    } else if project_declares_any_deps(root_dir, workspace, scoped_targets) {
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
    scoped_targets: Option<&[PathBuf]>,
) -> bool {
    let pkg_has_deps = |pkg: &lpm_workspace::PackageJson| {
        !pkg.dependencies.is_empty()
            || !pkg.dev_dependencies.is_empty()
            || !pkg.optional_dependencies.is_empty()
    };
    if let Some(scoped) = scoped_targets {
        return scoped.iter().any(|dir| {
            lpm_workspace::read_package_json(&dir.join("package.json"))
                .ok()
                .is_some_and(|pkg| pkg_has_deps(&pkg))
        });
    }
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

fn target_has_any_verify_stage(target: &VerifyTarget, skip_root_lpm_delegation: bool) -> bool {
    pick_stage_task(
        target,
        "typecheck",
        &["typecheck", "check"],
        skip_root_lpm_delegation,
    )
    .is_some()
        || pick_stage_task(target, "lint", &["lint"], skip_root_lpm_delegation).is_some()
        || pick_stage_task(target, "test", &["test"], skip_root_lpm_delegation).is_some()
}

/// Returns true only when a root workspace script fans out across workspace
/// members (e.g. `lpm verify`, `lpm run --all test`, `lpm test --filter ...`)
/// rather than running root-specific work like `lpm run integration` or `lpm exec vitest`.
pub(crate) fn script_delegates_to_workspace_fanout(cmd: &str) -> bool {
    let tokens: Vec<&str> = cmd.split_whitespace().collect();
    let Some(lpm_pos) = tokens.iter().position(|tok| {
        let trimmed = tok.trim_matches(|c| c == '"' || c == '\'');
        let basename = std::path::Path::new(trimmed)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(trimmed);
        let lower = basename.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "lpm" | "lpm.cmd" | "lpm.exe" | "lpm-rs" | "lpm-rs.exe"
        )
    }) else {
        return false;
    };
    let rest = &tokens[lpm_pos + 1..];
    let Some(&subcmd) = rest.first() else {
        return false;
    };
    if subcmd == "verify" {
        return true;
    }
    rest.iter().any(|tok| {
        matches!(
            *tok,
            "--all" | "--recursive" | "-r" | "--filter" | "--affected"
        ) || tok.starts_with("--filter=")
            || tok.starts_with("--affected=")
    })
}

/// Returns true when a root workspace script delegates execution to an external
/// monorepo task orchestrator or workspace fan-out CLI (`turbo`, `nx`,
/// `pnpm -r`/`--filter`, `yarn workspaces`, `npm --workspaces`/`-ws`, `lerna run`).
pub(crate) fn script_delegates_to_external_workspace_orchestrator(cmd: &str) -> bool {
    for segment in split_shell_command_segments(cmd) {
        if segment_delegates_to_external_workspace_orchestrator(&segment) {
            return true;
        }
    }
    false
}

pub(crate) fn script_delegates_to_any_workspace_fanout(cmd: &str) -> bool {
    script_delegates_to_workspace_fanout(cmd)
        || script_delegates_to_external_workspace_orchestrator(cmd)
}

fn split_shell_command_segments(cmd: &str) -> Vec<Vec<String>> {
    let mut segments = Vec::new();
    let mut current_seg = Vec::new();
    let mut current_tok = String::new();
    let mut chars = cmd.chars().peekable();
    let mut quote: Option<char> = None;

    let flush_token = |seg: &mut Vec<String>, tok: &mut String| {
        if !tok.is_empty() {
            seg.push(std::mem::take(tok));
        }
    };
    let flush_segment = |segs: &mut Vec<Vec<String>>, seg: &mut Vec<String>| {
        if !seg.is_empty() {
            segs.push(std::mem::take(seg));
        }
    };

    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            if ch == '\\' && q == '"' {
                // Only unescape `\"` and `\\` inside double quotes so Windows
                // paths like `"C:\Program Files\node_modules\.bin\turbo.cmd"`
                // retain their path separators.
                if let Some(&next) = chars.peek()
                    && matches!(next, '"' | '\\')
                {
                    chars.next();
                    current_tok.push(next);
                } else {
                    current_tok.push('\\');
                }
            } else if ch == q {
                quote = None;
            } else {
                current_tok.push(ch);
            }
            continue;
        }
        match ch {
            '\'' | '"' => {
                quote = Some(ch);
            }
            '\\' => {
                // Preserve backslashes in Windows paths (e.g. `.\node_modules\.bin\turbo.cmd`)
                // while still unescaping shell metacharacters and whitespace.
                if let Some(&next) = chars.peek()
                    && matches!(next, ' ' | '\t' | ';' | '&' | '|' | '"' | '\'')
                {
                    chars.next();
                    current_tok.push(next);
                } else {
                    current_tok.push('\\');
                }
            }
            c if c.is_whitespace() => {
                flush_token(&mut current_seg, &mut current_tok);
                if c == '\n' {
                    flush_segment(&mut segments, &mut current_seg);
                }
            }
            ';' => {
                flush_token(&mut current_seg, &mut current_tok);
                flush_segment(&mut segments, &mut current_seg);
            }
            '&' | '|' => {
                flush_token(&mut current_seg, &mut current_tok);
                if chars.peek() == Some(&ch) {
                    chars.next();
                }
                flush_segment(&mut segments, &mut current_seg);
            }
            _ => current_tok.push(ch),
        }
    }
    flush_token(&mut current_seg, &mut current_tok);
    flush_segment(&mut segments, &mut current_seg);
    segments
}

fn is_env_assignment_token(tok: &str) -> bool {
    let Some((name, _)) = tok.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !name.as_bytes()[0].is_ascii_digit()
}

fn normalize_command_basename(tok: &str) -> String {
    let basename = tok.rsplit(['/', '\\']).next().unwrap_or(tok);
    let lower = basename.to_ascii_lowercase();
    for suffix in [".cmd", ".exe", ".ps1", ".bat"] {
        if let Some(stripped) = lower.strip_suffix(suffix) {
            return stripped.to_string();
        }
    }
    lower
}

fn strip_version_spec_for_orchestrator(bin: &str) -> &str {
    bin.split_once('@')
        .filter(|(name, ver)| !name.is_empty() && !ver.is_empty())
        .map_or(bin, |(name, _)| name)
}

fn is_orchestrator_binary(tok: &str) -> bool {
    let bin = normalize_command_basename(tok);
    matches!(
        strip_version_spec_for_orchestrator(&bin),
        "turbo" | "nx" | "lerna"
    )
}

fn skip_leading_flags_until_positional(
    tokens: &[String],
    mut idx: usize,
    value_flags: &[&str],
) -> Option<usize> {
    while idx < tokens.len() {
        let tok = tokens[idx].as_str();
        if tok == "--" {
            return Some(idx + 1);
        }
        if !tok.starts_with('-') {
            return Some(idx);
        }
        if value_flags.contains(&tok) {
            idx += 2;
        } else {
            idx += 1;
        }
    }
    None
}

fn segment_delegates_to_external_workspace_orchestrator(tokens: &[String]) -> bool {
    let mut idx = 0usize;
    loop {
        while idx < tokens.len() && is_env_assignment_token(&tokens[idx]) {
            idx += 1;
        }
        if idx >= tokens.len() {
            return false;
        }
        let bin = normalize_command_basename(&tokens[idx]);
        let unwrapped_bin = strip_version_spec_for_orchestrator(&bin);
        match unwrapped_bin {
            "env" | "cross-env" => {
                idx += 1;
                while idx < tokens.len()
                    && (tokens[idx].starts_with('-') || is_env_assignment_token(&tokens[idx]))
                {
                    if tokens[idx] == "--" {
                        idx += 1;
                        break;
                    }
                    idx += 1;
                }
            }
            "dotenv" | "dotenv-cli" | "dotenvx" => {
                idx += 1;
                if unwrapped_bin == "dotenvx" && tokens.get(idx).is_some_and(|tok| tok == "run") {
                    idx += 1;
                }
                while idx < tokens.len() {
                    let tok = tokens[idx].as_str();
                    if tok == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(tok, "-e" | "-f" | "-v" | "-p" | "--env-file" | "--path") {
                        idx += 2;
                        continue;
                    }
                    if tok.starts_with('-') {
                        idx += 1;
                        continue;
                    }
                    break;
                }
            }
            "corepack" => {
                idx += 1;
            }
            "npx" | "pnpx" | "bunx" | "lpx" => {
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    let tok = tokens[idx].as_str();
                    if tok == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(tok, "-p" | "--package" | "-c" | "--call") {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
            }
            "lpm" | "lpm-rs" => {
                if tokens
                    .get(idx + 1)
                    .is_some_and(|sub| matches!(sub.as_str(), "exec" | "dlx"))
                {
                    idx = match skip_leading_flags_until_positional(
                        tokens,
                        idx + 2,
                        &["--env", "--package", "-p"],
                    ) {
                        Some(next) => next,
                        None => return false,
                    };
                } else {
                    return false;
                }
            }
            "pnpm" => {
                let mut cur = idx + 1;
                while cur < tokens.len() {
                    let tok = tokens[cur].as_str();
                    if tok == "--" {
                        return false;
                    }
                    if !tok.starts_with('-') {
                        break;
                    }
                    if matches!(tok, "-r" | "--recursive" | "--filter" | "-F")
                        || tok.starts_with("--filter=")
                    {
                        return true;
                    }
                    if matches!(
                        tok,
                        "-C" | "--dir" | "--workspace-concurrency" | "--reporter"
                    ) {
                        cur += 2;
                    } else {
                        cur += 1;
                    }
                }
                let Some(sub) = tokens.get(cur) else {
                    return false;
                };
                match sub.as_str() {
                    "recursive" => return true,
                    "exec" | "dlx" => {
                        idx = match skip_leading_flags_until_positional(
                            tokens,
                            cur + 1,
                            &["--package", "-p"],
                        ) {
                            Some(next) => next,
                            None => return false,
                        };
                    }
                    "run" => {
                        let mut run_idx = cur + 1;
                        while run_idx < tokens.len() {
                            let tok = tokens[run_idx].as_str();
                            if tok == "--" {
                                return false;
                            }
                            if !tok.starts_with('-') {
                                break;
                            }
                            if matches!(tok, "-r" | "--recursive" | "--filter" | "-F")
                                || tok.starts_with("--filter=")
                            {
                                return true;
                            }
                            if matches!(
                                tok,
                                "-C" | "--dir" | "--workspace-concurrency" | "--reporter"
                            ) {
                                run_idx += 2;
                            } else {
                                run_idx += 1;
                            }
                        }
                        return tokens
                            .get(run_idx)
                            .is_some_and(|script| is_orchestrator_binary(script));
                    }
                    _ if is_orchestrator_binary(sub) => {
                        idx = cur;
                    }
                    _ => return false,
                }
            }
            "yarn" => {
                let mut cur = idx + 1;
                while cur < tokens.len() {
                    let tok = tokens[cur].as_str();
                    if tok == "--" {
                        return false;
                    }
                    if !tok.starts_with('-') {
                        break;
                    }
                    if matches!(tok, "--cwd") {
                        cur += 2;
                    } else {
                        cur += 1;
                    }
                }
                let Some(sub) = tokens.get(cur) else {
                    return false;
                };
                match sub.as_str() {
                    "workspaces" => return true,
                    "exec" | "dlx" => {
                        idx = match skip_leading_flags_until_positional(
                            tokens,
                            cur + 1,
                            &["-p", "--package"],
                        ) {
                            Some(next) => next,
                            None => return false,
                        };
                    }
                    "run" => {
                        let mut run_idx = cur + 1;
                        while run_idx < tokens.len() {
                            let tok = tokens[run_idx].as_str();
                            if tok == "--" {
                                return false;
                            }
                            if !tok.starts_with('-') {
                                break;
                            }
                            run_idx += 1;
                        }
                        return tokens
                            .get(run_idx)
                            .is_some_and(|script| is_orchestrator_binary(script));
                    }
                    _ if is_orchestrator_binary(sub) => {
                        idx = cur;
                    }
                    _ => return false,
                }
            }
            "npm" => {
                let mut cur = idx + 1;
                let mut saw_sub = false;
                while cur < tokens.len() {
                    let tok = tokens[cur].as_str();
                    if tok == "--" {
                        return false;
                    }
                    if matches!(tok, "--workspaces" | "-ws" | "--workspace" | "-w")
                        || tok.starts_with("--workspace=")
                    {
                        return true;
                    }
                    if !saw_sub && !tok.starts_with('-') {
                        if tok == "exec" {
                            let mut exec_cur = cur + 1;
                            let mut next_idx = None;
                            while exec_cur < tokens.len() {
                                let exec_tok = tokens[exec_cur].as_str();
                                if exec_tok == "--" {
                                    if next_idx.is_none() {
                                        next_idx = Some(exec_cur + 1);
                                    }
                                    break;
                                }
                                if matches!(exec_tok, "--workspaces" | "-ws" | "--workspace" | "-w")
                                    || exec_tok.starts_with("--workspace=")
                                {
                                    return true;
                                }
                                if !exec_tok.starts_with('-') {
                                    if next_idx.is_none() {
                                        next_idx = Some(exec_cur);
                                    }
                                    exec_cur += 1;
                                    continue;
                                }
                                if matches!(exec_tok, "-p" | "--package" | "-c" | "--call") {
                                    exec_cur += 2;
                                } else {
                                    exec_cur += 1;
                                }
                            }
                            idx = match next_idx {
                                Some(next) => next,
                                None => return false,
                            };
                            break;
                        }
                        saw_sub = true;
                    }
                    cur += 1;
                }
                if !saw_sub && cur < tokens.len() {
                    continue;
                }
                return false;
            }
            "bun" => {
                let mut cur = idx + 1;
                while cur < tokens.len() {
                    let tok = tokens[cur].as_str();
                    if tok == "--" {
                        return false;
                    }
                    if !tok.starts_with('-') {
                        break;
                    }
                    if tok == "--filter" || tok.starts_with("--filter=") {
                        return true;
                    }
                    if matches!(tok, "--cwd") {
                        cur += 2;
                    } else {
                        cur += 1;
                    }
                }
                let Some(sub) = tokens.get(cur) else {
                    return false;
                };
                match sub.as_str() {
                    "x" => {
                        idx = match skip_leading_flags_until_positional(tokens, cur + 1, &[]) {
                            Some(next) => next,
                            None => return false,
                        };
                    }
                    "run" => {
                        let mut run_idx = cur + 1;
                        while run_idx < tokens.len() {
                            let tok = tokens[run_idx].as_str();
                            if tok == "--" {
                                return false;
                            }
                            if !tok.starts_with('-') {
                                break;
                            }
                            if tok == "--filter" || tok.starts_with("--filter=") {
                                return true;
                            }
                            run_idx += 1;
                        }
                        return tokens
                            .get(run_idx)
                            .is_some_and(|script| is_orchestrator_binary(script));
                    }
                    _ if is_orchestrator_binary(sub) => {
                        idx = cur;
                    }
                    _ => return false,
                }
            }
            "turbo" => {
                let rest = &tokens[idx + 1..];
                return !rest.is_empty()
                    && !rest
                        .iter()
                        .all(|tok| matches!(tok.as_str(), "--version" | "-v" | "--help" | "-h"));
            }
            "nx" => {
                let rest = &tokens[idx + 1..];
                if rest.is_empty()
                    || rest
                        .iter()
                        .all(|tok| matches!(tok.as_str(), "--version" | "-v" | "--help" | "-h"))
                {
                    return false;
                }
                let first_pos = rest.iter().find(|tok| !tok.starts_with('-'));
                if first_pos.is_some_and(|sub| {
                    matches!(
                        sub.as_str(),
                        "graph" | "show" | "report" | "reset" | "daemon" | "init" | "list"
                    )
                }) {
                    return false;
                }
                return first_pos.is_some()
                    || rest.iter().any(|tok| {
                        matches!(tok.as_str(), "-t" | "--target" | "--all" | "--projects")
                            || tok.starts_with("--target=")
                            || tok.starts_with("--projects=")
                    });
            }
            "lerna" => {
                let rest = &tokens[idx + 1..];
                return rest
                    .iter()
                    .find(|tok| !tok.starts_with('-'))
                    .is_some_and(|tok| matches!(tok.as_str(), "run" | "exec"));
            }
            _ => return false,
        }
    }
}

fn pick_stage_task<'a>(
    target: &VerifyTarget,
    stage_name: &str,
    candidate_scripts: &[&'a str],
    skip_root_lpm_delegation: bool,
) -> Option<&'a str> {
    let tasks = target.lpm_config().map(|cfg| &cfg.tasks);
    for &candidate in candidate_scripts {
        let task_cfg = tasks.and_then(|t| t.get(candidate));
        let script_cmd = target.scripts.get(candidate).map(String::as_str);
        let effective_cmd = task_cfg.and_then(|tc| tc.command.as_deref()).or(script_cmd);

        // On a workspace root that isn't itself a member, `lpm.json` entries
        // with only `dependsOn` (like `{"test": {"dependsOn": ["^build"]}}`)
        // are workspace-wide member inheritance templates, not runnable root stages.
        if target.is_workspace_root_non_member {
            if effective_cmd.is_none() {
                continue;
            }
        } else if effective_cmd.is_none() && !task_cfg.is_some_and(|tc| !tc.depends_on.is_empty()) {
            continue;
        }

        if stage_name == "test" && effective_cmd.is_some_and(is_npm_placeholder_test_script) {
            continue;
        }
        if skip_root_lpm_delegation
            && target.is_workspace_root_non_member
            && effective_cmd.is_some_and(script_delegates_to_workspace_fanout)
        {
            continue;
        }
        return Some(candidate);
    }
    None
}

struct StageExpansion {
    primary_scripts: Vec<Option<String>>,
    primary_count: usize,
    scheduled_tasks: Vec<Vec<String>>,
    direct_upstream_deps: Vec<HashMap<String, BTreeSet<(usize, String)>>>,
    passthrough_upstream_members: Vec<HashMap<String, BTreeSet<usize>>>,
    plan_errors: Vec<Option<(String, String)>>,
}

fn expand_stage_plan(
    stage_name: &str,
    candidate_scripts: &[&str],
    plan: &mut VerifyPlan,
) -> Result<StageExpansion, LpmError> {
    let n = plan.targets.len();
    let mut primary_scripts: Vec<Option<String>> = vec![None; n];
    let mut primary_count = 0usize;
    let mut scheduled_tasks: Vec<Vec<String>> = vec![Vec::new(); n];
    let mut scheduled_names: Vec<HashSet<String>> = vec![HashSet::new(); n];
    let mut direct_upstream_deps: Vec<HashMap<String, BTreeSet<(usize, String)>>> =
        vec![HashMap::new(); n];
    let mut passthrough_upstream_members: Vec<HashMap<String, BTreeSet<usize>>> =
        vec![HashMap::new(); n];
    let mut plan_errors: Vec<Option<(String, String)>> = vec![None; n];
    let mut pending: VecDeque<(usize, String)> = VecDeque::new();

    let selected_indices = plan.selected_indices.clone();
    let skip_root_delegation = plan.has_selected_workspace_members;
    for idx in selected_indices {
        plan.ensure_target_config_loaded(idx)?;
        if let Some(script) = pick_stage_task(
            &plan.targets[idx],
            stage_name,
            candidate_scripts,
            skip_root_delegation,
        ) {
            primary_scripts[idx] = Some(script.to_string());
            primary_count += 1;
            if scheduled_names[idx].insert(script.to_string()) {
                scheduled_tasks[idx].push(script.to_string());
                pending.push_back((idx, script.to_string()));
            }
        }
    }

    let mut expanded: HashSet<(usize, String)> = HashSet::new();
    let mut expanded_upstream: HashSet<(usize, String, bool)> = HashSet::new();

    while let Some((member_idx, task_name)) = pending.pop_front() {
        if !expanded.insert((member_idx, task_name.clone())) {
            continue;
        }
        plan.ensure_target_config_loaded(member_idx)?;
        let (target_name, is_workspace_member, dependencies, inherited_depends_on) = {
            let target = &plan.targets[member_idx];
            let (deps, inherited) = target
                .task_config(&task_name)
                .map(|tc| (tc.depends_on.clone(), tc.inherited_depends_on))
                .unwrap_or_default();
            (
                target.name.clone(),
                target.is_workspace_member,
                deps,
                inherited,
            )
        };

        for dep in dependencies {
            if let Some(upstream_task) = dep.strip_prefix('^') {
                if upstream_task.is_empty() || upstream_task.starts_with('^') {
                    plan_errors[member_idx].get_or_insert_with(|| {
                        (
                            task_name.clone(),
                            format!(
                                "task '{target_name}:{task_name}' has invalid upstream dependency '{dep}'"
                            ),
                        )
                    });
                    continue;
                }
                if !is_workspace_member {
                    if !inherited_depends_on {
                        plan_errors[member_idx].get_or_insert_with(|| {
                            (
                                task_name.clone(),
                                format!(
                                    "task '{task_name}' requires workspace dependency '{dep}', which is unavailable outside a workspace member"
                                ),
                            )
                        });
                    }
                    continue;
                }

                let mut visited_passthrough: HashSet<(usize, String, usize, bool)> = HashSet::new();
                let mut upstream_edges: VecDeque<(usize, String, usize, bool)> = plan.graph_edges
                    [member_idx]
                    .iter()
                    .map(|&up_idx| (member_idx, task_name.clone(), up_idx, inherited_depends_on))
                    .collect();

                while let Some((dep_idx, dep_task, up_idx, lenient)) = upstream_edges.pop_front() {
                    plan.ensure_target_config_loaded(dep_idx)?;
                    plan.ensure_target_config_loaded(up_idx)?;
                    let edge_lenient = lenient
                        || plan.targets[dep_idx]
                            .task_config(&dep_task)
                            .is_some_and(|tc| tc.inherited_depends_on);
                    if !plan.targets[up_idx].has_task(upstream_task) {
                        if edge_lenient {
                            passthrough_upstream_members[dep_idx]
                                .entry(dep_task.clone())
                                .or_default()
                                .insert(up_idx);
                            if visited_passthrough.insert((
                                dep_idx,
                                dep_task.clone(),
                                up_idx,
                                edge_lenient,
                            )) {
                                upstream_edges.extend(plan.graph_edges[up_idx].iter().map(
                                    |&transitive_idx| {
                                        (dep_idx, dep_task.clone(), transitive_idx, edge_lenient)
                                    },
                                ));
                            }
                            continue;
                        }
                        plan_errors[dep_idx].get_or_insert_with(|| {
                            (
                                dep_task.clone(),
                                format!(
                                    "task '{}:{dep_task}' requires '^{upstream_task}', but workspace dependency '{}' does not define task '{upstream_task}'",
                                    plan.targets[dep_idx].name, plan.targets[up_idx].name
                                ),
                            )
                        });
                        continue;
                    }

                    direct_upstream_deps[dep_idx]
                        .entry(dep_task.clone())
                        .or_default()
                        .insert((up_idx, upstream_task.to_string()));

                    if !expanded_upstream.insert((up_idx, upstream_task.to_string(), edge_lenient))
                    {
                        continue;
                    }
                    if scheduled_names[up_idx].insert(upstream_task.to_string()) {
                        scheduled_tasks[up_idx].push(upstream_task.to_string());
                        pending.push_back((up_idx, upstream_task.to_string()));
                    }
                    upstream_edges.extend(plan.graph_edges[up_idx].iter().map(|&transitive_idx| {
                        (
                            up_idx,
                            upstream_task.to_string(),
                            transitive_idx,
                            edge_lenient,
                        )
                    }));
                }
            } else {
                if !plan.targets[member_idx].has_task(&dep) {
                    if inherited_depends_on {
                        continue;
                    }
                    plan_errors[member_idx].get_or_insert_with(|| {
                        (
                            task_name.clone(),
                            format!(
                                "task '{target_name}:{task_name}' depends on '{dep}', but that task is not defined"
                            ),
                        )
                    });
                    continue;
                }
                pending.push_back((member_idx, dep));
            }
        }
    }

    Ok(StageExpansion {
        primary_scripts,
        primary_count,
        scheduled_tasks,
        direct_upstream_deps,
        passthrough_upstream_members,
        plan_errors,
    })
}

struct MemberStageResult {
    member_idx: usize,
    primary_cached: bool,
    failed_tasks: Vec<String>,
    completed_identities: HashMap<String, Arc<CompletedTaskCacheIdentity>>,
    failures: Vec<VerifyFailure>,
    warnings: Vec<serde_json::Value>,
    interrupted: Option<i32>,
    env_denied: bool,
}

#[expect(
    clippy::too_many_arguments,
    reason = "stage runner threads plan, runtime hints, cache contract, signals, env scope, and outputs"
)]
fn run_script_stage(
    stage_name: &'static str,
    expansion: StageExpansion,
    plan: &VerifyPlan,
    target_bin_hints: &[Arc<ManagedRuntimeHint>],
    workspace_contract: Option<&WorkspaceCacheContract>,
    no_cache: bool,
    json_output: bool,
    concurrency: usize,
    signals: &ExecutionSignals,
    env_access: &EnvAccessScope,
    steps: &mut Vec<VerifyStepReport>,
    failures: &mut Vec<VerifyFailure>,
    warnings: &mut Vec<serde_json::Value>,
    log_writer: &Mutex<FailureLogWriter>,
) -> Option<i32> {
    let stage_start = Instant::now();
    if plan.selected_indices.is_empty() {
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

    if expansion.primary_count == 0 {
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
    let mut stage_identities: HashMap<(usize, String), Arc<CompletedTaskCacheIdentity>> =
        HashMap::new();
    let mut stage_failed_tasks: HashSet<(usize, String)> = HashSet::new();
    let mut source_identities_cache: HashMap<usize, Option<Arc<CompletedTaskCacheIdentity>>> =
        HashMap::new();

    for level in &plan.topo_levels {
        if let Err(LpmError::ExitCode(code)) = signals.check() {
            return Some(code);
        }
        if env_access.check().is_err() {
            return None;
        }
        let runnable: Vec<usize> = level
            .iter()
            .copied()
            .filter(|&idx| {
                !expansion.scheduled_tasks[idx].is_empty() || expansion.plan_errors[idx].is_some()
            })
            .collect();
        if runnable.is_empty() {
            continue;
        }

        // Pre-populate source identities for any skipped scriptless upstream
        // members referenced by targets in this level (avoiding redundant scans).
        for &idx in &runnable {
            for up_set in expansion.passthrough_upstream_members[idx].values() {
                for &up_idx in up_set {
                    source_identities_cache.entry(up_idx).or_insert_with(|| {
                        CompletedTaskCacheIdentity::from_package_source(&plan.targets[up_idx].dir)
                            .ok()
                    });
                }
            }
        }

        let results: Vec<MemberStageResult> = if runnable.len() <= 1 || concurrency <= 1 {
            runnable
                .iter()
                .map(|&idx| {
                    execute_member_stage_tasks(
                        stage_name,
                        idx,
                        &plan.targets,
                        expansion.primary_scripts[idx].as_deref(),
                        &expansion.scheduled_tasks[idx],
                        &expansion.direct_upstream_deps[idx],
                        &expansion.passthrough_upstream_members[idx],
                        expansion.plan_errors[idx].as_ref(),
                        target_bin_hints[idx].as_ref(),
                        workspace_contract,
                        no_cache,
                        json_output,
                        signals,
                        env_access,
                        &stage_identities,
                        &source_identities_cache,
                        &stage_failed_tasks,
                        log_writer,
                    )
                })
                .collect()
        } else {
            let workers = concurrency.min(runnable.len());
            let next_idx = AtomicUsize::new(0);
            let slots: Mutex<Vec<Option<MemberStageResult>>> =
                Mutex::new((0..runnable.len()).map(|_| None).collect());

            std::thread::scope(|scope| {
                for _ in 0..workers {
                    scope.spawn(|| {
                        loop {
                            if signals.is_stopped() || env_access.check().is_err() {
                                break;
                            }
                            let slot_idx = next_idx.fetch_add(1, Ordering::Relaxed);
                            if slot_idx >= runnable.len() {
                                break;
                            }
                            let member_idx = runnable[slot_idx];
                            let result = execute_member_stage_tasks(
                                stage_name,
                                member_idx,
                                &plan.targets,
                                expansion.primary_scripts[member_idx].as_deref(),
                                &expansion.scheduled_tasks[member_idx],
                                &expansion.direct_upstream_deps[member_idx],
                                &expansion.passthrough_upstream_members[member_idx],
                                expansion.plan_errors[member_idx].as_ref(),
                                target_bin_hints[member_idx].as_ref(),
                                workspace_contract,
                                no_cache,
                                json_output,
                                signals,
                                env_access,
                                &stage_identities,
                                &source_identities_cache,
                                &stage_failed_tasks,
                                log_writer,
                            );
                            if let Ok(mut guard) = slots.lock() {
                                guard[slot_idx] = Some(result);
                            }
                        }
                    });
                }
            });

            if let Err(LpmError::ExitCode(code)) = signals.check() {
                return Some(code);
            }

            slots
                .into_inner()
                .unwrap_or_default()
                .into_iter()
                .flatten()
                .collect()
        };

        for res in results {
            if let Some(code) = res.interrupted {
                return Some(code);
            }
            if res.env_denied {
                return None;
            }
            if res.primary_cached {
                cached_count += 1;
            }
            if !res.failures.is_empty() {
                stage_failed = true;
                failures.extend(res.failures);
            }
            if !res.warnings.is_empty() {
                warnings.extend(res.warnings);
            }
            for task_name in res.failed_tasks {
                stage_failed = true;
                stage_failed_tasks.insert((res.member_idx, task_name));
            }
            for (task_name, identity) in res.completed_identities {
                stage_identities.insert((res.member_idx, task_name), identity);
            }
        }
    }

    if let Err(LpmError::ExitCode(code)) = signals.check() {
        return Some(code);
    }

    steps.push(VerifyStepReport {
        name: stage_name,
        status: if stage_failed { "failed" } else { "passed" },
        targets_run: Some(expansion.primary_count),
        cached: (cached_count > 0).then_some(cached_count),
        reason: None,
        duration_ms: stage_start.elapsed().as_millis() as u64,
    });
    None
}

#[expect(
    clippy::too_many_arguments,
    reason = "member executor coordinates task graph, upstream cache identities, signals, and log writer"
)]
fn execute_member_stage_tasks(
    stage_name: &'static str,
    member_idx: usize,
    targets: &[VerifyTarget],
    primary_script: Option<&str>,
    scheduled_tasks: &[String],
    direct_upstream_deps: &HashMap<String, BTreeSet<(usize, String)>>,
    passthrough_upstream_members: &HashMap<String, BTreeSet<usize>>,
    plan_error: Option<&(String, String)>,
    bin_hint: &ManagedRuntimeHint,
    workspace_contract: Option<&WorkspaceCacheContract>,
    no_cache: bool,
    json_output: bool,
    signals: &ExecutionSignals,
    env_access: &EnvAccessScope,
    stage_identities: &HashMap<(usize, String), Arc<CompletedTaskCacheIdentity>>,
    source_identities_cache: &HashMap<usize, Option<Arc<CompletedTaskCacheIdentity>>>,
    stage_failed_tasks: &HashSet<(usize, String)>,
    log_writer: &Mutex<FailureLogWriter>,
) -> MemberStageResult {
    let _env_binding = env_access.bind();
    let target = &targets[member_idx];

    let mut result = MemberStageResult {
        member_idx,
        primary_cached: false,
        failed_tasks: Vec::new(),
        completed_identities: HashMap::new(),
        failures: Vec::new(),
        warnings: Vec::new(),
        interrupted: None,
        env_denied: false,
    };

    if let Some((task_name, message)) = plan_error {
        let rerun_task = if lpm_runner::script::is_hidden_script_name(task_name) {
            primary_script.unwrap_or(task_name.as_str())
        } else {
            task_name.as_str()
        };
        let rerun_argv =
            build_rerun_argv(target.filter_spec.as_deref(), rerun_task, None, false, &[]);
        let rerun_command = format_rerun_command(&rerun_argv);
        if let Ok(mut writer) = log_writer.lock() {
            writer.write_entry(
                &format!("{stage_name} ({}:{task_name})", target.name),
                message,
            );
        }
        result.failures.push(VerifyFailure {
            step: stage_name,
            package: target.is_workspace_member.then(|| target.name.clone()),
            script: Some(task_name.clone()),
            exit_code: Some(1),
            failure_tail: message.clone(),
            rerun_command,
            rerun_argv,
        });
        result.failed_tasks.extend(scheduled_tasks.iter().cloned());
        return result;
    }

    let empty_tasks = HashMap::new();
    let tasks = target.lpm_config().map_or(&empty_tasks, |cfg| &cfg.tasks);

    let ordered_tasks =
        match lpm_runner::task_graph::task_schedule(&target.scripts, tasks, scheduled_tasks) {
            Ok(schedule) => schedule.sequential,
            Err(err) => {
                let script = primary_script
                    .or_else(|| scheduled_tasks.first().map(String::as_str))
                    .unwrap_or(stage_name);
                let message = err.to_string();
                let rerun_argv =
                    build_rerun_argv(target.filter_spec.as_deref(), script, None, false, &[]);
                let rerun_command = format_rerun_command(&rerun_argv);
                if let Ok(mut writer) = log_writer.lock() {
                    writer.write_entry(
                        &format!("{stage_name} ({}:{script})", target.name),
                        &message,
                    );
                }
                result.failures.push(VerifyFailure {
                    step: stage_name,
                    package: target.is_workspace_member.then(|| target.name.clone()),
                    script: Some(script.to_string()),
                    exit_code: Some(1),
                    failure_tail: message,
                    rerun_command,
                    rerun_argv,
                });
                result.failed_tasks.extend(scheduled_tasks.iter().cloned());
                return result;
            }
        };

    let mut local_failed: HashSet<String> = HashSet::new();
    let mut local_cached: HashMap<String, bool> = HashMap::new();

    for task_name in &ordered_tasks {
        if let Err(LpmError::ExitCode(code)) = signals.check() {
            result.interrupted = Some(code);
            return result;
        }
        if env_access.check().is_err() {
            result.env_denied = true;
            return result;
        }

        let upstream_failed = direct_upstream_deps.get(task_name).is_some_and(|deps| {
            deps.iter()
                .any(|up_ref| stage_failed_tasks.contains(up_ref))
        });
        let local_dep_failed = tasks.get(task_name).is_some_and(|tc| {
            tc.depends_on
                .iter()
                .filter(|d| !d.starts_with('^'))
                .any(|d| local_failed.contains(d.as_str()))
        });
        if upstream_failed || local_dep_failed {
            local_failed.insert(task_name.clone());
            result.failed_tasks.push(task_name.clone());
            continue;
        }

        let ws_dep_identities = build_workspace_dependency_identities(
            task_name,
            targets,
            direct_upstream_deps,
            passthrough_upstream_members,
            stage_identities,
            source_identities_cache,
        );
        let dependency_identities = (!no_cache).then(|| {
            resolve_task_dependency_identities(
                task_name,
                tasks,
                &ws_dep_identities,
                &result.completed_identities,
            )
        });
        let dependency_identities = dependency_identities.flatten();

        if is_meta_task(task_name, tasks, Some(&target.scripts)) {
            if let Some(dep_ids) = &dependency_identities {
                result
                    .completed_identities
                    .insert(task_name.clone(), CompletedTaskCacheIdentity::meta(dep_ids));
            }
            local_cached.insert(task_name.clone(), false);
            continue;
        }

        let mut task_warnings = Vec::new();
        match run_single_task_with_cache(
            target,
            task_name,
            tasks,
            bin_hint,
            workspace_contract,
            dependency_identities.as_deref(),
            no_cache,
            json_output,
            &mut task_warnings,
        ) {
            Ok((cached, identity)) => {
                if env_access.check().is_err() {
                    result.env_denied = true;
                    return result;
                }
                result.warnings.extend(task_warnings);
                if let Some(identity) = identity {
                    result
                        .completed_identities
                        .insert(task_name.clone(), identity);
                }
                local_cached.insert(task_name.clone(), cached);
            }
            Err(err) => {
                result.warnings.extend(task_warnings);
                if let Err(LpmError::ExitCode(code)) = signals.check() {
                    result.interrupted = Some(code);
                    return result;
                }
                if env_access.check().is_err() {
                    result.env_denied = true;
                    return result;
                }
                let (exit_code, stdout, stderr) = extract_error_output(&err);
                if matches!(exit_code, Some(130 | 143)) && signals.is_stopped() {
                    result.interrupted = Some(exit_code.unwrap_or(130));
                    return result;
                }
                let rerun_task = if lpm_runner::script::is_hidden_script_name(task_name) {
                    primary_script
                        .filter(|s| !lpm_runner::script::is_hidden_script_name(s))
                        .unwrap_or(task_name.as_str())
                } else {
                    task_name.as_str()
                };
                let rerun_argv =
                    build_rerun_argv(target.filter_spec.as_deref(), rerun_task, None, false, &[]);
                let rerun_command = format_rerun_command(&rerun_argv);
                let tail = compact_failure_tail(&stdout, &stderr).unwrap_or_else(|| {
                    lpm_common::sanitize_terminal_multiline(&err.to_string()).into_owned()
                });
                let full_body = combine_output(&stdout, &stderr);
                let err_text;
                let log_body = if full_body.is_empty() {
                    err_text = err.to_string();
                    err_text.as_str()
                } else {
                    full_body.as_str()
                };
                if let Ok(mut writer) = log_writer.lock() {
                    writer.write_entry(
                        &format!("{stage_name} ({}:{task_name})", target.name),
                        log_body,
                    );
                }
                result.failures.push(VerifyFailure {
                    step: stage_name,
                    package: target.is_workspace_member.then(|| target.name.clone()),
                    script: Some(task_name.clone()),
                    exit_code,
                    failure_tail: tail,
                    rerun_command,
                    rerun_argv,
                });
                local_failed.insert(task_name.clone());
                result.failed_tasks.push(task_name.clone());
            }
        }
    }

    if let Some(script) = primary_script
        && !local_failed.contains(script)
        && local_cached.get(script).copied().unwrap_or(false)
    {
        result.primary_cached = true;
    }

    result
}

fn build_workspace_dependency_identities(
    task_name: &str,
    targets: &[VerifyTarget],
    direct_upstream_deps: &HashMap<String, BTreeSet<(usize, String)>>,
    passthrough_upstream_members: &HashMap<String, BTreeSet<usize>>,
    stage_identities: &HashMap<(usize, String), Arc<CompletedTaskCacheIdentity>>,
    source_identities_cache: &HashMap<usize, Option<Arc<CompletedTaskCacheIdentity>>>,
) -> WorkspaceDependencyIdentities {
    let mut map = HashMap::new();
    let direct = direct_upstream_deps.get(task_name);
    let passthrough = passthrough_upstream_members.get(task_name);
    if direct.is_none() && passthrough.is_none() {
        return map;
    }
    let mut identities = Vec::new();
    if let Some(deps) = direct {
        for (up_idx, up_task) in deps {
            let Some(node) = stage_identities.get(&(*up_idx, up_task.clone())) else {
                map.insert(task_name.to_string(), None);
                return map;
            };
            identities.push(TaskDependencyIdentity {
                label: format!("workspace:{}#{up_task}", targets[*up_idx].name),
                node: Arc::clone(node),
            });
        }
    }
    if let Some(up_members) = passthrough {
        for &up_idx in up_members {
            let Some(node) = source_identities_cache
                .get(&up_idx)
                .and_then(Option::as_ref)
            else {
                map.insert(task_name.to_string(), None);
                return map;
            };
            identities.push(TaskDependencyIdentity {
                label: format!("workspace-source:{}", targets[up_idx].name),
                node: Arc::clone(node),
            });
        }
    }
    identities.sort_unstable_by(|left, right| left.label.cmp(&right.label));
    map.insert(task_name.to_string(), Some(identities));
    map
}

type SingleTaskVerifyOutcome = (bool, Option<Arc<CompletedTaskCacheIdentity>>);

#[expect(
    clippy::too_many_arguments,
    reason = "single-task verify execution passes target, task graph, runtime hint, cache contract, output mode, and warning sink"
)]
fn run_single_task_with_cache(
    target: &VerifyTarget,
    task_name: &str,
    tasks: &HashMap<String, lpm_runner::lpm_json::TaskConfig>,
    bin_hint: &ManagedRuntimeHint,
    workspace_contract: Option<&WorkspaceCacheContract>,
    dependency_identities: Option<&[TaskDependencyIdentity]>,
    no_cache: bool,
    json_output: bool,
    warnings: &mut Vec<serde_json::Value>,
) -> Result<SingleTaskVerifyOutcome, LpmError> {
    let _pinned = lpm_runner::env_access::pin_vault_reads();

    let cache_context = if !no_cache
        && is_task_cached_with_config(task_name, target.lpm_config())
        && let Some(dep_ids) = dependency_identities
    {
        prepare_cache_context_with_config(
            &target.dir,
            workspace_contract,
            dep_ids,
            task_name,
            None,
            &[],
            bin_hint,
            target.lpm_config(),
            None,
            json_output,
        )?
    } else {
        None
    };
    let _mask_guard = cache_context
        .as_ref()
        .map(crate::commands::run::cache::CacheContext::activate_masking);

    let attach_package = |mut warning: serde_json::Value| -> serde_json::Value {
        if target.is_workspace_member
            && let Some(obj) = warning.as_object_mut()
        {
            obj.insert("package".to_string(), serde_json::json!(target.name));
        }
        warning
    };

    warnings.extend(
        cache_context
            .as_ref()
            .map_or_else(Vec::new, |ctx| ctx.unmatched_input_warnings())
            .into_iter()
            .map(attach_package),
    );

    if let Some(ctx) = cache_context.as_ref() {
        match try_cache_hit_with_context(&target.dir, ctx)? {
            CacheLookupOutcome::Hit(hit) => {
                crate::commands::run::format::emit_untracked_outputs_notice(
                    task_name,
                    &hit.untracked_outputs,
                    json_output,
                );
                if !hit.untracked_outputs.is_empty() {
                    warnings.push(attach_package(serde_json::json!({
                        "code": "untracked_outputs",
                        "task": task_name,
                        "paths": hit.untracked_outputs,
                    })));
                }
                let identity = complete_task_cache_identity(
                    &target.dir,
                    task_name,
                    ctx,
                    &hit.meta.folders_without_env_project,
                );
                return Ok((true, identity));
            }
            CacheLookupOutcome::Conflict(paths) => {
                crate::commands::run::format::emit_output_conflict_notice(
                    task_name,
                    &paths,
                    json_output,
                );
                if !paths.is_empty() {
                    warnings.push(attach_package(serde_json::json!({
                        "code": "output_conflict",
                        "task": task_name,
                        "cache_miss_reason": "output_conflict",
                        "paths": paths,
                    })));
                }
            }
            CacheLookupOutcome::Miss => {}
        }
    }

    let start = Instant::now();
    let task_marker = if cache_context.is_some() {
        Some(watch_task()?)
    } else {
        None
    };
    let pre_outputs =
        capture_pre_execution_outputs_for_task(&target.dir, task_name, target.lpm_config());

    let output = match run_task_buffered_with_config(
        &target.dir,
        task_name,
        &[],
        None,
        tasks,
        bin_hint,
        target.lpm_config(),
    ) {
        Ok(output) => output,
        Err(error) => {
            record_uncached_outputs_for_task(
                &target.dir,
                task_name,
                target.lpm_config(),
                &pre_outputs,
                task_marker.as_ref(),
            );
            return Err(error);
        }
    };

    let identity = if let (Some(ctx), Some(marker)) = (cache_context.as_ref(), task_marker.as_ref())
    {
        let outcome = try_cache_store_with_context(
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
                pre_outputs: &pre_outputs,
                json_output,
            },
            ctx,
        );
        warnings.extend(outcome.warnings.into_iter().map(attach_package));
        outcome.identity
    } else {
        record_uncached_outputs_for_task(
            &target.dir,
            task_name,
            target.lpm_config(),
            &pre_outputs,
            task_marker.as_ref(),
        );
        None
    };

    Ok((false, identity))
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

pub(crate) fn is_npm_placeholder_test_script(cmd: &str) -> bool {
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

#[expect(
    clippy::too_many_arguments,
    reason = "verify completion gathers scope, focus, steps, failures, warnings, log writer, timing, and output mode"
)]
fn finish_verify(
    scope: VerifyScope,
    focus: Option<crate::workspace_focus::WorkspaceFocusEnvelope>,
    steps: Vec<VerifyStepReport>,
    failures: Vec<VerifyFailure>,
    warnings: Vec<serde_json::Value>,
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
        focus,
        scope,
        steps,
        failures,
        warnings,
        log_path,
        remediation,
        duration_ms: total_start.elapsed().as_millis() as u64,
    };

    if json_output {
        let mut report = report;
        mask_verify_report_text(&mut report);
        println!("{}", serde_json::to_string_pretty(&report)?);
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

const STRUCTURAL_WARNING_KEYS: &[&str] = &[
    "code",
    "task",
    "package",
    "cache_miss_reason",
    "pattern",
    "patterns",
    "filters",
];

fn mask_verify_warning_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => {
            if let std::borrow::Cow::Owned(masked) = lpm_common::secret_mask::mask_active_str(text)
            {
                *text = masked;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                mask_verify_warning_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            for (key, val) in map.iter_mut() {
                if STRUCTURAL_WARNING_KEYS.contains(&key.as_str()) {
                    continue;
                }
                mask_verify_warning_value(val);
            }
        }
        _ => {}
    }
}

/// Mask active secrets only in user/child text fields of `VerifyReport`
/// (`steps[].reason`, `failures[].failure_tail`, and non-structural warning
/// text) while keeping structural fields (`steps[].name`, `failures[].step`,
/// `script`, `package`, `rerun_command`, `rerun_argv`, `remediation.command`,
/// `log_path`, and warning metadata keys) intact.
fn mask_verify_report_text(report: &mut VerifyReport) {
    for step in &mut report.steps {
        if let Some(reason) = step.reason.as_mut() {
            *reason = lpm_common::secret_mask::mask_active_str(reason).into_owned();
        }
    }
    for failure in &mut report.failures {
        failure.failure_tail =
            lpm_common::secret_mask::mask_active_str(&failure.failure_tail).into_owned();
    }
    for warning in &mut report.warnings {
        mask_verify_warning_value(warning);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_json_masking_preserves_structural_fields_when_secret_matches_step_name() {
        let _session = lpm_common::secret_mask::ActiveMaskSession::enter();
        let patterns = lpm_common::secret_mask::PatternSet::build(&[
            lpm_common::secret_mask::SecretInput::forced_value("DB_PASSWORD", "test"),
        ]);
        let _guard = lpm_common::secret_mask::activate_for_session(patterns);

        let mut report = VerifyReport {
            success: false,
            error: Some("verification failed in test".into()),
            error_code: Some("verify_failed"),
            focus: None,
            scope: VerifyScope {
                mode: "project",
                base_ref: None,
                targets: vec!["test-app".into()],
            },
            steps: vec![VerifyStepReport {
                name: "test",
                status: "failed",
                targets_run: Some(1),
                cached: Some(0),
                reason: Some("secret leaked: test".into()),
                duration_ms: 12,
            }],
            failures: vec![VerifyFailure {
                step: "test",
                package: Some("test".into()),
                script: Some("test".into()),
                exit_code: Some(1),
                failure_tail: "password is test".into(),
                rerun_command: "lpm run test".into(),
                rerun_argv: vec!["lpm".into(), "run".into(), "test".into()],
            }],
            warnings: vec![serde_json::json!({ "message": "warning with test inside" })],
            log_path: Some(".lpm/logs/verify-test.log".into()),
            remediation: Some(VerifyRemediation {
                actor: "agent",
                summary: "Fix the failing `test` verification step and re-run `lpm verify`.".into(),
                command: "lpm run test".into(),
            }),
            duration_ms: 12,
        };

        mask_verify_report_text(&mut report);
        let json = serde_json::to_value(&report).expect("serialize verify report");

        // Structural fields must remain untouched.
        assert_eq!(json["steps"][0]["name"], "test");
        assert_eq!(json["failures"][0]["step"], "test");
        assert_eq!(json["failures"][0]["package"], "test");
        assert_eq!(json["failures"][0]["script"], "test");
        assert_eq!(json["failures"][0]["rerun_command"], "lpm run test");
        assert_eq!(
            json["failures"][0]["rerun_argv"],
            serde_json::json!(["lpm", "run", "test"])
        );
        assert_eq!(json["remediation"]["command"], "lpm run test");
        assert_eq!(json["log_path"], ".lpm/logs/verify-test.log");

        // Child/user text fields must be masked.
        assert_eq!(
            json["failures"][0]["failure_tail"],
            "password is [hidden:DB_PASSWORD]"
        );
        assert_eq!(
            json["steps"][0]["reason"],
            "secret leaked: [hidden:DB_PASSWORD]"
        );
        assert_eq!(
            json["warnings"][0]["message"],
            "warning with [hidden:DB_PASSWORD] inside"
        );
    }

    #[test]
    fn verify_json_masking_preserves_structural_keys_inside_warnings() {
        let _session = lpm_common::secret_mask::ActiveMaskSession::enter();
        let patterns = lpm_common::secret_mask::PatternSet::build(&[
            lpm_common::secret_mask::SecretInput::forced_value("DB_PASSWORD", "test"),
        ]);
        let _guard = lpm_common::secret_mask::activate_for_session(patterns);

        let mut report = VerifyReport {
            success: true,
            error: None,
            error_code: None,
            focus: None,
            scope: VerifyScope {
                mode: "project",
                base_ref: None,
                targets: vec!["test".into()],
            },
            steps: Vec::new(),
            failures: Vec::new(),
            warnings: vec![serde_json::json!({
                "code": "test",
                "task": "test",
                "package": "test",
                "cache_miss_reason": "test",
                "pattern": "test/**",
                "patterns": ["test/*.ts"],
                "filters": ["test"],
                "paths": ["secret/test/file.ts"],
                "message": "failed with test",
            })],
            log_path: None,
            remediation: None,
            duration_ms: 1,
        };

        mask_verify_report_text(&mut report);
        let warning = &report.warnings[0];
        assert_eq!(warning["code"], "test");
        assert_eq!(warning["task"], "test");
        assert_eq!(warning["package"], "test");
        assert_eq!(warning["cache_miss_reason"], "test");
        assert_eq!(warning["pattern"], "test/**");
        assert_eq!(warning["patterns"], serde_json::json!(["test/*.ts"]));
        assert_eq!(warning["filters"], serde_json::json!(["test"]));
        assert_eq!(
            warning["paths"],
            serde_json::json!(["secret/[hidden:DB_PASSWORD]/file.ts"])
        );
        assert_eq!(warning["message"], "failed with [hidden:DB_PASSWORD]");
    }
}
