//! `lpm verify` — single-command verification pipeline for developers and AI agents.
//!
//! Runs read-only install freshness, typecheck, lint, and test stages over the
//! project or selected/affected workspace packages, printing a compact failure
//! summary (~30 lines max per failing target) while persisting full uncapped
//! diagnostics to `.lpm/logs/` when anything fails.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use lpm_common::LpmError;
use lpm_runner::bin_path::ManagedRuntimeHint;
use lpm_task::graph::WorkspaceGraph;

use crate::install_ui;

const FAILURE_TAIL_MAX_LINES: usize = 30;
const FAILURE_TAIL_MAX_BYTES: usize = 4096;

#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub affected: Option<String>,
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

struct VerifyTarget {
    name: String,
    dir: PathBuf,
    is_workspace_member: bool,
    scripts: HashMap<String, String>,
    lpm_config: Option<lpm_runner::lpm_json::LpmJsonConfig>,
}

pub async fn run(cwd: &Path, options: VerifyOptions) -> Result<(), LpmError> {
    let total_start = Instant::now();
    let workspace = lpm_workspace::discover_workspace(cwd)
        .map_err(|error| LpmError::Workspace(error.to_string()))?;

    let (root_dir, scope, targets) = resolve_verify_targets(cwd, workspace.as_ref(), &options)?;
    let mut steps = Vec::with_capacity(4);
    let mut failures = Vec::new();
    let mut raw_failure_logs: Vec<String> = Vec::new();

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
        Err((reason, rerun)) => {
            raw_failure_logs.push(format!("=== install_freshness ===\n{reason}\n"));
            failures.push(VerifyFailure {
                step: "install_freshness",
                package: None,
                script: None,
                exit_code: Some(1),
                failure_tail: reason.clone(),
                rerun_command: rerun,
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
                &root_dir,
                scope,
                steps,
                failures,
                &raw_failure_logs,
                total_start,
                options.json,
            );
        }
    }

    let bin_hint = ManagedRuntimeHint::Unknown;

    // Stage 2: Typecheck (`typecheck` or `check` script).
    run_script_stage(
        "typecheck",
        &["typecheck", "check"],
        &targets,
        &bin_hint,
        options.no_cache,
        &mut steps,
        &mut failures,
        &mut raw_failure_logs,
    );

    // Stage 3: Lint (`lint` script).
    run_script_stage(
        "lint",
        &["lint"],
        &targets,
        &bin_hint,
        options.no_cache,
        &mut steps,
        &mut failures,
        &mut raw_failure_logs,
    );

    // Stage 4: Test (`test` script, skipping npm init's default placeholder).
    run_script_stage(
        "test",
        &["test"],
        &targets,
        &bin_hint,
        options.no_cache,
        &mut steps,
        &mut failures,
        &mut raw_failure_logs,
    );

    finish_verify(
        &root_dir,
        scope,
        steps,
        failures,
        &raw_failure_logs,
        total_start,
        options.json,
    )
}

fn resolve_verify_targets(
    cwd: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
    options: &VerifyOptions,
) -> Result<(PathBuf, VerifyScope, Vec<VerifyTarget>), LpmError> {
    if let Some(ws) = workspace {
        let graph = WorkspaceGraph::from_workspace(ws);
        let root_lpm_json = lpm_runner::lpm_json::read_lpm_json(&ws.root)
            .map_err(|error| LpmError::Task(format!("failed to read root lpm.json: {error}")))?;

        let (mode, base_ref, selected_indices) = if let Some(raw_ref) = &options.affected {
            let resolved_ref = if raw_ref.trim().is_empty() {
                detect_default_base_ref(&ws.root)
            } else {
                raw_ref.trim().to_string()
            };
            let selected = crate::workspace_select::select_workspace_target_set(
                &graph,
                &ws.root,
                &options.filters,
                &[],
                &[],
                &[],
                true,
                &resolved_ref,
            )?;
            let mut sorted: Vec<usize> = selected.into_iter().collect();
            sorted.sort_unstable();
            ("affected", Some(resolved_ref), sorted)
        } else if !options.filters.is_empty() {
            let selected = crate::workspace_select::select_workspace_target_set(
                &graph,
                &ws.root,
                &options.filters,
                &[],
                &[],
                &[],
                false,
                "HEAD",
            )?;
            let mut sorted: Vec<usize> = selected.into_iter().collect();
            sorted.sort_unstable();
            ("filter", None, sorted)
        } else {
            let levels = graph
                .topological_levels()
                .map_err(|error| LpmError::Workspace(error.to_string()))?;
            let sorted: Vec<usize> = levels.into_iter().flatten().collect();
            ("all", None, sorted)
        };

        let mut target_names = Vec::with_capacity(selected_indices.len());
        let mut targets = Vec::with_capacity(selected_indices.len());
        for idx in selected_indices {
            let member = &ws.members[idx];
            let member_name = graph.members[idx].name.clone();
            target_names.push(member_name.clone());
            let member_lpm = lpm_runner::lpm_json::read_lpm_json(&member.path).map_err(|err| {
                LpmError::Task(format!(
                    "failed to read {}: {err}",
                    member.path.join("lpm.json").display()
                ))
            })?;
            let effective_lpm = match root_lpm_json.as_ref() {
                Some(root_cfg) => lpm_runner::lpm_json::inherit_workspace_root_tasks(
                    &ws.root,
                    root_cfg,
                    member_lpm,
                    &member.package.scripts,
                ),
                None => member_lpm,
            };
            targets.push(VerifyTarget {
                name: member_name,
                dir: member.path.clone(),
                is_workspace_member: true,
                scripts: member.package.scripts.clone(),
                lpm_config: effective_lpm,
            });
        }

        return Ok((
            ws.root.clone(),
            VerifyScope {
                mode,
                base_ref,
                targets: target_names,
            },
            targets,
        ));
    }

    let project_dir = lpm_workspace::find_project_root(cwd).unwrap_or_else(|| cwd.to_path_buf());
    let pkg_path = project_dir.join("package.json");
    let pkg = lpm_workspace::read_package_json(&pkg_path).map_err(|error| {
        LpmError::PackageJson(format!("failed to read {}: {error}", pkg_path.display()))
    })?;
    let name = pkg.name.clone().unwrap_or_else(|| "project".to_string());
    let lpm_config = lpm_runner::lpm_json::read_lpm_json(&project_dir).map_err(LpmError::Task)?;
    let target = VerifyTarget {
        name: name.clone(),
        dir: project_dir.clone(),
        is_workspace_member: false,
        scripts: pkg.scripts,
        lpm_config,
    };
    Ok((
        project_dir,
        VerifyScope {
            mode: "project",
            base_ref: None,
            targets: vec![name],
        },
        vec![target],
    ))
}

fn check_install_freshness(
    root_dir: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
) -> Result<(), (String, String)> {
    if let Err(err) = lpm_cli_config::project_config::validate_project_toml_dir(root_dir) {
        return Err((err.to_string(), "lpm schema lpm.toml".to_string()));
    }

    let lockfile_path = root_dir.join(lpm_lockfile::LOCKFILE_NAME);
    if lockfile_path.exists() {
        if lpm_lockfile::file_has_git_conflict_markers(&lockfile_path) {
            return Err((
                format!(
                    "{} contains unresolved git merge conflict markers.",
                    lockfile_path.display()
                ),
                "lpm install".to_string(),
            ));
        }
        let validated = match lpm_lockfile::ValidatedLockfile::read_fast(&lockfile_path) {
            Ok(lf) => lf,
            Err(err) => {
                return Err((
                    format!("failed to validate {}: {err}", lockfile_path.display()),
                    "lpm install".to_string(),
                ));
            }
        };
        if let Err(err) = lpm_lockfile::verify_frozen_fixed_point(validated.as_lockfile()) {
            return Err((err.to_string(), "lpm install".to_string()));
        }
        let has_locked_packages = !validated.as_lockfile().packages.is_empty()
            || !validated.as_lockfile().workspace_packages.is_empty();
        if has_locked_packages && !root_dir.join("node_modules").exists() {
            let member_has_nm = workspace.is_some_and(|ws| {
                ws.members
                    .iter()
                    .any(|m| m.path.join("node_modules").exists())
            });
            if !member_has_nm {
                return Err((
                    "node_modules is missing for locked dependencies.".to_string(),
                    "lpm install".to_string(),
                ));
            }
        }
    } else if project_declares_external_deps(root_dir, workspace)
        && !root_dir.join("node_modules").exists()
    {
        return Err((
            "dependencies are declared in package.json but node_modules and lpm.lock are missing."
                .to_string(),
            "lpm install".to_string(),
        ));
    }

    Ok(())
}

fn project_declares_external_deps(
    root_dir: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
) -> bool {
    let has_external =
        |deps: &HashMap<String, String>| deps.values().any(|spec| !spec.starts_with("workspace:"));
    let pkg_has_external = |pkg: &lpm_workspace::PackageJson| {
        has_external(&pkg.dependencies)
            || has_external(&pkg.dev_dependencies)
            || has_external(&pkg.optional_dependencies)
    };
    if let Some(ws) = workspace {
        if pkg_has_external(&ws.root_package) {
            return true;
        }
        return ws.members.iter().any(|m| pkg_has_external(&m.package));
    }
    lpm_workspace::read_package_json(&root_dir.join("package.json"))
        .ok()
        .is_some_and(|pkg| pkg_has_external(&pkg))
}

#[expect(
    clippy::too_many_arguments,
    reason = "stage runner records step reports, failures, and raw logs independently"
)]
fn run_script_stage(
    stage_name: &'static str,
    candidate_scripts: &[&str],
    targets: &[VerifyTarget],
    bin_hint: &ManagedRuntimeHint,
    _no_cache: bool,
    steps: &mut Vec<VerifyStepReport>,
    failures: &mut Vec<VerifyFailure>,
    raw_failure_logs: &mut Vec<String>,
) {
    let stage_start = Instant::now();
    let mut matched: Vec<(&VerifyTarget, &str)> = Vec::new();
    for target in targets {
        for &script in candidate_scripts {
            if let Some(cmd) = target.scripts.get(script) {
                if stage_name == "test" && is_npm_placeholder_test_script(cmd) {
                    continue;
                }
                matched.push((target, script));
                break;
            }
        }
    }

    if matched.is_empty() {
        steps.push(VerifyStepReport {
            name: stage_name,
            status: "skipped",
            targets_run: None,
            cached: None,
            reason: Some(format!("no {stage_name} script declared")),
            duration_ms: stage_start.elapsed().as_millis() as u64,
        });
        return;
    }

    let mut stage_failed = false;
    for (target, script) in &matched {
        let rerun = if target.is_workspace_member {
            format!("lpm run --filter {} {script}", target.name)
        } else {
            format!("lpm run {script}")
        };
        let result = lpm_runner::script::run_script_buffered_with_config(
            &target.dir,
            script,
            &[],
            None,
            bin_hint,
            target.lpm_config.as_ref(),
        );
        if let Err(err) = result {
            stage_failed = true;
            let (exit_code, full) = match &err {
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
                } => (Some(*code), combine_output(stdout, stderr)),
                LpmError::ExitCode(code) => (Some(*code), String::new()),
                other => (Some(1), other.to_string()),
            };
            raw_failure_logs.push(format!(
                "=== {stage_name} ({}:{script}) ===\n{full}\n",
                target.name
            ));
            let tail = compact_tail(&full).unwrap_or_else(|| err.to_string());
            failures.push(VerifyFailure {
                step: stage_name,
                package: target.is_workspace_member.then(|| target.name.clone()),
                script: Some((*script).to_string()),
                exit_code,
                failure_tail: tail,
                rerun_command: rerun,
            });
        }
    }

    steps.push(VerifyStepReport {
        name: stage_name,
        status: if stage_failed { "failed" } else { "passed" },
        targets_run: Some(matched.len()),
        cached: None,
        reason: None,
        duration_ms: stage_start.elapsed().as_millis() as u64,
    });
}

fn is_npm_placeholder_test_script(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    trimmed.contains("no test specified") && trimmed.contains("exit 1")
}

fn combine_output(stdout: &str, stderr: &str) -> String {
    match (stderr.trim().is_empty(), stdout.trim().is_empty()) {
        (false, false) => format!("{stderr}\n{stdout}"),
        (false, true) => stderr.to_string(),
        (true, false) => stdout.to_string(),
        (true, true) => String::new(),
    }
}

fn compact_tail(raw: &str) -> Option<String> {
    let sanitized = lpm_common::sanitize_terminal_multiline(raw);
    let lines: Vec<&str> = sanitized.lines().collect();
    let start = lines.len().saturating_sub(FAILURE_TAIL_MAX_LINES);
    let mut tail = lines[start..].join("\n");
    if tail.len() > FAILURE_TAIL_MAX_BYTES {
        let mut cut = tail.len() - FAILURE_TAIL_MAX_BYTES;
        while cut < tail.len() && !tail.is_char_boundary(cut) {
            cut += 1;
        }
        tail = tail[cut..].to_string();
    }
    let trimmed = tail.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn detect_default_base_ref(workspace_root: &Path) -> String {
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
        return merge_base;
    }
    for candidate in ["origin/main", "origin/master", "main", "master"] {
        if let Some(merge_base) = git_stdout(workspace_root, &["merge-base", "HEAD", candidate]) {
            return merge_base;
        }
    }
    "HEAD~1".to_string()
}

fn git_stdout(dir: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn write_failure_log(root_dir: &Path, entries: &[String]) -> Option<String> {
    if entries.is_empty() {
        return None;
    }
    let logs_dir = root_dir.join(".lpm").join("logs");
    std::fs::create_dir_all(&logs_dir).ok()?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let file_name = format!("verify-{ts}.log");
    let full_path = logs_dir.join(&file_name);
    let body = entries.join("\n");
    let masked = lpm_common::secret_mask::mask_active_str(&body);
    std::fs::write(&full_path, masked.as_bytes()).ok()?;
    Some(format!(".lpm/logs/{file_name}"))
}

fn finish_verify(
    root_dir: &Path,
    scope: VerifyScope,
    steps: Vec<VerifyStepReport>,
    failures: Vec<VerifyFailure>,
    raw_failure_logs: &[String],
    total_start: Instant,
    json_output: bool,
) -> Result<(), LpmError> {
    let success = failures.is_empty();
    let log_path = (!success)
        .then(|| write_failure_log(root_dir, raw_failure_logs))
        .flatten();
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
    let mut step_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for step in &report.steps {
        *step_counts.entry(step.status).or_default() += 1;
        let icon = match step.status {
            "passed" => install_ui::status_ok("✓"),
            "skipped" => install_ui::dim("⊘"),
            _ => install_ui::red("✗"),
        };
        let detail = match (&step.targets_run, &step.reason) {
            (Some(n), _) => format!(
                "({n} target{}, {}ms)",
                if *n == 1 { "" } else { "s" },
                step.duration_ms
            ),
            (None, Some(reason)) => format!("({reason})"),
            (None, None) => format!("({}ms)", step.duration_ms),
        };
        println!("  {icon} {} {}", step.name, install_ui::dim(&detail));
    }
    if !report.failures.is_empty() {
        println!();
        for failure in &report.failures {
            let label = match (&failure.package, &failure.script) {
                (Some(pkg), Some(script)) => format!("{pkg}:{script}"),
                (None, Some(script)) => script.clone(),
                _ => failure.step.to_string(),
            };
            println!(
                "{} {}:",
                install_ui::red("FAIL"),
                install_ui::yellow(&label)
            );
            for line in failure.failure_tail.lines() {
                println!("  {line}");
            }
            println!("  {} {}", install_ui::dim("rerun:"), failure.rerun_command);
        }
        if let Some(log_path) = &report.log_path {
            println!("  {} {log_path}", install_ui::dim("full log:"));
        }
    }
}
