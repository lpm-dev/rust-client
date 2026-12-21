use super::cache::{
    CacheContext, CacheStoreRequest, CompletedTaskCacheIdentity, WorkspaceCacheContract,
    WorkspaceDependencyIdentities, complete_task_cache_identity, prepare_cache_context_with_config,
    resolve_task_dependency_identities, try_cache_hit_with_context, try_cache_store_with_context,
    watch_task,
};
use super::format::{
    TaskOutputPolicy, TaskResult, TaskRunReport, build_rerun_argv, compact_failure_tail,
    failure_tail_from_error, format_failed_task_output_footer, format_failed_task_output_header,
    format_rerun_command, format_run_failure_detail, print_captured_stderr, print_json_summary,
    print_results_summary, print_task_result_as, print_task_stdout, task_failure,
};
use super::task::{
    is_meta_task, run_task, run_task_captured_with_reserved_stdout,
    run_task_captured_with_reserved_stdout_retaining_error,
};
use crate::install_ui;
use lpm_common::LpmError;
use lpm_runner::bin_path::ManagedRuntimeHint;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

pub(super) const MAX_CAPTURED_OUTPUT: usize = 10 * 1024 * 1024;

type TaskWorkerResult = Result<
    (
        TaskResult,
        String,
        String,
        Option<Arc<CompletedTaskCacheIdentity>>,
    ),
    LpmError,
>;

/// Truncate captured output if it exceeds `MAX_CAPTURED_OUTPUT`, cutting at
/// the last newline boundary to avoid splitting a line.
pub(super) fn truncate_output(output: String) -> String {
    if output.len() > MAX_CAPTURED_OUTPUT {
        let limit = output.floor_char_boundary(MAX_CAPTURED_OUTPUT);
        let truncated = &output[..limit];
        let end = truncated.rfind('\n').unwrap_or(limit);
        format!(
            "{}...\n\n[output truncated at {} MiB]",
            &output[..end],
            MAX_CAPTURED_OUTPUT / (1024 * 1024),
        )
    } else {
        output
    }
}

/// ANSI color codes for task prefixes in streaming mode.
const TASK_COLORS: &[&str] = &["36", "33", "35", "32", "34", "31"];

#[allow(clippy::too_many_arguments)]
pub(super) fn run_tasks_parallel(
    project_dir: &Path,
    workspace_contract: Option<&WorkspaceCacheContract>,
    workspace_dependency_identities: &WorkspaceDependencyIdentities,
    levels: &[Vec<String>],
    extra_args: &[String],
    env_mode: Option<&str>,
    continue_on_error: bool,
    stream: bool,
    no_cache: bool,
    tasks: &HashMap<String, lpm_runner::lpm_json::TaskConfig>,
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    output_policy: TaskOutputPolicy,
    bin_hint: &ManagedRuntimeHint,
    pkg_scripts: Option<&HashMap<String, String>>,
    initially_failed_tasks: &HashSet<String>,
    session: Option<Arc<lpm_auth::SessionManager>>,
    prefix_scope: Option<&str>,
) -> Result<TaskRunReport, LpmError> {
    // Workspace members name their tasks `member:task` in prefixes and
    // results, since members running at once can share task names.
    let label = |name: &str| match prefix_scope {
        Some(scope) => format!("{scope}:{name}"),
        None => name.to_owned(),
    };
    let print_result = |result: &TaskResult| print_task_result_as(result, &label(&result.name));
    let env_access = lpm_runner::env_access::EnvAccessScope::current_or_new();
    let _env_access_binding = env_access.bind();
    let json_output = output_policy.reserve_stdout;
    let total_start = std::time::Instant::now();
    let mut all_results: Vec<TaskResult> = Vec::new();
    let mut failed_tasks = initially_failed_tasks.clone();
    let mut cache_identities = HashMap::new();

    // Show execution plan when there's parallelism
    let total_tasks: usize = levels.iter().map(|l| l.len()).sum();
    if levels.len() > 1 || levels.first().map_or(0, |l| l.len()) > 1 {
        install_ui::phase_line(crate::install_ui::terminal_line!(
            "Running {} tasks {}",
            install_ui::yellow(&total_tasks.to_string()),
            install_ui::dim(&format!("({} parallel groups)", levels.len()))
        ));
        install_ui::detail("");
    }

    // Shared per-call state is allocated once and cloned into workers with
    // cheap refcount bumps instead of deep HashMap/config clones.
    let hint_arc = Arc::new(bin_hint.clone());
    let tasks_arc = Arc::new(tasks.clone());
    let config_arc = lpm_config.cloned().map(Arc::new);
    let pkg_scripts_arc = pkg_scripts.cloned().map(Arc::new);
    let workspace_contract = workspace_contract.cloned();

    let mut color_idx = 0usize;

    for level in levels {
        // Filter out tasks whose dependencies have failed
        let runnable: Vec<&String> = level
            .iter()
            .filter(|task| {
                if let Some(tc) = tasks.get(task.as_str()) {
                    let deps_failed = failed_tasks.contains(*task)
                        || tc
                            .depends_on
                            .iter()
                            .filter(|d| !d.starts_with('^'))
                            .any(|d| failed_tasks.contains(d));
                    !deps_failed
                } else {
                    !failed_tasks.contains(task.as_str())
                }
            })
            .collect();

        // Mark non-runnable tasks as skipped AND add to failed_tasks
        // so that transitive dependents are also skipped.
        for task in level {
            if !runnable.contains(&task) {
                all_results.push(TaskResult {
                    name: task.clone(),
                    success: false,
                    exit_code: None,
                    phase: None,
                    duration: std::time::Duration::ZERO,
                    cached: false,
                    skipped: true,
                    failure_tail: None,
                    rerun_command: None,
                    rerun_argv: None,
                });
                print_result(all_results.last().unwrap());
                failed_tasks.insert(task.clone());
            }
        }

        if runnable.is_empty() {
            continue;
        }

        if runnable.len() == 1 && !stream {
            // Single task in this level — run directly (no thread overhead)
            let task_name = runnable[0];
            let start = std::time::Instant::now();
            let dependency_identities = if no_cache {
                None
            } else {
                resolve_task_dependency_identities(
                    task_name,
                    tasks,
                    workspace_dependency_identities,
                    &cache_identities,
                )
            };

            // Meta-task: no command, no script — just a dependency group
            if is_meta_task(task_name, tasks, pkg_scripts) {
                if let Some(dependency_identities) = &dependency_identities {
                    cache_identities.insert(
                        task_name.clone(),
                        CompletedTaskCacheIdentity::meta(dependency_identities),
                    );
                }
                all_results.push(TaskResult {
                    name: task_name.clone(),
                    success: true,
                    exit_code: None,
                    phase: None,
                    duration: start.elapsed(),
                    cached: false,
                    skipped: false,
                    failure_tail: None,
                    rerun_command: None,
                    rerun_argv: None,
                });
                print_result(all_results.last().unwrap());
                continue;
            }

            // The task's process runs with the values its cache key is computed
            // from, whatever another task's cache publication rereads meanwhile.
            let _pinned_vault_reads = lpm_runner::env_access::pin_vault_reads();
            let cache_context = match dependency_identities.as_deref() {
                Some(dependency_identities) => prepare_cache_context_with_config(
                    project_dir,
                    workspace_contract.as_ref(),
                    dependency_identities,
                    task_name,
                    env_mode,
                    extra_args,
                    bin_hint,
                    lpm_config,
                    session.clone(),
                )?,
                None => None,
            };
            let _cache_mask_guard = cache_context.as_ref().map(CacheContext::activate_masking);
            let cache_hit = cache_context
                .as_ref()
                .map(|context| try_cache_hit_with_context(project_dir, context))
                .transpose()?
                .flatten();
            if let Some(hit) = cache_hit {
                if !hit.stdout.is_empty() {
                    print_task_stdout(&hit.stdout, json_output);
                }
                if !hit.stderr.is_empty() {
                    print_captured_stderr(&hit.stderr);
                }
                all_results.push(TaskResult {
                    name: task_name.clone(),
                    success: true,
                    exit_code: None,
                    phase: None,
                    duration: start.elapsed(),
                    cached: true,
                    skipped: false,
                    failure_tail: None,
                    rerun_command: None,
                    rerun_argv: None,
                });
                let context = cache_context.as_ref().ok_or_else(|| {
                    LpmError::Task(format!("cache context missing for task '{task_name}'"))
                })?;
                if let Some(identity) = complete_task_cache_identity(
                    project_dir,
                    task_name,
                    context,
                    &hit.meta.folders_without_env_project,
                ) {
                    cache_identities.insert(task_name.clone(), identity);
                }
                print_result(all_results.last().unwrap());
                continue;
            }

            install_ui::phase_untrusted(&format!(
                "Running {}",
                lpm_common::sanitize_terminal_inline(task_name)
            ));

            // Use captured execution when caching is enabled.
            let caching_enabled = cache_context.is_some();
            let task_marker = caching_enabled.then(watch_task).transpose()?;

            if json_output {
                match run_task_captured_with_reserved_stdout_retaining_error(
                    project_dir,
                    task_name,
                    extra_args,
                    env_mode,
                    tasks,
                    bin_hint,
                    true,
                    lpm_config,
                ) {
                    Ok(output) => {
                        let duration_ms = start.elapsed().as_millis() as u64;
                        if let (Some(context), Some(task)) = (&cache_context, &task_marker)
                            && let Some(identity) = try_cache_store_with_context(
                                CacheStoreRequest {
                                    task,
                                    project_dir,
                                    workspace_contract: workspace_contract.as_ref(),
                                    script_name: task_name,
                                    env_mode,
                                    extra_args,
                                    bin_hint,
                                    duration_ms,
                                    stdout: &output.stdout,
                                    stderr: &output.stderr,
                                },
                                context,
                            )
                        {
                            cache_identities.insert(task_name.clone(), identity);
                        }
                        env_access.check()?;
                        all_results.push(TaskResult {
                            name: task_name.clone(),
                            success: true,
                            exit_code: None,
                            phase: None,
                            duration: start.elapsed(),
                            cached: false,
                            skipped: false,
                            failure_tail: None,
                            rerun_command: None,
                            rerun_argv: None,
                        });
                        print_result(all_results.last().unwrap());
                    }
                    Err(error) => {
                        let (exit_code, phase) = task_failure(&error);
                        let failure_tail = failure_tail_from_error(&error);
                        let (rerun_command, rerun_argv) =
                            if lpm_runner::script::is_hidden_script_name(task_name) {
                                (None, None)
                            } else {
                                let argv = build_rerun_argv(None, task_name, env_mode, extra_args);
                                let cmd = format_rerun_command(&argv);
                                (Some(cmd), Some(argv))
                            };
                        install_ui::detail_line(format_run_failure_detail(task_name, &error));
                        all_results.push(TaskResult {
                            name: task_name.clone(),
                            success: false,
                            exit_code,
                            phase,
                            duration: start.elapsed(),
                            cached: false,
                            skipped: false,
                            failure_tail,
                            rerun_command,
                            rerun_argv,
                        });
                        print_result(all_results.last().unwrap());
                        failed_tasks.insert(task_name.clone());
                    }
                }
            } else if caching_enabled {
                match run_task_captured_with_reserved_stdout(
                    project_dir,
                    task_name,
                    extra_args,
                    env_mode,
                    tasks,
                    bin_hint,
                    false,
                    lpm_config,
                ) {
                    Ok(output) => {
                        let duration_ms = start.elapsed().as_millis() as u64;
                        if let (Some(context), Some(task)) = (&cache_context, &task_marker)
                            && let Some(identity) = try_cache_store_with_context(
                                CacheStoreRequest {
                                    task,
                                    project_dir,
                                    workspace_contract: workspace_contract.as_ref(),
                                    script_name: task_name,
                                    env_mode,
                                    extra_args,
                                    bin_hint,
                                    duration_ms,
                                    stdout: &output.stdout,
                                    stderr: &output.stderr,
                                },
                                context,
                            )
                        {
                            cache_identities.insert(task_name.clone(), identity);
                        }
                        env_access.check()?;
                        all_results.push(TaskResult {
                            name: task_name.clone(),
                            success: true,
                            exit_code: None,
                            phase: None,
                            duration: start.elapsed(),
                            cached: false,
                            skipped: false,
                            failure_tail: None,
                            rerun_command: None,
                            rerun_argv: None,
                        });
                        print_result(all_results.last().unwrap());
                    }
                    Err(error) => {
                        let (exit_code, phase) = task_failure(&error);
                        let failure_tail = failure_tail_from_error(&error);
                        let (rerun_command, rerun_argv) =
                            if lpm_runner::script::is_hidden_script_name(task_name) {
                                (None, None)
                            } else {
                                let argv = build_rerun_argv(None, task_name, env_mode, extra_args);
                                let cmd = format_rerun_command(&argv);
                                (Some(cmd), Some(argv))
                            };
                        install_ui::detail_line(format_run_failure_detail(task_name, &error));
                        all_results.push(TaskResult {
                            name: task_name.clone(),
                            success: false,
                            exit_code,
                            phase,
                            duration: start.elapsed(),
                            cached: false,
                            skipped: false,
                            failure_tail,
                            rerun_command,
                            rerun_argv,
                        });
                        print_result(all_results.last().unwrap());
                        failed_tasks.insert(task_name.clone());
                    }
                }
            } else {
                match run_task(
                    project_dir,
                    task_name,
                    extra_args,
                    env_mode,
                    tasks,
                    bin_hint,
                    lpm_config,
                ) {
                    Ok(()) => {
                        all_results.push(TaskResult {
                            name: task_name.clone(),
                            success: true,
                            exit_code: None,
                            phase: None,
                            duration: start.elapsed(),
                            cached: false,
                            skipped: false,
                            failure_tail: None,
                            rerun_command: None,
                            rerun_argv: None,
                        });
                        print_result(all_results.last().unwrap());
                    }
                    Err(error) => {
                        let (exit_code, phase) = task_failure(&error);
                        let failure_tail = failure_tail_from_error(&error);
                        let (rerun_command, rerun_argv) =
                            if lpm_runner::script::is_hidden_script_name(task_name) {
                                (None, None)
                            } else {
                                let argv = build_rerun_argv(None, task_name, env_mode, extra_args);
                                let cmd = format_rerun_command(&argv);
                                (Some(cmd), Some(argv))
                            };
                        install_ui::detail_line(format_run_failure_detail(task_name, &error));
                        all_results.push(TaskResult {
                            name: task_name.clone(),
                            success: false,
                            exit_code,
                            phase,
                            duration: start.elapsed(),
                            cached: false,
                            skipped: false,
                            failure_tail,
                            rerun_command,
                            rerun_argv,
                        });
                        print_result(all_results.last().unwrap());
                        failed_tasks.insert(task_name.clone());
                    }
                }
            }
        } else {
            // Multi-task level: spawn threads with correct output mode
            let max_threads = std::thread::available_parallelism().map_or(4, |n| n.get());

            for chunk in runnable.chunks(max_threads) {
                if !continue_on_error && !failed_tasks.is_empty() {
                    break;
                }
                let chunk_names: Vec<String> = chunk.iter().map(|t| (*t).clone()).collect();
                // Assign color per task for streaming mode
                let chunk_colors: Vec<String> = chunk
                    .iter()
                    .map(|_| {
                        let c = TASK_COLORS[color_idx % TASK_COLORS.len()].to_string();
                        color_idx += 1;
                        c
                    })
                    .collect();

                let handles: Vec<_> = chunk
                    .iter()
                    .enumerate()
                    .map(|(ci, &task_name)| {
                        let dir = project_dir.to_path_buf();
                        let name = task_name.clone();
                        let args = extra_args.to_vec();
                        let mode = env_mode.map(|s| s.to_string());
                        // Arc::clone avoids copying the task maps and runtime hint per worker.
                        let hint_clone = Arc::clone(&hint_arc);
                        let tasks_clone = Arc::clone(&tasks_arc);
                        let config_clone = config_arc.clone();
                        let pkg_scripts_clone = pkg_scripts_arc.clone();
                        let workspace_contract = workspace_contract.clone();
                        let session = session.clone();
                        let is_stream = stream && !json_output;
                        let color = chunk_colors[ci].clone();
                        let prefix = label(task_name);
                        let dependency_identities = if no_cache {
                            None
                        } else {
                            resolve_task_dependency_identities(
                                task_name,
                                tasks,
                                workspace_dependency_identities,
                                &cache_identities,
                            )
                        };

                        let worker_env_access = env_access.clone();
                        std::thread::spawn(move || -> TaskWorkerResult {
                            let _worker_env_access_binding = worker_env_access.bind();
                            worker_env_access.check()?;
                            let start = std::time::Instant::now();

                            // Meta-task — skip execution
                            if is_meta_task(&name, &tasks_clone, pkg_scripts_clone.as_deref()) {
                                let cache_identity = dependency_identities
                                    .as_deref()
                                    .map(CompletedTaskCacheIdentity::meta);
                                return Ok((
                                    TaskResult {
                                        name,
                                        success: true,
                                        exit_code: None,
                                        phase: None,
                                        duration: start.elapsed(),
                                        cached: false,
                                        skipped: false,
                                        failure_tail: None,
                                        rerun_command: None,
                                        rerun_argv: None,
                                    },
                                    String::new(),
                                    String::new(),
                                    cache_identity,
                                ));
                            }

                            // The task's process runs with the values its cache key is computed
                            // from, whatever another task's cache publication rereads meanwhile.
                            let _pinned_vault_reads = lpm_runner::env_access::pin_vault_reads();
                            let cache_context = match dependency_identities.as_deref() {
                                Some(dependency_identities) => prepare_cache_context_with_config(
                                    &dir,
                                    workspace_contract.as_ref(),
                                    dependency_identities,
                                    &name,
                                    mode.as_deref(),
                                    &args,
                                    &hint_clone,
                                    config_clone.as_deref(),
                                    session,
                                )?,
                                None => None,
                            };
                            let _cache_mask_guard =
                                cache_context.as_ref().map(CacheContext::activate_masking);
                            let cache_hit = cache_context
                                .as_ref()
                                .map(|context| try_cache_hit_with_context(&dir, context))
                                .transpose()?
                                .flatten();
                            if let Some(hit) = cache_hit {
                                let context = cache_context.as_ref().ok_or_else(|| {
                                    LpmError::Task(format!(
                                        "cache context missing for task '{name}'"
                                    ))
                                })?;
                                let cache_identity = complete_task_cache_identity(
                                    &dir,
                                    &name,
                                    context,
                                    &hit.meta.folders_without_env_project,
                                );
                                return Ok((
                                    TaskResult {
                                        name,
                                        success: true,
                                        exit_code: None,
                                        phase: None,
                                        duration: start.elapsed(),
                                        cached: true,
                                        skipped: false,
                                        failure_tail: None,
                                        rerun_command: None,
                                        rerun_argv: None,
                                    },
                                    hit.stdout,
                                    hit.stderr,
                                    cache_identity,
                                ));
                            }

                            let task_marker =
                                cache_context.is_some().then(watch_task).transpose()?;
                            // Resolve command from lpm.json or package.json
                            let command_override =
                                tasks_clone.get(&name).and_then(|tc| tc.command.clone());

                            let result = if is_stream {
                                // Streaming: prefixed live output, no double-print
                                if let Some(cmd) = &command_override {
                                    lpm_runner::script::run_task_command_prefixed_with_config(
                                        &dir,
                                        &name,
                                        cmd,
                                        &args,
                                        mode.as_deref(),
                                        &prefix,
                                        &color,
                                        &hint_clone,
                                        config_clone.as_deref(),
                                    )
                                } else {
                                    lpm_runner::script::run_script_prefixed_with_config(
                                        &dir,
                                        &name,
                                        &args,
                                        mode.as_deref(),
                                        &prefix,
                                        &color,
                                        &hint_clone,
                                        config_clone.as_deref(),
                                    )
                                }
                            } else {
                                // Buffered: capture silently, print after completion
                                if let Some(cmd) = &command_override {
                                    lpm_runner::script::run_task_command_buffered_with_config(
                                        &dir,
                                        &name,
                                        cmd,
                                        &args,
                                        mode.as_deref(),
                                        &hint_clone,
                                        config_clone.as_deref(),
                                    )
                                } else {
                                    lpm_runner::script::run_script_buffered_with_config(
                                        &dir,
                                        &name,
                                        &args,
                                        mode.as_deref(),
                                        &hint_clone,
                                        config_clone.as_deref(),
                                    )
                                }
                            };

                            match result {
                                Ok(output) => {
                                    let cache_identity = if let (Some(context), Some(task)) =
                                        (&cache_context, &task_marker)
                                    {
                                        let duration_ms = start.elapsed().as_millis() as u64;
                                        try_cache_store_with_context(
                                            CacheStoreRequest {
                                                task,
                                                project_dir: &dir,
                                                workspace_contract: workspace_contract.as_ref(),
                                                script_name: &name,
                                                env_mode: mode.as_deref(),
                                                extra_args: &args,
                                                bin_hint: &hint_clone,
                                                duration_ms,
                                                stdout: &output.stdout,
                                                stderr: &output.stderr,
                                            },
                                            context,
                                        )
                                    } else {
                                        None
                                    };
                                    worker_env_access.check()?;
                                    Ok((
                                        TaskResult {
                                            name,
                                            success: true,
                                            exit_code: None,
                                            phase: None,
                                            duration: start.elapsed(),
                                            cached: false,
                                            skipped: false,
                                            failure_tail: None,
                                            rerun_command: None,
                                            rerun_argv: None,
                                        },
                                        truncate_output(output.stdout),
                                        truncate_output(output.stderr),
                                        cache_identity,
                                    ))
                                }
                                Err(error) => {
                                    let (exit_code, phase) = task_failure(&error);
                                    let (stdout, stderr) = match error {
                                        LpmError::ScriptWithOutput { stdout, stderr, .. }
                                        | LpmError::ScriptPhase { stdout, stderr, .. } => {
                                            (stdout, stderr)
                                        }
                                        error => {
                                            let diagnostic = error.to_string();
                                            if is_stream {
                                                print_captured_stderr(&diagnostic);
                                                (String::new(), String::new())
                                            } else {
                                                (String::new(), diagnostic)
                                            }
                                        }
                                    };
                                    let failure_tail = compact_failure_tail(&stdout, &stderr);
                                    let (rerun_command, rerun_argv) =
                                        if lpm_runner::script::is_hidden_script_name(&name) {
                                            (None, None)
                                        } else {
                                            let argv = build_rerun_argv(
                                                None,
                                                &name,
                                                mode.as_deref(),
                                                &args,
                                            );
                                            let cmd = format_rerun_command(&argv);
                                            (Some(cmd), Some(argv))
                                        };
                                    Ok((
                                        TaskResult {
                                            name,
                                            success: false,
                                            exit_code,
                                            phase,
                                            duration: start.elapsed(),
                                            cached: false,
                                            skipped: false,
                                            failure_tail,
                                            rerun_command,
                                            rerun_argv,
                                        },
                                        truncate_output(stdout),
                                        truncate_output(stderr),
                                        None,
                                    ))
                                }
                            }
                        })
                    })
                    .collect();

                // Collect results — failed tasks dump stderr after summary
                let mut failed_outputs: Vec<(String, String)> = Vec::new();
                let mut preparation_error = None;

                for (i, handle) in handles.into_iter().enumerate() {
                    match handle.join() {
                        Ok(Ok((result, stdout, stderr, cache_identity))) => {
                            if stream && !json_output && result.cached {
                                for output in [&stdout, &stderr] {
                                    lpm_runner::shell::print_prefixed_output(
                                        output,
                                        &label(&result.name),
                                        &chunk_colors[i],
                                    );
                                }
                            } else if !stream || json_output {
                                // Cached tasks have no live process to render their output.
                                if !stdout.is_empty() {
                                    print_task_stdout(&stdout, json_output);
                                }
                                if !stderr.is_empty() && result.success {
                                    print_captured_stderr(&stderr);
                                }
                            }
                            // Streaming mode: output was already printed with prefixes

                            if !result.success {
                                if !stderr.is_empty() && (!stream || json_output) {
                                    failed_outputs.push((result.name.clone(), stderr));
                                }
                                failed_tasks.insert(result.name.clone());
                            }
                            if let Some(cache_identity) = cache_identity {
                                cache_identities.insert(result.name.clone(), cache_identity);
                            }
                            print_result(&result);
                            all_results.push(result);
                        }
                        Ok(Err(error)) => {
                            preparation_error.get_or_insert(error);
                        }
                        Err(_) => {
                            let name = chunk_names[i].clone();
                            install_ui::detail_line(format_run_failure_detail(
                                &name,
                                "thread panicked",
                            ));
                            failed_tasks.insert(name.clone());
                            let (rerun_command, rerun_argv) =
                                if lpm_runner::script::is_hidden_script_name(&name) {
                                    (None, None)
                                } else {
                                    let argv = build_rerun_argv(None, &name, env_mode, extra_args);
                                    let cmd = format_rerun_command(&argv);
                                    (Some(cmd), Some(argv))
                                };
                            all_results.push(TaskResult {
                                name: name.clone(),
                                success: false,
                                exit_code: None,
                                phase: None,
                                cached: false,
                                duration: std::time::Duration::ZERO,
                                skipped: false,
                                failure_tail: Some("thread panicked".to_string()),
                                rerun_command,
                                rerun_argv,
                            });
                        }
                    }
                }

                // Dump failed task output after the level completes
                for (name, stderr) in &failed_outputs {
                    install_ui::detail("");
                    install_ui::detail_line(format_failed_task_output_header(name));
                    print_captured_stderr(stderr);
                    install_ui::detail_line(format_failed_task_output_footer());
                }
                if let Some(error) = preparation_error {
                    return Err(error);
                }
            }
        }

        if !continue_on_error && !failed_tasks.is_empty() {
            break;
        }
    }

    // If we broke out early, mark remaining tasks as skipped
    if !continue_on_error && !failed_tasks.is_empty() {
        let already_processed: HashSet<String> =
            all_results.iter().map(|r| r.name.clone()).collect();
        for level in levels {
            for task in level {
                if !already_processed.contains(task) {
                    all_results.push(TaskResult {
                        name: task.clone(),
                        success: false,
                        exit_code: None,
                        phase: None,
                        duration: std::time::Duration::ZERO,
                        cached: false,
                        skipped: true,
                        failure_tail: None,
                        rerun_command: None,
                        rerun_argv: None,
                    });
                    print_result(all_results.last().unwrap());
                }
            }
        }
    }

    env_access.check()?;
    print_results_summary(&all_results, total_start.elapsed());

    if output_policy.report_json {
        print_json_summary(&all_results, total_start.elapsed());
    }

    Ok(TaskRunReport::with_cache_identities(
        all_results,
        cache_identities,
    ))
}
