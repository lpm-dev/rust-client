use super::cache::{
    CacheContext, CacheLookupOutcome, CacheStoreRequest, CompletedTaskCacheIdentity,
    WorkspaceCacheContract, WorkspaceDependencyIdentities, capture_pre_execution_outputs_for_task,
    complete_task_cache_identity, prepare_cache_context_with_config,
    record_uncached_outputs_for_task, resolve_task_dependency_identities,
    try_cache_hit_with_context, try_cache_store_with_context, watch_task,
};
use super::format::{
    TaskCacheNotice, TaskOutputPolicy, TaskResult, TaskRunReport, build_rerun_argv,
    compact_failure_tail, emit_output_conflict_notice, emit_untracked_outputs_notice,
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
use lpm_runner::execution::ExecutionSignals;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, mpsc};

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

/// When the tasks of a plan start.
#[derive(Clone, Copy)]
pub(super) enum TaskStart<'a> {
    /// One at a time, in plan order.
    OneByOne,
    /// Each as soon as its own prerequisites finish. The tasks the user
    /// asked for by name always start then, since any of them may never end.
    /// Other prerequisites share one slot per processor.
    WhenReady { requested: &'a [String] },
}

impl<'a> TaskStart<'a> {
    /// The tasks that need no slot: the requested ones, and those a requested
    /// group without a command of its own stands for.
    fn without_a_slot(
        self,
        tasks: &'a HashMap<String, lpm_runner::lpm_json::TaskConfig>,
        pkg_scripts: Option<&HashMap<String, String>>,
    ) -> HashSet<&'a str> {
        let mut found = HashSet::new();
        let Self::WhenReady { requested } = self else {
            return found;
        };
        let mut open: Vec<&str> = requested.iter().map(String::as_str).collect();
        while let Some(task) = open.pop() {
            if found.insert(task) && is_meta_task(task, tasks, pkg_scripts) {
                open.extend(local_prerequisites(task, tasks));
            }
        }
        found
    }
}

fn local_prerequisites<'a>(
    task: &str,
    tasks: &'a HashMap<String, lpm_runner::lpm_json::TaskConfig>,
) -> impl Iterator<Item = &'a str> {
    tasks
        .get(task)
        .into_iter()
        .flat_map(|config| &config.depends_on)
        .map(String::as_str)
        .filter(|dependency| !dependency.starts_with('^'))
}

pub(super) fn is_blocked_by_a_failure(
    task: &str,
    tasks: &HashMap<String, lpm_runner::lpm_json::TaskConfig>,
    failed_tasks: &HashSet<String>,
) -> bool {
    failed_tasks.contains(task)
        || local_prerequisites(task, tasks).any(|dependency| failed_tasks.contains(dependency))
}

struct RunningTask {
    name: String,
    color: String,
    takes_a_slot: bool,
    handle: std::thread::JoinHandle<TaskWorkerResult>,
}

/// Tells the scheduler that a worker ended, however it did.
struct ReportsItsEnd {
    worker: usize,
    ended: mpsc::Sender<usize>,
}

impl Drop for ReportsItsEnd {
    fn drop(&mut self) {
        let _ = self.ended.send(self.worker);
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
    start: TaskStart<'_>,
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
    stop: Option<&ExecutionSignals>,
) -> Result<TaskRunReport, LpmError> {
    // Workspace members name their tasks `member:task` in prefixes and
    // results, since members running at once can share task names.
    let label = |name: &str| match prefix_scope {
        Some(scope) => format!("{scope}:{name}"),
        None => name.to_owned(),
    };
    let env_access = lpm_runner::env_access::EnvAccessScope::current_or_new();
    let _env_access_binding = env_access.bind();
    let json_output = output_policy.reserve_stdout;
    let print_result = |result: &TaskResult| {
        if !json_output {
            print_task_result_as(result, &label(&result.name));
        }
    };
    let total_start = std::time::Instant::now();
    let mut all_results: Vec<TaskResult> = Vec::new();
    let mut failed_tasks = initially_failed_tasks.clone();
    let mut cache_identities = HashMap::new();

    // Show execution plan when there's parallelism
    let total_tasks: usize = levels.iter().map(|l| l.len()).sum();
    if !json_output && (levels.len() > 1 || levels.first().map_or(0, |l| l.len()) > 1) {
        install_ui::phase_line(crate::install_ui::terminal_line!(
            "Running {} tasks",
            install_ui::yellow(&total_tasks.to_string())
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

    let plan: Vec<&String> = levels.iter().flatten().collect();
    let without_a_slot = start.without_a_slot(tasks, pkg_scripts);
    let slots = std::thread::available_parallelism().map_or(4, std::num::NonZero::get);
    let mut pending = plan.clone();
    let mut unfinished: HashSet<&str> = plan.iter().map(|task| task.as_str()).collect();
    let mut running: HashMap<usize, RunningTask> = HashMap::new();
    let mut started = 0usize;
    let mut preparation_error = None;
    let (ended_sender, ended) = mpsc::channel();
    let mut next_ended = None;

    loop {
        // Every task that has ended counts before another starts: one may have
        // failed while the output of another was printed.
        while let Some(worker) = next_ended.take().or_else(|| ended.try_recv().ok()) {
            let Some(task) = running.remove(&worker) else {
                continue;
            };
            unfinished.remove(task.name.as_str());
            match task.handle.join() {
                Ok(Ok((result, stdout, stderr, cache_identity))) => {
                    if stream && !json_output && result.cached {
                        if !stdout.is_empty() {
                            lpm_runner::shell::print_prefixed_stream(
                                &stdout,
                                &label(&result.name),
                                &task.color,
                                false,
                            );
                        }
                        if !stderr.is_empty() {
                            lpm_runner::shell::print_prefixed_stream(
                                &stderr,
                                &label(&result.name),
                                &task.color,
                                true,
                            );
                        }
                    } else if !stream || json_output {
                        // Cached tasks have no live process to render their output.
                        if !stdout.is_empty()
                            && let Err(error) = print_task_stdout(&stdout, json_output)
                        {
                            preparation_error.get_or_insert(error);
                        }
                        if !stderr.is_empty() && result.success {
                            print_captured_stderr(&stderr);
                        }
                    }
                    // Streaming mode: output was already printed with prefixes

                    if !result.success {
                        failed_tasks.insert(result.name.clone());
                    }
                    if let Some(cache_identity) = cache_identity {
                        cache_identities.insert(result.name.clone(), cache_identity);
                    }
                    print_result(&result);
                    if !result.success && !stderr.is_empty() && (!stream || json_output) {
                        if !json_output {
                            install_ui::detail("");
                            install_ui::detail_line(format_failed_task_output_header(&result.name));
                        }
                        print_captured_stderr(&stderr);
                        if !json_output {
                            install_ui::detail_line(format_failed_task_output_footer());
                        }
                    }
                    all_results.push(result);
                }
                Ok(Err(error)) => {
                    // The others may never end, so this can't wait for them.
                    if !json_output && !running.is_empty() {
                        install_ui::detail_line(format_run_failure_detail(&task.name, &error));
                    }
                    preparation_error.get_or_insert(error);
                }
                Err(_) => {
                    let name = task.name;
                    if !json_output {
                        install_ui::detail_line(format_run_failure_detail(
                            &name,
                            "thread panicked",
                        ));
                    }
                    failed_tasks.insert(name.clone());
                    let (rerun_command, rerun_argv) =
                        if lpm_runner::script::is_hidden_script_name(&name) {
                            (None, None)
                        } else {
                            let argv =
                                build_rerun_argv(None, &name, env_mode, no_cache, extra_args);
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
                        cache_notice: TaskCacheNotice::default(),
                    });
                }
            }
        }

        // A skipped task counts as failed, so that its own dependents are
        // skipped too.
        while let Some(index) = pending
            .iter()
            .position(|task| is_blocked_by_a_failure(task, tasks, &failed_tasks))
        {
            let task = pending.remove(index);
            unfinished.remove(task.as_str());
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
                cache_notice: TaskCacheNotice::default(),
            });
            print_result(all_results.last().unwrap());
            failed_tasks.insert(task.clone());
        }

        let may_start = preparation_error.is_none()
            && (continue_on_error || failed_tasks.is_empty())
            && !stop.is_some_and(ExecutionSignals::is_stopped);
        let ready: Vec<&String> = pending
            .iter()
            .copied()
            .filter(|task| {
                may_start
                    && !local_prerequisites(task, tasks)
                        .any(|dependency| unfinished.contains(dependency))
            })
            .collect();

        if running.is_empty() && ready.len() == 1 && !stream {
            // Nothing else can run until this task ends, so it gets the terminal.
            let task_name = ready[0];
            pending.retain(|task| *task != task_name);
            unfinished.remove(task_name.as_str());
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
                    cache_notice: TaskCacheNotice::default(),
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
                    json_output,
                )?,
                None => None,
            };
            let _cache_mask_guard = cache_context.as_ref().map(CacheContext::activate_masking);
            let mut cache_notice = TaskCacheNotice {
                warnings: cache_context
                    .as_ref()
                    .map_or_else(Vec::new, CacheContext::unmatched_input_warnings),
                ..TaskCacheNotice::default()
            };
            let cache_lookup = cache_context
                .as_ref()
                .map(|context| try_cache_hit_with_context(project_dir, context))
                .transpose()?;
            match cache_lookup {
                Some(CacheLookupOutcome::Hit(hit)) => {
                    emit_untracked_outputs_notice(task_name, &hit.untracked_outputs, json_output);
                    cache_notice.untracked_outputs = hit.untracked_outputs;
                    if !hit.stdout.is_empty() {
                        print_task_stdout(&hit.stdout, json_output)?;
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
                        cache_notice,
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
                Some(CacheLookupOutcome::Conflict(paths)) => {
                    emit_output_conflict_notice(task_name, &paths, json_output);
                    cache_notice.cache_miss_reason = Some("output_conflict".to_string());
                    cache_notice.conflict_outputs = paths;
                }
                Some(CacheLookupOutcome::Miss) | None => {}
            }

            if !json_output {
                install_ui::phase_untrusted(&format!(
                    "Running {}",
                    lpm_common::sanitize_terminal_inline(task_name)
                ));
            }

            // Use captured execution when caching is enabled.
            let caching_enabled = cache_context.is_some();
            let task_marker = caching_enabled.then(watch_task).transpose()?;
            let pre_outputs =
                capture_pre_execution_outputs_for_task(project_dir, task_name, lpm_config);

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
                        if !output.output_truncated()
                            && let (Some(context), Some(task)) = (&cache_context, &task_marker)
                        {
                            let outcome = try_cache_store_with_context(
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
                                    pre_outputs: &pre_outputs,
                                    json_output,
                                },
                                context,
                            );
                            cache_notice.warnings.extend(outcome.warnings);
                            if let Some(identity) = outcome.identity {
                                cache_identities.insert(task_name.clone(), identity);
                            }
                        } else {
                            record_uncached_outputs_for_task(
                                project_dir,
                                task_name,
                                lpm_config,
                                &pre_outputs,
                                task_marker.as_ref(),
                            );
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
                            cache_notice,
                        });
                        print_result(all_results.last().unwrap());
                    }
                    Err(error @ LpmError::EnvNotFound(_)) => return Err(error),
                    Err(error) => {
                        record_uncached_outputs_for_task(
                            project_dir,
                            task_name,
                            lpm_config,
                            &pre_outputs,
                            task_marker.as_ref(),
                        );
                        let (exit_code, phase) = task_failure(&error);
                        let failure_tail = failure_tail_from_error(&error);
                        let (rerun_command, rerun_argv) =
                            if lpm_runner::script::is_hidden_script_name(task_name) {
                                (None, None)
                            } else {
                                let argv = build_rerun_argv(
                                    None, task_name, env_mode, no_cache, extra_args,
                                );
                                let cmd = format_rerun_command(&argv);
                                (Some(cmd), Some(argv))
                            };
                        if !json_output {
                            install_ui::detail_line(format_run_failure_detail(task_name, &error));
                        }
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
                            cache_notice,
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
                        if !output.output_truncated()
                            && let (Some(context), Some(task)) = (&cache_context, &task_marker)
                        {
                            let outcome = try_cache_store_with_context(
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
                                    pre_outputs: &pre_outputs,
                                    json_output,
                                },
                                context,
                            );
                            cache_notice.warnings.extend(outcome.warnings);
                            if let Some(identity) = outcome.identity {
                                cache_identities.insert(task_name.clone(), identity);
                            }
                        } else {
                            record_uncached_outputs_for_task(
                                project_dir,
                                task_name,
                                lpm_config,
                                &pre_outputs,
                                task_marker.as_ref(),
                            );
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
                            cache_notice,
                        });
                        print_result(all_results.last().unwrap());
                    }
                    Err(error @ LpmError::EnvNotFound(_)) => return Err(error),
                    Err(error) => {
                        record_uncached_outputs_for_task(
                            project_dir,
                            task_name,
                            lpm_config,
                            &pre_outputs,
                            task_marker.as_ref(),
                        );
                        let (exit_code, phase) = task_failure(&error);
                        let failure_tail = failure_tail_from_error(&error);
                        let (rerun_command, rerun_argv) =
                            if lpm_runner::script::is_hidden_script_name(task_name) {
                                (None, None)
                            } else {
                                let argv = build_rerun_argv(
                                    None, task_name, env_mode, no_cache, extra_args,
                                );
                                let cmd = format_rerun_command(&argv);
                                (Some(cmd), Some(argv))
                            };
                        if !json_output {
                            install_ui::detail_line(format_run_failure_detail(task_name, &error));
                        }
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
                            cache_notice,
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
                        record_uncached_outputs_for_task(
                            project_dir,
                            task_name,
                            lpm_config,
                            &pre_outputs,
                            task_marker.as_ref(),
                        );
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
                            cache_notice,
                        });
                        print_result(all_results.last().unwrap());
                    }
                    Err(error @ LpmError::EnvNotFound(_)) => return Err(error),
                    Err(error) => {
                        record_uncached_outputs_for_task(
                            project_dir,
                            task_name,
                            lpm_config,
                            &pre_outputs,
                            task_marker.as_ref(),
                        );
                        let (exit_code, phase) = task_failure(&error);
                        let failure_tail = failure_tail_from_error(&error);
                        let (rerun_command, rerun_argv) =
                            if lpm_runner::script::is_hidden_script_name(task_name) {
                                (None, None)
                            } else {
                                let argv = build_rerun_argv(
                                    None, task_name, env_mode, no_cache, extra_args,
                                );
                                let cmd = format_rerun_command(&argv);
                                (Some(cmd), Some(argv))
                            };
                        if !json_output {
                            install_ui::detail_line(format_run_failure_detail(task_name, &error));
                        }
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
                            cache_notice,
                        });
                        print_result(all_results.last().unwrap());
                        failed_tasks.insert(task_name.clone());
                    }
                }
            }
            continue;
        }

        for task_name in ready {
            let takes_a_slot = !without_a_slot.contains(task_name.as_str());
            let has_to_wait = match start {
                TaskStart::OneByOne => !running.is_empty(),
                TaskStart::WhenReady { .. } => {
                    takes_a_slot
                        && running.values().filter(|task| task.takes_a_slot).count() >= slots
                }
            };
            if has_to_wait {
                continue;
            }
            pending.retain(|task| *task != task_name);
            let worker = started;
            started += 1;
            let color = TASK_COLORS[worker % TASK_COLORS.len()].to_string();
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
            let worker_color = color.clone();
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
            let reports_its_end = ReportsItsEnd {
                worker,
                ended: ended_sender.clone(),
            };
            let handle = std::thread::spawn(move || -> TaskWorkerResult {
                let _reports_its_end = reports_its_end;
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
                            cache_notice: TaskCacheNotice::default(),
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
                        json_output,
                    )?,
                    None => None,
                };
                let _cache_mask_guard = cache_context.as_ref().map(CacheContext::activate_masking);
                let mut cache_notice = TaskCacheNotice {
                    warnings: cache_context
                        .as_ref()
                        .map_or_else(Vec::new, CacheContext::unmatched_input_warnings),
                    ..TaskCacheNotice::default()
                };
                let cache_lookup = cache_context
                    .as_ref()
                    .map(|context| try_cache_hit_with_context(&dir, context))
                    .transpose()?;
                match cache_lookup {
                    Some(CacheLookupOutcome::Hit(hit)) => {
                        emit_untracked_outputs_notice(&name, &hit.untracked_outputs, json_output);
                        cache_notice.untracked_outputs = hit.untracked_outputs;
                        let context = cache_context.as_ref().ok_or_else(|| {
                            LpmError::Task(format!("cache context missing for task '{name}'"))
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
                                cache_notice,
                            },
                            hit.stdout,
                            hit.stderr,
                            cache_identity,
                        ));
                    }
                    Some(CacheLookupOutcome::Conflict(paths)) => {
                        emit_output_conflict_notice(&name, &paths, json_output);
                        cache_notice.cache_miss_reason = Some("output_conflict".to_string());
                        cache_notice.conflict_outputs = paths;
                    }
                    Some(CacheLookupOutcome::Miss) | None => {}
                }

                let task_marker = cache_context.is_some().then(watch_task).transpose()?;
                let pre_outputs =
                    capture_pre_execution_outputs_for_task(&dir, &name, config_clone.as_deref());
                // Resolve command from lpm.json or package.json
                let command_override = tasks_clone.get(&name).and_then(|tc| tc.command.clone());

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
                            &worker_color,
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
                            &worker_color,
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
                        let cache_identity = if !output.output_truncated()
                            && let (Some(context), Some(task)) = (&cache_context, &task_marker)
                        {
                            let duration_ms = start.elapsed().as_millis() as u64;
                            let outcome = try_cache_store_with_context(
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
                                    pre_outputs: &pre_outputs,
                                    json_output,
                                },
                                context,
                            );
                            cache_notice.warnings.extend(outcome.warnings);
                            outcome.identity
                        } else {
                            record_uncached_outputs_for_task(
                                &dir,
                                &name,
                                config_clone.as_deref(),
                                &pre_outputs,
                                task_marker.as_ref(),
                            );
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
                                cache_notice,
                            },
                            truncate_output(output.stdout),
                            truncate_output(output.stderr),
                            cache_identity,
                        ))
                    }
                    Err(error @ LpmError::EnvNotFound(_)) => Err(error),
                    Err(error) => {
                        record_uncached_outputs_for_task(
                            &dir,
                            &name,
                            config_clone.as_deref(),
                            &pre_outputs,
                            task_marker.as_ref(),
                        );
                        let (exit_code, phase) = task_failure(&error);
                        let (stdout, stderr) = match error {
                            LpmError::ScriptWithOutput { stdout, stderr, .. }
                            | LpmError::ScriptPhase { stdout, stderr, .. } => (stdout, stderr),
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
                                let argv =
                                    build_rerun_argv(None, &name, mode.as_deref(), no_cache, &args);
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
                                cache_notice,
                            },
                            truncate_output(stdout),
                            truncate_output(stderr),
                            None,
                        ))
                    }
                }
            });
            running.insert(
                worker,
                RunningTask {
                    name: task_name.clone(),
                    color,
                    takes_a_slot,
                    handle,
                },
            );
        }

        if running.is_empty() {
            break;
        }
        next_ended =
            Some(ended.recv().map_err(|_| {
                LpmError::Internal("the task scheduler lost its running tasks".into())
            })?);
    }

    if let Some(error) = preparation_error {
        return Err(error);
    }

    // If we broke out early, mark remaining tasks as skipped
    if (!continue_on_error && !failed_tasks.is_empty())
        || stop.is_some_and(ExecutionSignals::is_stopped)
    {
        for task in pending {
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
                cache_notice: TaskCacheNotice::default(),
            });
            print_result(all_results.last().unwrap());
        }
    }
    // Tasks finish in any order; reports keep the plan's.
    all_results.sort_by_key(|result| plan.iter().position(|task| **task == result.name));

    env_access.check()?;
    if !json_output {
        print_results_summary(&all_results, total_start.elapsed());
    }

    if output_policy.report_json {
        print_json_summary(&all_results, total_start.elapsed())?;
    }

    Ok(TaskRunReport::with_cache_identities(
        all_results,
        cache_identities,
    ))
}
