use super::cache::{
    CacheContext, CacheLookupOutcome, CacheStoreRequest, WorkspaceCacheContract,
    capture_pre_execution_outputs_for_task, is_task_cached_with_config,
    prepare_package_script_cache_context, record_uncached_outputs_for_task,
    try_cache_hit_with_context, try_cache_store_with_context, watch_task,
};
use super::format::{
    emit_output_conflict_notice, emit_untracked_outputs_notice, print_captured_stderr,
    print_captured_stdout,
};
use super::runtime::prepare_runtime;
use crate::install_ui;
use lpm_common::LpmError;
use lpm_runner::bin_path::ManagedRuntimeHint;
use std::io::{IsTerminal, Write as _};
use std::path::Path;
use std::sync::Arc;

#[derive(Default)]
struct FileWatchConfig {
    captured: Option<Result<Option<lpm_runner::lpm_json::LpmJsonConfig>, String>>,
    paths: Vec<String>,
    root_digest: Option<[u8; 32]>,
}

impl FileWatchConfig {
    fn paths(&mut self, project_dir: &Path) -> Vec<String> {
        use sha2::{Digest, Sha256};
        let root = match lpm_common::read_text_file_capped(
            &project_dir.join("lpm.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        ) {
            Ok(content) => Ok(Some(content)),
            Err(lpm_common::BoundedReadError::NotFound { .. }) => Ok(None),
            Err(error) => Err(format!("failed to read lpm.json: {error}")),
        };
        let digest = root
            .as_ref()
            .ok()
            .and_then(|content| content.as_ref())
            .map(|content| Sha256::digest(content.as_bytes()).into());
        let reusable = root.is_ok()
            && digest == self.root_digest
            && self.captured.as_ref().is_some_and(|config| match config {
                Ok(config) => {
                    let local_ok = config
                        .as_ref()
                        .and_then(|config| config.env_schema_resolution.as_ref())
                        .is_none_or(|snapshot| snapshot.verify_dependencies().is_ok());
                    let dep_ok = config
                        .as_ref()
                        .and_then(|config| config.env_contract_origins.as_ref())
                        .is_none_or(|meta| meta.verify_dependency_schemas().is_ok());
                    local_ok && dep_ok
                }
                Err(_) => false,
            });
        if !reusable {
            let config = root
                .map_err(|message| (message, Vec::new()))
                .and_then(|content| {
                    content
                        .map(|content| {
                            lpm_runner::lpm_json::parse_lpm_json_in_detailed(project_dir, &content)
                        })
                        .transpose()
                        .map_err(|error| {
                            let mut paths = match &error {
                                lpm_runner::lpm_json::ConfigReadError::Schema { error, .. } => {
                                    error.requested_paths.clone()
                                }
                                _ => Vec::new(),
                            };
                            paths.extend(
                                lpm_runner::lpm_json::workspace_env_contract_watch_targets(
                                    project_dir,
                                )
                                .0,
                            );
                            (error.to_string(), paths)
                        })
                        .and_then(|local| {
                            let local_paths: Vec<String> = local
                                .as_ref()
                                .and_then(|c| c.env_schema_resolution.as_ref())
                                .map(|s| s.dependencies.iter().map(|d| d.path.clone()).collect())
                                .unwrap_or_default();
                            lpm_runner::lpm_json::apply_workspace_env_contract(
                                project_dir,
                                local,
                                None,
                            )
                            .map_err(|error| {
                                let mut paths = local_paths;
                                paths.extend(
                                    lpm_runner::lpm_json::workspace_env_contract_watch_targets(
                                        project_dir,
                                    )
                                    .0,
                                );
                                (error, paths)
                            })
                        })
                });
            self.paths = match &config {
                Ok(config) => {
                    let mut paths: Vec<_> = config
                        .as_ref()
                        .and_then(|config| config.env_schema_resolution.as_ref())
                        .map(|snapshot| {
                            snapshot
                                .dependencies
                                .iter()
                                .map(|dependency| dependency.path.clone())
                                .collect()
                        })
                        .unwrap_or_default();
                    if let Some(meta) = config
                        .as_ref()
                        .and_then(|config| config.env_contract_origins.as_ref())
                    {
                        paths.extend(meta.dependency_schema_paths.iter().cloned());
                    } else {
                        paths.extend(
                            lpm_runner::lpm_json::workspace_env_contract_watch_targets(project_dir)
                                .0,
                        );
                    }
                    paths
                }
                Err((_, paths)) => {
                    if paths.is_empty() {
                        self.paths.clone()
                    } else {
                        paths.clone()
                    }
                }
            };
            let config = config.map_err(|(message, _)| message);
            self.root_digest = digest;
            self.captured = Some(config);
        }
        self.paths.clone()
    }
}

fn script_command_for_display(
    project_dir: &Path,
    script_name: &str,
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    preloaded_package: Option<&lpm_workspace::PackageJson>,
) -> Result<Option<String>, LpmError> {
    if let Some(pkg) = preloaded_package {
        if let Some(command) = pkg.scripts.get(script_name) {
            return Ok(Some(command.clone()));
        }
    } else {
        let pkg_json_path = project_dir.join("package.json");
        if pkg_json_path.exists() {
            let pkg = lpm_workspace::read_package_json(&pkg_json_path)
                .map_err(|e| LpmError::PackageJson(format!("failed to read package.json: {e}")))?;
            if let Some(command) = pkg.scripts.get(script_name) {
                return Ok(Some(command.clone()));
            }
        }
    }

    Ok(lpm_config
        .and_then(|config| config.tasks.get(script_name))
        .and_then(|task| task.command.clone()))
}

fn print_run_metadata(cache_status: &str, command: Option<&str>) {
    install_ui::detail_line(crate::install_ui::terminal_line!(
        "    {} {}",
        install_ui::dim(&format!("{:<8}", "cache")),
        cache_status,
    ));
    if let Some(command) = command {
        let command = lpm_common::sanitize_terminal_inline(command);
        install_ui::detail_line(crate::install_ui::terminal_line!(
            "    {} {}",
            install_ui::dim(&format!("{:<8}", "command")),
            command,
        ));
    }
    install_ui::detail("");
}

/// Run a script from package.json (single package), reserving stdout for `--json`
/// callers so child output is captured and routed to stderr.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_with_reserved_stdout(
    project_dir: &Path,
    script_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    no_cache: bool,
    bin_hint: &ManagedRuntimeHint,
    session: Option<Arc<lpm_auth::SessionManager>>,
    reserve_stdout: bool,
) -> Result<(), LpmError> {
    let package = {
        let pkg_json_path = project_dir.join("package.json");
        pkg_json_path
            .exists()
            .then(|| lpm_workspace::read_package_json(&pkg_json_path).ok())
            .flatten()
    };
    let lpm_config = super::read_effective_lpm_json_for_project(project_dir, package.as_ref())?;
    let _inherited_workspace_env_guard = super::prevalidate_inherited_workspace_task_envs(
        project_dir,
        std::iter::once(script_name),
        env_mode,
        lpm_config.as_ref(),
    )?;
    run_with_loaded_context(
        project_dir,
        script_name,
        extra_args,
        env_mode,
        no_cache,
        bin_hint,
        session,
        reserve_stdout,
        lpm_config.as_ref(),
        package.as_ref(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_with_loaded_context(
    project_dir: &Path,
    script_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    no_cache: bool,
    bin_hint: &ManagedRuntimeHint,
    session: Option<Arc<lpm_auth::SessionManager>>,
    reserve_stdout: bool,
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    preloaded_package: Option<&lpm_workspace::PackageJson>,
) -> Result<(), LpmError> {
    let env_access = lpm_runner::env_access::EnvAccessScope::current_or_new();
    let _env_access_binding = env_access.bind();
    let command =
        script_command_for_display(project_dir, script_name, lpm_config, preloaded_package)?;
    let has_upstream_workspace_dep = lpm_config
        .and_then(|cfg| cfg.tasks.get(script_name))
        .is_some_and(|task| task.depends_on.iter().any(|dep| dep.starts_with('^')));
    let mut no_cache = no_cache || has_upstream_workspace_dep;
    let workspace_contract = if no_cache || !is_task_cached_with_config(script_name, lpm_config) {
        None
    } else {
        WorkspaceCacheContract::for_cached_project_run(project_dir, &mut no_cache)
    };
    let cache_context = if no_cache {
        None
    } else {
        prepare_package_script_cache_context(
            project_dir,
            workspace_contract.as_ref(),
            script_name,
            env_mode,
            extra_args,
            bin_hint,
            lpm_config,
            session,
            reserve_stdout,
        )?
    };
    let caching_enabled = cache_context.is_some();
    let _cache_mask_guard = cache_context.as_ref().map(CacheContext::activate_masking);

    match cache_context
        .as_ref()
        .map(|context| try_cache_hit_with_context(project_dir, context))
        .transpose()?
    {
        Some(CacheLookupOutcome::Hit(hit)) => {
            env_access.check()?;
            emit_untracked_outputs_notice(script_name, &hit.untracked_outputs, reserve_stdout);
            // Cache hit — replay output
            if !hit.stdout.is_empty() {
                if reserve_stdout {
                    print_captured_stderr(&hit.stdout);
                } else {
                    print_captured_stdout(&hit.stdout)?;
                }
            }
            if !hit.stderr.is_empty() {
                print_captured_stderr(&hit.stderr);
            }
            install_ui::done_line(crate::install_ui::terminal_line!(
                "{} · restored from {} (originally {})",
                install_ui::yellow(script_name),
                install_ui::dim("cache"),
                install_ui::green(&install_ui::format_duration(
                    std::time::Duration::from_millis(hit.meta.duration_ms)
                )),
            ));
            return Ok(());
        }
        Some(CacheLookupOutcome::Conflict(paths)) => {
            emit_output_conflict_notice(script_name, &paths, reserve_stdout);
        }
        Some(CacheLookupOutcome::Miss) | None => {}
    }

    install_ui::phase_line(crate::install_ui::terminal_line!(
        "Running {}",
        install_ui::yellow(script_name)
    ));
    let cache_status = if no_cache {
        "disabled"
    } else if caching_enabled {
        "miss"
    } else {
        "disabled"
    };
    print_run_metadata(cache_status, command.as_deref());

    let task_marker = caching_enabled.then(watch_task).transpose()?;
    let pre_outputs = capture_pre_execution_outputs_for_task(project_dir, script_name, lpm_config);
    let start = std::time::Instant::now();

    if caching_enabled || reserve_stdout {
        // Run with tee capture (output streams to terminal + captured for cache)
        let output = match lpm_runner::script::run_script_captured_with_config(
            project_dir,
            script_name,
            extra_args,
            env_mode,
            bin_hint,
            reserve_stdout,
            lpm_config,
        ) {
            Ok(output) => output,
            Err(error) => {
                record_uncached_outputs_for_task(
                    project_dir,
                    script_name,
                    lpm_config,
                    &pre_outputs,
                    task_marker.as_ref(),
                );
                return Err(error);
            }
        };
        let duration_ms = start.elapsed().as_millis() as u64;
        if !output.output_truncated()
            && let (Some(context), Some(task)) = (cache_context.as_ref(), &task_marker)
        {
            let _ = try_cache_store_with_context(
                CacheStoreRequest {
                    task,
                    project_dir,
                    workspace_contract: workspace_contract.as_ref(),
                    script_name,
                    env_mode,
                    extra_args,
                    bin_hint,
                    duration_ms,
                    stdout: &output.stdout,
                    stderr: &output.stderr,
                    pre_outputs: &pre_outputs,
                    json_output: reserve_stdout,
                },
                context,
            );
        } else {
            record_uncached_outputs_for_task(
                project_dir,
                script_name,
                lpm_config,
                &pre_outputs,
                task_marker.as_ref(),
            );
        }
    } else {
        // Run normally (inherited stdio, no capture), reusing the loaded manifest.
        let run_res = lpm_runner::script::run_script_with_config_and_package(
            project_dir,
            script_name,
            extra_args,
            env_mode,
            bin_hint,
            lpm_config,
            preloaded_package,
        );
        record_uncached_outputs_for_task(
            project_dir,
            script_name,
            lpm_config,
            &pre_outputs,
            task_marker.as_ref(),
        );
        run_res?;
    }

    env_access.check()?;
    install_ui::done_line(crate::install_ui::terminal_line!(
        "{} · success in {}",
        install_ui::yellow(script_name),
        install_ui::green(&install_ui::format_duration(start.elapsed())),
    ));

    Ok(())
}

/// Rerun a finite task graph after its inputs change, bypassing caches.
#[allow(clippy::too_many_arguments)]
pub fn run_watch(
    project_dir: &Path,
    script_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    bin_hint: ManagedRuntimeHint,
    parallel: bool,
    continue_on_error: bool,
    stream: bool,
    client: std::sync::Arc<lpm_registry::RegistryClient>,
) -> Result<(), LpmError> {
    crate::workspace_focus::check_project_dir_within_focus(project_dir)?;
    let runtime = tokio::runtime::Handle::current();
    let script = script_name.to_string();
    let load_watch_plan = |dir: &Path,
                           script: &str|
     -> Result<(super::SinglePackageTaskPlan, Vec<String>), LpmError> {
        let package = {
            let pkg_json_path = dir.join("package.json");
            pkg_json_path
                .exists()
                .then(|| lpm_workspace::read_package_json(&pkg_json_path).ok())
                .flatten()
        };
        let (config, extra_watch) = match lpm_runner::lpm_json::read_lpm_json_detailed(dir) {
            Ok(config) => {
                let local_paths: Vec<String> = config
                    .as_ref()
                    .and_then(|c| c.env_schema_resolution.as_ref())
                    .map(|s| s.dependencies.iter().map(|d| d.path.clone()).collect())
                    .unwrap_or_default();
                let local_fallback = config.clone();
                match super::merge_effective_lpm_json_for_project(dir, config, package.as_ref()) {
                    Ok(merged) => (merged, Vec::new()),
                    Err(_) => {
                        let (mut dep_paths, _) =
                            lpm_runner::lpm_json::workspace_env_contract_watch_targets(dir);
                        dep_paths.extend(local_paths);
                        if let Ok(Some(location)) = lpm_workspace::find_workspace_location(dir)
                            && location.undeclared_project.is_none()
                            && location
                                .member
                                .is_some_and(|m| lpm_workspace::is_same_directory(m, dir))
                            && !lpm_workspace::is_same_directory(&location.root, dir)
                        {
                            dep_paths.push(
                                location
                                    .root
                                    .join("lpm.json")
                                    .to_string_lossy()
                                    .into_owned(),
                            );
                        }
                        // Allow entering watch mode when a sibling contract or fragment is
                        // currently broken so repairing the file triggers recovery.
                        (local_fallback, dep_paths)
                    }
                }
            }
            Err(lpm_runner::lpm_json::ConfigReadError::Schema { error, config }) => {
                let mut watch = error.requested_paths;
                let local_fallback = Some((*config).clone());
                let merged = match super::merge_effective_lpm_json_for_project(
                    dir,
                    Some(*config),
                    package.as_ref(),
                ) {
                    Ok(merged) => merged,
                    Err(_) => {
                        let (dep_paths, _) =
                            lpm_runner::lpm_json::workspace_env_contract_watch_targets(dir);
                        watch.extend(dep_paths);
                        local_fallback
                    }
                };
                (merged, watch)
            }
            Err(error) => return Err(LpmError::Task(error.to_string())),
        };
        let mut watch_deps = extra_watch;
        if let Some(root) = config
            .as_ref()
            .and_then(|c| c.inherited_from_workspace_root.as_ref())
        {
            watch_deps.push(root.join("lpm.json").to_string_lossy().into_owned());
        }
        let plan = super::prepare_single_package_task_plan_with_config(
            dir,
            std::slice::from_ref(&script.to_string()),
            config,
        )?;
        Ok((plan, watch_deps))
    };
    let (initial_plan, initial_watch_deps) = load_watch_plan(project_dir, &script)?;
    let filter = task_watch_filter(project_dir, &initial_plan)?
        .with_config_dependencies(&initial_watch_deps);
    let filter = lpm_task::watch::WatchFilterHandle::new(filter);
    let cycle_filter = filter.clone();
    install_ui::phase_untrusted(&format!(
        "Watching {} (Ctrl+C to stop)",
        lpm_common::sanitize_terminal_inline(&script)
    ));
    let args = extra_args.to_vec();
    let mode = env_mode.map(str::to_string);
    let dir = project_dir.to_path_buf();
    let env_access = lpm_runner::env_access::EnvAccessScope::default();
    let cycle_env_access = env_access.clone();
    // A stop during a run also ends the session: the running task takes it to
    // stop its own process, and reports it as any other failure.
    let signals = Arc::new(lpm_runner::execution::ExecutionSignals::new()?);
    let run_signals = Arc::clone(&signals);
    let (_, extra_watch_dirs) = lpm_runner::lpm_json::workspace_env_contract_watch_targets(&dir);
    lpm_task::watch::watch_and_run_until_with_extra_dirs(
        project_dir,
        &extra_watch_dirs,
        Box::new(move || {
            let mut stderr = std::io::stderr();
            if stderr.is_terminal() {
                let _ = write!(stderr, "\x1B[2J\x1B[1;1H");
                let _ = stderr.flush();
            }
            let result = cycle_env_access.run(|| {
                let package = {
                    let pkg_json_path = dir.join("package.json");
                    pkg_json_path
                        .exists()
                        .then(|| lpm_workspace::read_package_json(&pkg_json_path).ok())
                        .flatten()
                };
                let config = match lpm_runner::lpm_json::read_lpm_json_detailed(&dir) {
                    Ok(config) => {
                        let local_paths: Vec<String> = config
                            .as_ref()
                            .and_then(|c| c.env_schema_resolution.as_ref())
                            .map(|s| s.dependencies.iter().map(|d| d.path.clone()).collect())
                            .unwrap_or_default();
                        match super::merge_effective_lpm_json_for_project(
                            &dir,
                            config,
                            package.as_ref(),
                        ) {
                            Ok(config) => config,
                            Err(error) => {
                                let (mut dep_paths, _) =
                                    lpm_runner::lpm_json::workspace_env_contract_watch_targets(
                                        &dir,
                                    );
                                dep_paths.extend(local_paths);
                                if let Ok(Some(location)) =
                                    lpm_workspace::find_workspace_location(&dir)
                                    && location.undeclared_project.is_none()
                                    && location
                                        .member
                                        .is_some_and(|m| lpm_workspace::is_same_directory(m, &dir))
                                    && !lpm_workspace::is_same_directory(&location.root, &dir)
                                {
                                    dep_paths.push(
                                        location
                                            .root
                                            .join("lpm.json")
                                            .to_string_lossy()
                                            .into_owned(),
                                    );
                                }
                                if !dep_paths.is_empty() {
                                    cycle_filter.replace_config_dependencies(&dep_paths);
                                }
                                return Err(error);
                            }
                        }
                    }
                    Err(error) => {
                        if let lpm_runner::lpm_json::ConfigReadError::Schema { error, .. } = &error
                        {
                            let mut deps = error.requested_paths.clone();
                            if let Ok(Some(location)) = lpm_workspace::find_workspace_location(&dir)
                                && location.undeclared_project.is_none()
                                && location
                                    .member
                                    .is_some_and(|m| lpm_workspace::is_same_directory(m, &dir))
                                && !lpm_workspace::is_same_directory(&location.root, &dir)
                            {
                                deps.push(
                                    location
                                        .root
                                        .join("lpm.json")
                                        .to_string_lossy()
                                        .into_owned(),
                                );
                            }
                            cycle_filter.replace_config_dependencies(&deps);
                        }
                        return Err(LpmError::Task(error.to_string()));
                    }
                };
                let root_watch: Vec<String> = config
                    .as_ref()
                    .and_then(|c| c.inherited_from_workspace_root.as_ref())
                    .map(|root| vec![root.join("lpm.json").to_string_lossy().into_owned()])
                    .unwrap_or_default();
                let plan = super::prepare_single_package_task_plan_with_config(
                    &dir,
                    std::slice::from_ref(&script),
                    config,
                )?;
                cycle_filter
                    .replace(task_watch_filter(&dir, &plan)?.with_config_dependencies(&root_watch));
                let _inherited_workspace_env_guard =
                    super::prevalidate_inherited_workspace_task_envs(
                        &dir,
                        plan.levels.iter().flatten().map(String::as_str),
                        mode.as_deref(),
                        plan.config.as_ref(),
                    )?;
                let report = super::execute_single_package_task_plan(
                    &dir,
                    &plan,
                    &args,
                    mode.as_deref(),
                    super::TaskExecutionOptions {
                        stop: Some(&run_signals),
                        defer_json_report: false,
                        parallel,
                        continue_on_error,
                        stream,
                        no_cache: true,
                        json_output: false,
                    },
                    &bin_hint,
                    None,
                )?;
                // A listed task that succeeded refreshes the copies, though a
                // later one failed, as a run does; a failed refresh is printed
                // when the cycle fails anyway.
                let refreshed = super::sync_injected::refresh_member_after_blocking(
                    &runtime,
                    &dir,
                    &report.succeeded_tasks(),
                    &client,
                    false,
                    false,
                )
                .into_result();
                match (report.outcome(), refreshed) {
                    (Ok(()), refreshed) => refreshed.map(drop),
                    (Err(task_error), Err(refresh_error)) => {
                        crate::cli::render_lpm_error(&refresh_error);
                        Err(task_error)
                    }
                    (Err(task_error), Ok(_)) => Err(task_error),
                }
            });
            if run_signals.is_stopped() {
                return;
            }
            match result {
                Ok(()) => install_ui::done_line(crate::install_ui::terminal_line!(
                    "{} completed. Waiting for changes...",
                    install_ui::yellow(&script)
                )),
                Err(error) => {
                    install_ui::failed_line(crate::install_ui::terminal_line!(
                        "{}: {}",
                        install_ui::yellow(&script),
                        lpm_common::sanitize_for_terminal(&error.to_string())
                    ));
                    install_ui::detail("  Waiting for changes...");
                }
            }
        }),
        filter,
        || signals.is_stopped() || env_access.check().is_err(),
    )
    .map_err(|error| LpmError::Task(format!("watch error: {error}")))?;
    env_access.check()?;
    signals.check()
}

fn task_watch_filter(
    project_dir: &Path,
    plan: &super::SinglePackageTaskPlan,
) -> Result<lpm_task::watch::WatchFilter, LpmError> {
    let mut inputs = std::collections::BTreeSet::new();
    let mut outputs = std::collections::BTreeSet::new();
    let mut all_inputs = false;
    let mut package_files = false;
    for task_name in plan.levels.iter().flatten() {
        let task = plan.tasks().get(task_name);
        if let Some(task) = task {
            outputs.extend(task.outputs.iter().cloned());
        }
        if super::task::is_meta_task(
            task_name,
            plan.tasks(),
            plan.package.as_ref().map(|p| &p.scripts),
        ) {
            continue;
        }
        if let Some(task) = task {
            package_files |= task.inputs.is_empty();
            inputs.extend(task.inputs.iter().cloned());
        } else {
            all_inputs = true;
        }
    }
    let inputs = if all_inputs {
        Vec::new()
    } else {
        inputs.into_iter().collect::<Vec<_>>()
    };
    lpm_task::watch::WatchFilter::new(
        project_dir,
        &inputs,
        &outputs.into_iter().collect::<Vec<_>>(),
    )
    .map(|filter| {
        let mut paths: Vec<_> = plan
            .config
            .as_ref()
            .and_then(|config| config.env_schema_resolution.as_ref())
            .map(|snapshot| {
                snapshot
                    .dependencies
                    .iter()
                    .map(|dependency| dependency.path.clone())
                    .collect()
            })
            .unwrap_or_default();
        if let Some(meta) = plan
            .config
            .as_ref()
            .and_then(|config| config.env_contract_origins.as_ref())
        {
            paths.extend(meta.dependency_schema_paths.iter().cloned());
        } else {
            paths.extend(lpm_runner::lpm_json::workspace_env_contract_watch_targets(project_dir).0);
        }
        let filter = if package_files && !all_inputs {
            filter.with_package_files()
        } else {
            filter
        };
        filter.with_config_files().with_config_dependencies(&paths)
    })
    .map_err(LpmError::Task)
}

/// Run a project-local binary from node_modules/.bin.
/// Synchronous fast path for `lpm exec` when no managed runtime needs downloading.
#[allow(clippy::too_many_arguments)]
pub fn try_exec_sync(
    project_dir: &Path,
    command_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    no_env_check: bool,
    no_verify_deps: bool,
    json_output: bool,
    lpm_registry_url: Option<&str>,
) -> Result<Option<()>, LpmError> {
    lpm_runner::lpm_json::with_workspace_env_contract_cache(|| {
        crate::workspace_focus::check_project_dir_within_focus(project_dir)?;
        super::ensure_folder_linked_for_run(project_dir, env_mode, None, json_output)?;
        let loaded_pkg = super::read_optional_package_with_content(project_dir);
        let pkg_content = loaded_pkg.content;
        let package = loaded_pkg.package;
        let discovered_ws = super::discover_workspace_root_for_run(project_dir)?;
        let preloaded = pkg_content.as_deref().zip(package.as_ref());
        let preloaded_ws = Some(
            discovered_ws
                .as_ref()
                .map(super::DiscoveredWorkspaceRoot::as_verify_info),
        );
        if matches!(
            crate::verify_deps::verify_deps_sync_with_workspace(
                crate::verify_deps_config::VerifyDepsCommand::Exec,
                project_dir,
                no_verify_deps,
                preloaded,
                preloaded_ws,
                lpm_registry_url,
            )?,
            crate::verify_deps::VerifyDepsSyncOutcome::NeedsAsyncInstall
        ) {
            return Ok(None);
        }
        let runtime_ctx = super::build_preloaded_project_context(
            pkg_content.as_deref(),
            package.as_ref(),
            loaded_pkg.confirmed_absent,
            discovered_ws.as_ref(),
            None,
        );
        let Some(bin_hint) = super::runtime::try_prepare_runtime_sync_with_context(
            project_dir,
            false,
            &runtime_ctx,
        )?
        else {
            return Ok(None);
        };
        exec_with_hint(
            project_dir,
            command_name,
            extra_args,
            env_mode,
            no_env_check,
            &bin_hint,
        )?;
        Ok(Some(()))
    })
}

pub async fn exec(
    project_dir: &Path,
    command_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    no_env_check: bool,
) -> Result<(), LpmError> {
    crate::workspace_focus::check_project_dir_within_focus(project_dir)?;
    let bin_hint = prepare_runtime(project_dir, false).await?;
    exec_with_hint(
        project_dir,
        command_name,
        extra_args,
        env_mode,
        no_env_check,
        &bin_hint,
    )
}

fn exec_with_hint(
    project_dir: &Path,
    command_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    no_env_check: bool,
    bin_hint: &ManagedRuntimeHint,
) -> Result<(), LpmError> {
    install_ui::phase_line(crate::install_ui::terminal_line!(
        "Executing {}",
        install_ui::yellow(command_name)
    ));
    let start = std::time::Instant::now();
    super::nested_pm::run_local_tool(
        project_dir,
        command_name,
        extra_args,
        env_mode,
        no_env_check,
        bin_hint,
    )?;
    install_ui::done_line(crate::install_ui::terminal_line!(
        "Done · exited 0 in {}",
        install_ui::green(&install_ui::format_duration(start.elapsed())),
    ));
    Ok(())
}

pub(crate) fn check_file_target_within_focus(
    project_dir: &Path,
    file_path: &str,
) -> Result<(), LpmError> {
    crate::workspace_focus::check_paths_within_focus(
        project_dir,
        &[std::path::PathBuf::from(file_path)],
    )?;
    Ok(())
}

/// Synchronous fast path for `lpm <file>` when dependencies are verified and no managed runtime needs downloading.
#[allow(clippy::too_many_arguments)]
pub fn try_run_file_sync(
    project_dir: &Path,
    file_path: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    no_env_check: bool,
    no_verify_deps: bool,
    plain_node: bool,
    json_output: bool,
    lpm_registry_url: Option<&str>,
) -> Result<Option<()>, LpmError> {
    lpm_runner::lpm_json::with_workspace_env_contract_cache(|| {
        check_file_target_within_focus(project_dir, file_path)?;
        super::ensure_folder_linked_for_run(project_dir, env_mode, None, json_output)?;
        let loaded_pkg = super::read_optional_package_with_content(project_dir);
        let pkg_content = loaded_pkg.content;
        let package = loaded_pkg.package;
        let discovered_ws = super::discover_workspace_root_for_run(project_dir)?;
        let preloaded = pkg_content.as_deref().zip(package.as_ref());
        let preloaded_ws = Some(
            discovered_ws
                .as_ref()
                .map(super::DiscoveredWorkspaceRoot::as_verify_info),
        );
        if matches!(
            crate::verify_deps::verify_deps_sync_with_workspace(
                crate::verify_deps_config::VerifyDepsCommand::Run,
                project_dir,
                no_verify_deps,
                preloaded,
                preloaded_ws,
                lpm_registry_url,
            )?,
            crate::verify_deps::VerifyDepsSyncOutcome::NeedsAsyncInstall
        ) {
            return Ok(None);
        }
        let runtime_ctx = super::build_preloaded_project_context(
            pkg_content.as_deref(),
            package.as_ref(),
            loaded_pkg.confirmed_absent,
            discovered_ws.as_ref(),
            None,
        );
        let Some(bin_hint) = super::runtime::try_prepare_runtime_sync_with_context(
            project_dir,
            false,
            &runtime_ctx,
        )?
        else {
            return Ok(None);
        };
        lpm_runner::script::set_skip_env_validation(no_env_check);
        let options = exec_options(env_mode, no_env_check, plain_node, bin_hint);
        exec_once(project_dir, file_path, extra_args, &options)?;
        Ok(Some(()))
    })
}

/// Execute a source file directly, auto-detecting the runtime.
pub async fn run_file(
    project_dir: &Path,
    file_path: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    no_env_check: bool,
    plain_node: bool,
) -> Result<(), LpmError> {
    check_file_target_within_focus(project_dir, file_path)?;
    let bin_hint = prepare_runtime(project_dir, false).await?;
    let options = exec_options(env_mode, no_env_check, plain_node, bin_hint);
    exec_once(project_dir, file_path, extra_args, &options)
}

fn exec_once(
    project_dir: &Path,
    file_path: &str,
    extra_args: &[String],
    options: &lpm_runner::exec::ExecOptions,
) -> Result<(), LpmError> {
    let plan = lpm_runner::exec::build_exec_plan(project_dir, file_path, extra_args, options)?;
    install_ui::phase_line(crate::install_ui::terminal_line!(
        "Executing {} with {}",
        lpm_common::sanitize_terminal_inline(file_path),
        install_ui::yellow(&plan.runtime_label())
    ));
    let start = std::time::Instant::now();
    lpm_runner::exec::execute_exec_plan(project_dir, &plan)?;
    install_ui::done_line(crate::install_ui::terminal_line!(
        "Done · exited 0 in {}",
        install_ui::green(&install_ui::format_duration(start.elapsed())),
    ));
    Ok(())
}

pub async fn run_file_watch(
    project_dir: &Path,
    file_path: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    no_env_check: bool,
    plain_node: bool,
) -> Result<(), LpmError> {
    check_file_target_within_focus(project_dir, file_path)?;
    let bin_hint = prepare_runtime(project_dir, false).await?;
    let options = exec_options(env_mode, no_env_check, plain_node, bin_hint);
    let plan = lpm_runner::exec::build_exec_plan(project_dir, file_path, extra_args, &options)?;
    let signals = Arc::new(lpm_runner::execution::ExecutionSignals::new()?);
    let run_signals = Arc::clone(&signals);

    install_ui::phase_untrusted(&format!(
        "Watching {} (Ctrl+C to stop)",
        lpm_common::sanitize_terminal_inline(file_path)
    ));

    let dir = project_dir.to_path_buf();
    let file = file_path.to_string();
    let watched_file = plan.resolved_path.clone();
    let plan_for_watch = plan;
    let env_access = lpm_runner::env_access::EnvAccessScope::default();
    let cycle_env_access = env_access.clone();

    let watch_dir = project_dir.to_path_buf();
    let cycle_config = Arc::new(std::sync::Mutex::new(FileWatchConfig::default()));
    let capture_config = Arc::clone(&cycle_config);
    lpm_task::watch::watch_file_and_run_with_config(
        &watched_file,
        project_dir,
        Box::new(move || {
            let mut cycle = capture_config
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            cycle.paths(&watch_dir)
        }),
        Box::new(move || {
            let mut stderr = std::io::stderr();
            if stderr.is_terminal() {
                let _ = write!(stderr, "\x1B[2J\x1B[1;1H");
                let _ = stderr.flush();
            }

            install_ui::phase_line(crate::install_ui::terminal_line!(
                "watch executing {} with {}",
                install_ui::yellow(&file),
                install_ui::yellow(&plan_for_watch.runtime_label())
            ));
            let start = std::time::Instant::now();

            let result = cycle_env_access.run(|| {
                let config = cycle_config
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .captured
                    .take()
                    .ok_or_else(|| {
                        LpmError::Internal("missing file watch configuration snapshot".into())
                    })?
                    .map_err(LpmError::Task)?;
                lpm_runner::exec::execute_exec_plan_with_config_and_signals(
                    &dir,
                    &plan_for_watch,
                    config.as_ref(),
                    &run_signals,
                )
            });
            if run_signals.is_stopped() {
                return;
            }
            match result {
                Ok(()) => {
                    install_ui::done_line(crate::install_ui::terminal_line!(
                        "{} completed in {}. Waiting for changes...",
                        install_ui::yellow(&file),
                        install_ui::green(&install_ui::format_duration(start.elapsed())),
                    ));
                }
                Err(e) => {
                    install_ui::failed_line(crate::install_ui::terminal_line!(
                        "{}: {}",
                        install_ui::yellow(&file),
                        lpm_common::sanitize_for_terminal(&e.to_string())
                    ));
                    install_ui::detail("  Waiting for changes...");
                }
            }
        }),
        || signals.is_stopped() || env_access.check().is_err(),
    )
    .map_err(|e| LpmError::Task(format!("watch error: {e}")))?;

    env_access.check()?;
    signals.check()
}

fn exec_options(
    env_mode: Option<&str>,
    no_env_check: bool,
    plain_node: bool,
    managed_runtime_hint: lpm_runner::bin_path::ManagedRuntimeHint,
) -> lpm_runner::exec::ExecOptions {
    lpm_runner::exec::ExecOptions {
        env_mode: env_mode.map(str::to_string),
        no_env_check,
        managed_runtime_hint,
        plain_node,
        runtime_cache_root: None,
        recorded_node_versions: crate::engine_check::recorded_node_versions(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn file_watch_initial_execution_reloads_sources_changed_during_registration() {
        for scenario in ["root", "fragment", "missing-import", "missing-root"] {
            let project = tempfile::tempdir().expect("project");
            let root = project.path().join("lpm.json");
            let fragment = project.path().join("base.json");
            if scenario != "missing-root" {
                let content = if scenario == "root" {
                    r#"{"envSchema":{"vars":{}}}"#
                } else {
                    r#"{"envSchema":{"extends":["base.json"]}}"#
                };
                std::fs::write(&root, content).expect("root");
            }
            if scenario == "fragment" {
                std::fs::write(&fragment, r#"{"vars":{"VALUE":{"default":"before"}}}"#)
                    .expect("fragment");
            }
            let entry = project.path().join("entry.cjs");
            std::fs::write(&entry, "").expect("entry");
            let captured = Arc::new(std::sync::Mutex::new(FileWatchConfig::default()));
            let capture = Arc::clone(&captured);
            let dir = project.path().to_path_buf();
            let stop = Arc::new(AtomicBool::new(false));
            let finished = Arc::clone(&stop);
            let mut first = true;
            lpm_task::watch::watch_file_and_run_with_config(
                &entry,
                project.path(),
                Box::new(move || {
                    let paths = capture.lock().expect("capture").paths(&dir);
                    if first {
                        first = false;
                        if scenario == "root" || scenario == "missing-root" {
                            std::fs::write(
                                &root,
                                r#"{"envSchema":{"vars":{"VALUE":{"default":"after!"}}}}"#,
                            )
                            .expect("replace root");
                        } else {
                            std::fs::write(&fragment, r#"{"vars":{"VALUE":{"default":"after!"}}}"#)
                                .expect("replace fragment");
                        }
                    }
                    paths
                }),
                Box::new(move || {
                    let config = captured
                        .lock()
                        .expect("capture")
                        .captured
                        .take()
                        .expect("captured")
                        .expect("repaired config")
                        .expect("root config");
                    let schema = config.env_schema.expect("schema");
                    assert_eq!(
                        schema.vars["VALUE"].default.as_deref(),
                        Some("after!"),
                        "{scenario}"
                    );
                    finished.store(true, Ordering::SeqCst);
                }),
                || stop.load(Ordering::SeqCst),
            )
            .expect("watch registration");
        }
    }

    #[test]
    fn file_watch_unchanged_initial_capture_reuses_the_resolved_graph() {
        let project = tempfile::tempdir().expect("project");
        std::fs::write(
            project.path().join("lpm.json"),
            r#"{"envSchema":{"vars":{}}}"#,
        )
        .expect("root");
        let mut cycle = FileWatchConfig::default();
        cycle.paths(project.path());
        let snapshot = Arc::clone(
            cycle
                .captured
                .as_ref()
                .unwrap()
                .as_ref()
                .unwrap()
                .as_ref()
                .unwrap()
                .env_schema_resolution
                .as_ref()
                .unwrap(),
        );
        cycle.paths(project.path());
        let current = cycle
            .captured
            .as_ref()
            .unwrap()
            .as_ref()
            .unwrap()
            .as_ref()
            .unwrap()
            .env_schema_resolution
            .as_ref()
            .unwrap();
        assert!(Arc::ptr_eq(&snapshot, current));
    }
}
