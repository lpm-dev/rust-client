pub(crate) mod cache;
mod dlx;
mod dlx_policy;
pub(crate) mod format;
pub(crate) mod nested_pm;
mod parallel;
pub(crate) use lpm_cli_install::run_runtime as runtime;
mod sequential;
mod single;
pub(crate) use single::run_with_reserved_stdout;
mod sync_injected;
pub(crate) use sync_injected::refresh_left_by_installs;
pub(crate) mod task;
mod workspace;

use lpm_common::LpmError;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use crate::install_ui;

pub use dlx::{DlxOptions, dlx, dlx_with_socket_scope, initializer_package, try_dlx_cached_sync};
pub(crate) use runtime::{
    dev_engine_constraints_require_probe, enforce_dev_engine_runtime_checks,
    ensure_detected_runtimes_for_project, ensure_member_runtimes_with_root, ensure_runtime_bounded,
    inherit_workspace_root_runtimes, load_locked_runtimes_for_project,
    prepare_runtime_with_context, try_prepare_runtime_sync_with_context,
    validate_dev_engine_runtime_constraints,
    validate_runtime_requirements_with_cache_and_root_constraints,
    validate_runtime_with_cache_and_bun, verify_runtime_hint_against_locked,
};
pub use runtime::{ensure_runtime, prepare_runtime, try_prepare_runtime_sync};
pub(crate) use single::check_file_target_within_focus;
pub use single::{exec, run_file, run_file_watch, run_watch, try_exec_sync, try_run_file_sync};
pub use workspace::run_workspace;

use parallel::{TaskStart, run_tasks_parallel};
use sequential::run_tasks_sequential;
use task::reject_direct_hidden_scripts;

/// Shared pre-link cron approval guard for all sync and async run/exec/file
/// entry points: records the explicit CLI `--env`, enforces the metadata-only
/// cron Vault approval gate before key storage is touched, and skips
/// `ensure_folder_linked` when running inside a cron child process.
pub(crate) fn ensure_folder_linked_for_run(
    project_dir: &Path,
    explicit_env_mode: Option<&str>,
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    json_output: bool,
) -> Result<(), LpmError> {
    lpm_runner::dotenv::set_cron_cli_explicit_env(explicit_env_mode);
    let owned_config;
    let effective_config = match lpm_config {
        Some(cfg) => Some(cfg),
        None if std::env::var_os("LPM_CRON").is_some_and(|v| v == "1") => {
            owned_config =
                lpm_runner::lpm_json::read_lpm_json_with_workspace_env_contract(project_dir)
                    .ok()
                    .flatten();
            owned_config.as_ref()
        }
        None => None,
    };
    lpm_runner::dotenv::check_cron_env_approval_for_run(
        project_dir,
        explicit_env_mode,
        effective_config,
    )?;
    if lpm_runner::dotenv::cron_preloaded_covers_run(
        project_dir,
        explicit_env_mode,
        effective_config,
    ) {
        return Ok(());
    }
    crate::commands::env::links::ensure_folder_linked(project_dir, json_output)
}

/// Run scripts in a single package, with task dependency enforcement.
///
/// Always builds a task dependency graph from lpm.json, expanding `dependsOn`
/// prerequisites even for single-script invocations. When `parallel` is true,
/// independent tasks run concurrently; otherwise they run in topological order.
///
/// Supports `--no-bail` to keep running after failures, `--stream` for
/// interleaved output with task prefixes, and
/// `--no-cache` to skip task caching.
/// Synchronous fast path for single-package `lpm run` when no managed runtime
/// needs downloading and remote task caching is not configured. Returns
/// `Ok(None)` to fall back to the async path.
#[allow(clippy::too_many_arguments)]
pub fn try_run_multi_sync(
    project_dir: &Path,
    scripts: &[String],
    extra_args: &[String],
    env_mode: Option<&str>,
    parallel: bool,
    continue_on_error: bool,
    stream: bool,
    no_cache: bool,
    no_verify_deps: bool,
    json_output: bool,
    lpm_registry_url: Option<&str>,
    on_commit: impl FnOnce() -> Result<(), LpmError>,
) -> Result<Option<()>, LpmError> {
    if scripts.is_empty() {
        on_commit()?;
        return list_scripts(project_dir, json_output).map(Some);
    }
    lpm_runner::lpm_json::with_workspace_env_contract_cache(|| {
        crate::workspace_focus::check_project_dir_within_focus(project_dir)?;
        reject_direct_hidden_scripts(scripts)?;
        let loaded_pkg = read_optional_package_with_content(project_dir);
        let pkg_content = loaded_pkg.content;
        let package = loaded_pkg.package;
        let pkg_confirmed_absent = loaded_pkg.confirmed_absent;
        let (lpm_config, discovered_ws) =
            read_effective_lpm_json_and_workspace(project_dir, package.as_ref())?;
        let plan = prepare_single_package_task_plan_with_loaded(
            project_dir,
            scripts,
            lpm_config,
            package,
        )?;
        lpm_runner::dotenv::set_cron_cli_explicit_env(env_mode);
        lpm_runner::dotenv::check_cron_env_approval_for_run(
            project_dir,
            env_mode,
            plan.config.as_ref(),
        )?;
        // Remote task cache requires an authenticated SessionManager and async
        // background-upload drain (`finish_background_work`); fall back before
        // probing runtimes so engine warnings are never emitted twice.
        if !no_cache && crate::commands::remote_cache::remote_cache_requested(plan.config.as_ref())
        {
            return Ok(None);
        }
        // Refreshing injected copies installs, which runs async.
        if sync_injected::may_follow(
            discovered_ws.as_ref().map(|ws| &ws.root_package),
            &plan.task_names(),
        ) {
            return Ok(None);
        }
        // Authorize the project folder before probing project-local `node_modules/.bin/node`
        // or running dependency freshness checks. Cron approval was already
        // validated above for this exact `plan.config`.
        if !lpm_runner::dotenv::cron_preloaded_covers_run(
            project_dir,
            env_mode,
            plan.config.as_ref(),
        ) {
            crate::commands::env::links::ensure_folder_linked(project_dir, json_output)?;
        }
        let preloaded = pkg_content.as_deref().zip(plan.package.as_ref());
        let preloaded_ws = Some(
            discovered_ws
                .as_ref()
                .map(DiscoveredWorkspaceRoot::as_verify_info),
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
        let runtime_ctx = build_preloaded_project_context(
            pkg_content.as_deref(),
            plan.package.as_ref(),
            pkg_confirmed_absent,
            discovered_ws.as_ref(),
            Some(plan.config.as_ref()),
        );
        let Some(bin_hint) =
            try_prepare_runtime_sync_with_context(project_dir, json_output, &runtime_ctx)?
        else {
            return Ok(None);
        };
        on_commit()?;
        run_single_package_plan_sync(
            project_dir,
            scripts,
            extra_args,
            env_mode,
            parallel,
            continue_on_error,
            stream,
            no_cache,
            json_output,
            &bin_hint,
            None,
            &plan,
        )
        .finish()?;
        Ok(Some(()))
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn run_multi(
    project_dir: &Path,
    scripts: &[String],
    extra_args: &[String],
    env_mode: Option<&str>,
    parallel: bool,
    continue_on_error: bool,
    stream: bool,
    no_cache: bool,
    json_output: bool,
    session: Option<Arc<lpm_auth::SessionManager>>,
    client: &lpm_registry::RegistryClient,
) -> Result<(), LpmError> {
    if scripts.is_empty() {
        return list_scripts(project_dir, json_output);
    }
    crate::workspace_focus::check_project_dir_within_focus(project_dir)?;
    let loaded_pkg = read_optional_package_with_content(project_dir);
    let pkg_content = loaded_pkg.content;
    let package = loaded_pkg.package;
    let (lpm_config, discovered_ws) =
        read_effective_lpm_json_and_workspace(project_dir, package.as_ref())?;
    let runtime_ctx = build_preloaded_project_context(
        pkg_content.as_deref(),
        package.as_ref(),
        loaded_pkg.confirmed_absent,
        discovered_ws.as_ref(),
        Some(lpm_config.as_ref()),
    );
    let bin_hint = prepare_runtime_with_context(project_dir, json_output, runtime_ctx).await?;
    reject_direct_hidden_scripts(scripts)?;

    let plan =
        prepare_single_package_task_plan_with_loaded(project_dir, scripts, lpm_config, package)?;
    let run = run_single_package_plan_sync(
        project_dir,
        scripts,
        extra_args,
        env_mode,
        parallel,
        continue_on_error,
        stream,
        no_cache,
        json_output,
        &bin_hint,
        session,
        &plan,
    );
    match sync_injected::refresh_after(project_dir, &run.succeeded, client, json_output).await {
        Ok(injected_copies) => run.finish_with(&injected_copies),
        // The failed refresh is the command's one outcome.
        Err(refresh_error) if run.result.is_ok() => Err(refresh_error),
        Err(refresh_error) => {
            crate::cli::render_lpm_error(&refresh_error);
            run.finish()
        }
    }
}

/// What a run of a project's task plan did: the tasks that succeeded, the
/// run's outcome, and with `--json` its report, which the caller prints
/// once nothing after the run can fail the command.
struct PlanRun {
    succeeded: Vec<String>,
    result: Result<(), LpmError>,
    json_report: Option<(format::TaskRunReport, std::time::Duration)>,
}

impl PlanRun {
    /// The run's outcome, its JSON report printed.
    fn finish(self) -> Result<(), LpmError> {
        self.finish_with(&sync_injected::RefreshReport::default())
    }

    /// [`Self::finish`], the report holding the copies a refresh after the
    /// run refreshed and left.
    fn finish_with(self, injected_copies: &sync_injected::RefreshReport) -> Result<(), LpmError> {
        if let Some((report, elapsed)) = &self.json_report {
            report.print_json_summary(*elapsed, injected_copies)?;
        }
        self.result
    }
}

/// Bare `lpm run`: the names `lpm run <name>` accepts. The terminal shows
/// what each runs, URL credentials removed; JSON lists names and where each
/// is defined, without commands, which can hold credentials.
fn list_scripts(project_dir: &Path, json_output: bool) -> Result<(), LpmError> {
    let scripts = lpm_runner::script::list_scripts(project_dir)?;
    if json_output {
        let listed = scripts
            .iter()
            .map(
                |script| serde_json::json!({"name": script.name, "source": script.source.as_str()}),
            )
            .collect::<Vec<_>>();
        println!(
            "{}",
            crate::output::format_json_answer(&serde_json::json!({
                "success": true,
                "scripts": listed,
                "total": scripts.len(),
            }))?
        );
        return Ok(());
    }
    println!("{}", install_ui::section("Scripts"));
    let mut table = install_ui::Table::new();
    for script in &scripts {
        let command = script
            .command
            .as_deref()
            .map(lpm_http::redact_urls_in_lines)
            .unwrap_or_default();
        table.row([install_ui::cyan(&script.name), install_ui::dim(&command)]);
    }
    table.print_stdout();
    Ok(())
}

#[derive(Eq, Hash, PartialEq)]
struct InheritedTaskPrevalidationKey {
    storage_key: String,
    file_path: Option<String>,
    requested_label: Option<String>,
    inherited_outer: bool,
    root_inherited: bool,
}

fn prevalidate_inherited_workspace_task_envs<'a>(
    project_dir: &Path,
    task_names: impl IntoIterator<Item = &'a str>,
    env_mode: Option<&str>,
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
) -> Result<Option<lpm_runner::dotenv::ScopedWorkspaceAllowedMissingEnvs>, LpmError> {
    if env_mode.is_some() || lpm_runner::dotenv::is_cron_env_preloaded() {
        return Ok(None);
    }
    let Some(config) = lpm_config else {
        return Ok(None);
    };
    let Some(workspace_root) = config.inherited_from_workspace_root.as_deref() else {
        return Ok(None);
    };

    let mut root_inherited_tasks: Vec<(&str, &str)> = Vec::new();
    let mut non_inherited_tasks: Vec<&str> = Vec::new();
    for task_name in task_names {
        let member_set_env = config
            .task_fields_set
            .get(task_name)
            .is_some_and(|fields| fields.env);
        if !member_set_env
            && let Some(inherited_env) = config
                .tasks
                .get(task_name)
                .and_then(|task| task.env.as_deref())
        {
            root_inherited_tasks.push((task_name, inherited_env));
        } else {
            non_inherited_tasks.push(task_name);
        }
    }

    if root_inherited_tasks.is_empty() {
        return Ok(None);
    }

    let global_allow_missing = lpm_runner::dotenv::allow_missing_env();
    let mut cache = lpm_runner::dotenv::DotenvFileCache::default();
    let mut checked_keys: HashSet<InheritedTaskPrevalidationKey> = HashSet::new();
    let mut verified_root_envs: HashSet<(String, bool)> = HashSet::new();
    let mut allowed_pairs: Vec<(std::path::PathBuf, String)> = Vec::new();

    // 1. Validate root-inherited tasks: enforce this member's configured files first,
    //    then check whether the current member already knows the env BEFORE scanning
    //    workspace siblings (still validating root configured files).
    for (task_name, inherited_env) in root_inherited_tasks {
        let target = lpm_runner::script::resolve_script_env_for_prevalidation(
            project_dir,
            task_name,
            None,
            Some(config),
        )?;
        let key = InheritedTaskPrevalidationKey {
            storage_key: target.resolved.storage_key.clone(),
            file_path: target.resolved.file_path.clone(),
            requested_label: target.requested_label.clone(),
            inherited_outer: target.inherited_outer,
            root_inherited: true,
        };
        if !checked_keys.insert(key) {
            continue;
        }
        // Enforce this member's configured files first (even with `--allow-missing-env`).
        lpm_runner::dotenv::prevalidate_resolved_environment(
            project_dir,
            &target.resolved,
            target.requested_label.as_deref(),
            Some(config),
            Some(true),
            &mut cache,
        )?;
        let member_knows_env = lpm_runner::dotenv::project_knows_environment(
            project_dir,
            &target.resolved,
            Some(config),
        )?;
        let needs_workspace_existence = !global_allow_missing && !member_knows_env;
        if verified_root_envs.insert((inherited_env.to_owned(), needs_workspace_existence)) {
            workspace::validate_workspace_root_inherited_env(
                workspace_root,
                inherited_env,
                needs_workspace_existence,
            )?;
        }
        if needs_workspace_existence
            && !target.resolved.implicit_default
            && target.resolved.storage_key != lpm_env::DEFAULT_ENVIRONMENT
        {
            allowed_pairs.push((project_dir.to_path_buf(), target.resolved.storage_key));
        }
    }

    // 2. BEFORE activating `ScopedWorkspaceAllowedMissingEnvs::allow`, strictly
    //    pre-validate every non-inherited task in the plan so a member-own
    //    `tasks.<name>.env` or `env.<script>` cannot ride on a sibling task's
    //    root-inherited allowance.
    for task_name in non_inherited_tasks {
        let target = lpm_runner::script::resolve_script_env_for_prevalidation(
            project_dir,
            task_name,
            None,
            Some(config),
        )?;
        let key = InheritedTaskPrevalidationKey {
            storage_key: target.resolved.storage_key.clone(),
            file_path: target.resolved.file_path.clone(),
            requested_label: target.requested_label.clone(),
            inherited_outer: target.inherited_outer,
            root_inherited: false,
        };
        if !checked_keys.insert(key) {
            continue;
        }
        lpm_runner::dotenv::prevalidate_resolved_environment(
            project_dir,
            &target.resolved,
            target.requested_label.as_deref(),
            Some(config),
            target.inherited_outer.then_some(true),
            &mut cache,
        )?;
    }

    if allowed_pairs.is_empty() {
        Ok(None)
    } else {
        Ok(Some(
            lpm_runner::dotenv::ScopedWorkspaceAllowedMissingEnvs::allow(allowed_pairs),
        ))
    }
}

#[allow(clippy::too_many_arguments)]
fn run_single_package_plan_sync(
    project_dir: &Path,
    scripts: &[String],
    extra_args: &[String],
    env_mode: Option<&str>,
    parallel: bool,
    continue_on_error: bool,
    stream: bool,
    no_cache: bool,
    json_output: bool,
    bin_hint: &lpm_runner::bin_path::ManagedRuntimeHint,
    session: Option<Arc<lpm_auth::SessionManager>>,
    plan: &SinglePackageTaskPlan,
) -> PlanRun {
    let tasks = plan.tasks();
    let levels = &plan.levels;

    let _inherited_workspace_env_guard = match prevalidate_inherited_workspace_task_envs(
        project_dir,
        levels.iter().flatten().map(String::as_str),
        env_mode,
        plan.config.as_ref(),
    ) {
        Ok(guard) => guard,
        Err(error) => {
            return PlanRun {
                succeeded: Vec::new(),
                result: Err(error),
                json_report: None,
            };
        }
    };

    let total_tasks: usize = levels.iter().map(|l| l.len()).sum();

    // Fast path: single task with no dependencies — reuse the already-loaded
    // lpm.json and package.json instead of re-reading them.
    let has_lpm_task_command = scripts.first().is_some_and(|script| {
        tasks
            .get(script)
            .and_then(|task| task.command.as_ref())
            .is_some()
    });
    if total_tasks == 1 && scripts.len() == 1 && !json_output && !stream && !has_lpm_task_command {
        let result = single::run_with_loaded_context(
            project_dir,
            &scripts[0],
            extra_args,
            env_mode,
            no_cache,
            bin_hint,
            session,
            false,
            plan.config.as_ref(),
            plan.package.as_ref(),
        );
        return PlanRun {
            succeeded: if result.is_ok() {
                vec![scripts[0].clone()]
            } else {
                Vec::new()
            },
            result,
            json_report: None,
        };
    }

    let started = std::time::Instant::now();
    let signals = lpm_runner::execution::ExecutionSignals::new().ok();
    let report = match execute_single_package_task_plan(
        project_dir,
        plan,
        extra_args,
        env_mode,
        TaskExecutionOptions {
            stop: signals.as_ref(),
            defer_json_report: json_output,
            parallel,
            continue_on_error,
            stream,
            no_cache,
            json_output,
        },
        bin_hint,
        session,
    ) {
        Ok(report) => report,
        Err(error) => {
            return PlanRun {
                succeeded: Vec::new(),
                result: Err(error),
                json_report: None,
            };
        }
    };
    let succeeded = report.succeeded_tasks();
    let result = if let Some(sig_err) = signals.as_ref().and_then(|s| s.check().err()) {
        Err(sig_err)
    } else if total_tasks == 1 && scripts.len() == 1 {
        report.single_outcome()
    } else {
        report.outcome()
    };
    PlanRun {
        succeeded,
        result,
        json_report: json_output.then(|| (report, started.elapsed())),
    }
}

struct SinglePackageTaskPlan {
    config: Option<lpm_runner::lpm_json::LpmJsonConfig>,
    package: Option<lpm_workspace::PackageJson>,
    levels: Vec<Vec<String>>,
    sequential: Vec<String>,
    requested: Vec<String>,
}

impl SinglePackageTaskPlan {
    /// Every task the plan runs.
    fn task_names(&self) -> Vec<&str> {
        self.levels.iter().flatten().map(String::as_str).collect()
    }

    fn tasks(&self) -> &HashMap<String, lpm_runner::lpm_json::TaskConfig> {
        static EMPTY: std::sync::OnceLock<HashMap<String, lpm_runner::lpm_json::TaskConfig>> =
            std::sync::OnceLock::new();
        self.config
            .as_ref()
            .map_or_else(|| EMPTY.get_or_init(HashMap::new), |config| &config.tasks)
    }
}

pub(crate) fn read_workspace_root_tasks_config(
    workspace_root: &Path,
) -> Result<Option<lpm_runner::lpm_json::LpmJsonConfig>, LpmError> {
    match lpm_runner::lpm_json::read_lpm_json_detailed(workspace_root) {
        Ok(config) => Ok(config),
        Err(lpm_runner::lpm_json::ConfigReadError::Schema { config, .. }) => Ok(Some(*config)),
        Err(
            err @ (lpm_runner::lpm_json::ConfigReadError::UnknownKey { .. }
            | lpm_runner::lpm_json::ConfigReadError::InvalidCacheEnv { .. }),
        ) => Err(err.into_lpm_error()),
        Err(lpm_runner::lpm_json::ConfigReadError::Configuration(message)) => {
            Err(LpmError::Task(format!(
                "failed to read {}: {message}",
                workspace_root.join("lpm.json").display()
            )))
        }
    }
}

fn read_local_and_root_tasks_lpm_json_for_project(
    project_dir: &Path,
    package: Option<&lpm_workspace::PackageJson>,
) -> Result<(Option<lpm_runner::lpm_json::LpmJsonConfig>, bool), LpmError> {
    let member_config = lpm_runner::lpm_json::read_lpm_json_for_task(project_dir)?;
    merge_local_and_root_tasks_lpm_json(project_dir, member_config, package)
}

pub(super) struct DiscoveredWorkspaceRoot {
    pub root: std::path::PathBuf,
    pub root_package: lpm_workspace::PackageJson,
    pub is_undeclared: bool,
}

impl DiscoveredWorkspaceRoot {
    pub(super) fn as_verify_info(&self) -> crate::verify_deps::PreloadedWorkspaceInfo<'_> {
        crate::verify_deps::PreloadedWorkspaceInfo {
            root: &self.root,
            root_package: &self.root_package,
            is_undeclared: self.is_undeclared,
        }
    }
}

pub(super) struct LoadedOptionalPackage {
    pub content: Option<String>,
    pub package: Option<lpm_workspace::PackageJson>,
    pub confirmed_absent: bool,
}

pub(super) fn build_preloaded_project_context<'a>(
    pkg_content: Option<&'a str>,
    package: Option<&'a lpm_workspace::PackageJson>,
    confirmed_absent: bool,
    discovered_ws: Option<&'a DiscoveredWorkspaceRoot>,
    loaded_lpm_config: Option<Option<&'a lpm_runner::lpm_json::LpmJsonConfig>>,
) -> crate::engine_check::PreloadedProjectContext<'a> {
    let lpm_json_runtime_specs = loaded_lpm_config.map(|cfg_opt| {
        let node = cfg_opt.and_then(|cfg| cfg.runtime.get("node").map(String::as_str));
        let bun = cfg_opt.and_then(|cfg| cfg.runtime.get("bun").map(String::as_str));
        (node, bun)
    });
    let package_content = match pkg_content {
        Some(raw) => Some(Some(raw)),
        None if confirmed_absent => Some(None),
        None => None,
    };
    let preloaded_package = match package {
        Some(pkg) => crate::engine_check::PreloadedPackage::Parsed(pkg),
        None if confirmed_absent => crate::engine_check::PreloadedPackage::Absent,
        None => crate::engine_check::PreloadedPackage::Unprobed,
    };
    crate::engine_check::PreloadedProjectContext {
        package_content,
        package: preloaded_package,
        workspace_root: Some(discovered_ws.map(|ws| (ws.root.as_path(), &ws.root_package))),
        lpm_json_runtime_specs,
    }
}

pub(super) fn discover_workspace_root_for_run(
    project_dir: &Path,
) -> Result<Option<DiscoveredWorkspaceRoot>, LpmError> {
    let Some((location, root_package)) =
        lpm_workspace::find_workspace_location_with_package(project_dir).map_err(|error| {
            LpmError::Workspace(format!("could not discover workspace: {error}"))
        })?
    else {
        return Ok(None);
    };
    Ok(Some(DiscoveredWorkspaceRoot {
        root: location.root,
        root_package,
        is_undeclared: location.undeclared_project.is_some(),
    }))
}

/// [`read_effective_lpm_json_for_project`], and the enclosing workspace root
/// discovery snapshot read while resolving inherited tasks.
fn read_effective_lpm_json_and_workspace(
    project_dir: &Path,
    package: Option<&lpm_workspace::PackageJson>,
) -> Result<
    (
        Option<lpm_runner::lpm_json::LpmJsonConfig>,
        Option<DiscoveredWorkspaceRoot>,
    ),
    LpmError,
> {
    let member_config = lpm_runner::lpm_json::read_lpm_json_for_task(project_dir)?;
    let Some((location, root_package)) =
        lpm_workspace::find_workspace_location_with_package(project_dir)
            .map_err(|error| LpmError::Workspace(error.to_string()))?
    else {
        return Ok((member_config, None));
    };
    let (merged, in_declared_workspace) =
        inherit_tasks(project_dir, member_config, package, &location)?;
    let effective = if in_declared_workspace {
        lpm_runner::lpm_json::apply_workspace_env_contract(project_dir, merged, None)
            .map_err(LpmError::EnvValidation)?
    } else {
        merged
    };
    let discovered = DiscoveredWorkspaceRoot {
        root: location.root,
        root_package,
        is_undeclared: location.undeclared_project.is_some(),
    };
    Ok((effective, Some(discovered)))
}

fn merge_local_and_root_tasks_lpm_json(
    project_dir: &Path,
    member_config: Option<lpm_runner::lpm_json::LpmJsonConfig>,
    package: Option<&lpm_workspace::PackageJson>,
) -> Result<(Option<lpm_runner::lpm_json::LpmJsonConfig>, bool), LpmError> {
    let Some(location) = lpm_workspace::find_workspace_location(project_dir)
        .map_err(|error| LpmError::Workspace(error.to_string()))?
    else {
        return Ok((member_config, false));
    };
    inherit_tasks(project_dir, member_config, package, &location)
}

fn inherit_tasks(
    project_dir: &Path,
    member_config: Option<lpm_runner::lpm_json::LpmJsonConfig>,
    package: Option<&lpm_workspace::PackageJson>,
    location: &lpm_workspace::WorkspaceLocation<'_>,
) -> Result<(Option<lpm_runner::lpm_json::LpmJsonConfig>, bool), LpmError> {
    if lpm_workspace::is_same_directory(&location.root, project_dir) {
        let adjusted = member_config.map(|mut config| {
            for (name, task) in &mut config.tasks {
                let effective_cmd = task.command.as_deref().or_else(|| {
                    package
                        .and_then(|pkg| pkg.scripts.get(name))
                        .map(String::as_str)
                });
                if effective_cmd
                    .is_some_and(crate::commands::verify::script_delegates_to_any_workspace_fanout)
                {
                    task.cache = false;
                    task.outputs.clear();
                    if task.command.is_none() {
                        task.depends_on.retain(|dep| !dep.starts_with('^'));
                    }
                }
            }
            config
        });
        return Ok((adjusted, true));
    }
    let Some(member_dir) = location.member else {
        return Ok((member_config, false));
    };
    if location.undeclared_project.is_some()
        || !lpm_workspace::is_same_directory(member_dir, project_dir)
    {
        return Ok((member_config, false));
    }
    let Some(root_config) = read_workspace_root_tasks_config(&location.root)? else {
        return Ok((member_config, true));
    };
    let empty_scripts = HashMap::new();
    let scripts = package.map_or(&empty_scripts, |pkg| &pkg.scripts);
    let merged = lpm_runner::lpm_json::inherit_workspace_root_tasks(
        &location.root,
        &root_config,
        member_config,
        scripts,
    );
    Ok((merged, true))
}

pub(super) fn read_effective_lpm_json_for_project(
    project_dir: &Path,
    package: Option<&lpm_workspace::PackageJson>,
) -> Result<Option<lpm_runner::lpm_json::LpmJsonConfig>, LpmError> {
    let (merged, in_declared_workspace) =
        read_local_and_root_tasks_lpm_json_for_project(project_dir, package)?;
    if in_declared_workspace {
        lpm_runner::lpm_json::apply_workspace_env_contract(project_dir, merged, None)
            .map_err(LpmError::EnvValidation)
    } else {
        Ok(merged)
    }
}

pub(super) fn merge_effective_lpm_json_for_project(
    project_dir: &Path,
    member_config: Option<lpm_runner::lpm_json::LpmJsonConfig>,
    package: Option<&lpm_workspace::PackageJson>,
) -> Result<Option<lpm_runner::lpm_json::LpmJsonConfig>, LpmError> {
    let (merged, in_declared_workspace) =
        merge_local_and_root_tasks_lpm_json(project_dir, member_config, package)?;
    if in_declared_workspace {
        lpm_runner::lpm_json::apply_workspace_env_contract(project_dir, merged, None)
            .map_err(LpmError::EnvValidation)
    } else {
        Ok(merged)
    }
}

#[cfg(test)]
fn prepare_single_package_task_plan(
    project_dir: &Path,
    scripts: &[String],
) -> Result<SinglePackageTaskPlan, LpmError> {
    reject_direct_hidden_scripts(scripts)?;
    let package: Option<lpm_workspace::PackageJson> = {
        let pkg_json_path = project_dir.join("package.json");
        if pkg_json_path.exists() {
            lpm_workspace::read_package_json(&pkg_json_path).ok()
        } else {
            None
        }
    };
    let lpm_config = read_effective_lpm_json_for_project(project_dir, package.as_ref())?;
    prepare_single_package_task_plan_with_loaded(project_dir, scripts, lpm_config, package)
}

pub(super) fn read_optional_package_with_content(project_dir: &Path) -> LoadedOptionalPackage {
    let pkg_json_path = project_dir.join("package.json");
    match lpm_common::read_text_file_capped(&pkg_json_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    {
        Ok(content) => {
            let parsed = serde_json::from_str::<lpm_workspace::PackageJson>(
                lpm_common::strip_utf8_bom_str(&content),
            )
            .ok();
            LoadedOptionalPackage {
                content: Some(content),
                package: parsed,
                confirmed_absent: false,
            }
        }
        Err(lpm_common::BoundedReadError::NotFound { .. }) => LoadedOptionalPackage {
            content: None,
            package: None,
            confirmed_absent: true,
        },
        Err(_) => LoadedOptionalPackage {
            content: None,
            package: None,
            confirmed_absent: false,
        },
    }
}

fn prepare_single_package_task_plan_with_config(
    project_dir: &Path,
    scripts: &[String],
    lpm_config: Option<lpm_runner::lpm_json::LpmJsonConfig>,
) -> Result<SinglePackageTaskPlan, LpmError> {
    let package: Option<lpm_workspace::PackageJson> = {
        let pkg_json_path = project_dir.join("package.json");
        if pkg_json_path.exists() {
            lpm_workspace::read_package_json(&pkg_json_path).ok()
        } else {
            None
        }
    };
    prepare_single_package_task_plan_with_loaded(project_dir, scripts, lpm_config, package)
}

struct UpstreamWorkspaceLookup {
    workspace: lpm_workspace::Workspace,
    ws_graph: lpm_task::graph::WorkspaceGraph,
    reachable_upstreams: Vec<usize>,
    member_lpm_configs: HashMap<usize, Option<lpm_runner::lpm_json::LpmJsonConfig>>,
}

impl UpstreamWorkspaceLookup {
    fn discover(project_dir: &Path) -> Result<Option<Self>, LpmError> {
        let Some(workspace) = lpm_workspace::discover_workspace(project_dir)
            .map_err(|e| LpmError::Workspace(e.to_string()))?
        else {
            return Ok(None);
        };
        let ws_graph = lpm_task::graph::WorkspaceGraph::from_workspace(&workspace);
        let Some(member_idx) = ws_graph
            .members
            .iter()
            .position(|member| lpm_workspace::is_same_directory(&member.path, project_dir))
        else {
            return Ok(None);
        };
        let mut visited = HashSet::new();
        let mut queue = std::collections::VecDeque::new();
        for &dep_idx in &ws_graph.edges[member_idx] {
            if visited.insert(dep_idx) {
                queue.push_back(dep_idx);
            }
        }
        let mut reachable_upstreams = Vec::new();
        while let Some(idx) = queue.pop_front() {
            reachable_upstreams.push(idx);
            for &transitive_idx in &ws_graph.edges[idx] {
                if visited.insert(transitive_idx) {
                    queue.push_back(transitive_idx);
                }
            }
        }
        Ok(Some(Self {
            workspace,
            ws_graph,
            reachable_upstreams,
            member_lpm_configs: HashMap::new(),
        }))
    }

    fn upstreams_defining_task(&mut self, upstream_task: &str) -> Result<Vec<String>, LpmError> {
        let mut defining = Vec::new();
        for &idx in &self.reachable_upstreams {
            let upstream = &self.workspace.members[idx];
            let has_script = upstream.package.scripts.contains_key(upstream_task);
            let has_local_task = if has_script {
                false
            } else {
                if let std::collections::hash_map::Entry::Vacant(entry) =
                    self.member_lpm_configs.entry(idx)
                {
                    let cfg = lpm_runner::lpm_json::read_lpm_json_for_task(&upstream.path)?;
                    entry.insert(cfg);
                }
                self.member_lpm_configs
                    .get(&idx)
                    .and_then(Option::as_ref)
                    .and_then(|cfg| cfg.tasks.get(upstream_task))
                    .is_some_and(|task| task.command.is_some() || !task.depends_on.is_empty())
            };
            if has_script || has_local_task {
                defining.push(self.ws_graph.members[idx].name.clone());
            }
        }
        defining.sort();
        defining.dedup();
        Ok(defining)
    }
}

fn prepare_single_package_task_plan_with_loaded(
    project_dir: &Path,
    scripts: &[String],
    lpm_config: Option<lpm_runner::lpm_json::LpmJsonConfig>,
    package: Option<lpm_workspace::PackageJson>,
) -> Result<SinglePackageTaskPlan, LpmError> {
    reject_direct_hidden_scripts(scripts)?;
    let empty_tasks = HashMap::new();
    let tasks = lpm_config
        .as_ref()
        .map_or(&empty_tasks, |config| &config.tasks);

    let mut all_scripts: HashMap<String, String> = package
        .as_ref()
        .map(|p| p.scripts.clone())
        .unwrap_or_default();

    // Add lpm.json task commands (don't override package.json scripts)
    for (name, task) in tasks {
        if let Some(cmd) = &task.command {
            all_scripts
                .entry(name.clone())
                .or_insert_with(|| cmd.clone());
        }
    }

    // Always build task graph — expand dependsOn for all scripts, even single ones.
    // This is the core contract: `lpm run test` auto-runs `check` if
    // test.dependsOn includes "check".
    let lpm_runner::task_graph::TaskSchedule { levels, sequential } =
        lpm_runner::task_graph::task_schedule(&all_scripts, tasks, scripts).map_err(|error| {
            match error {
                lpm_runner::task_graph::TaskScheduleError::UnknownTask(message)
                    if all_scripts
                        .keys()
                        .chain(
                            tasks
                                .iter()
                                .filter(|(_, task)| !task.depends_on.is_empty())
                                .map(|(name, _)| name),
                        )
                        .any(|name| !lpm_runner::script::is_hidden_script_name(name)) =>
                {
                    LpmError::NotFound(format!("{message}. Run `lpm run` to list scripts."))
                }
                lpm_runner::task_graph::TaskScheduleError::UnknownTask(message) => {
                    LpmError::NotFound(message)
                }
                lpm_runner::task_graph::TaskScheduleError::Invalid(message) => {
                    LpmError::Task(message)
                }
            }
        })?;

    let package_has_any_deps = package.as_ref().is_some_and(|pkg| {
        !pkg.dependencies.is_empty()
            || !pkg.dev_dependencies.is_empty()
            || !pkg.optional_dependencies.is_empty()
            || !pkg.peer_dependencies.is_empty()
    });
    let mut workspace_lookup: Option<Option<UpstreamWorkspaceLookup>> = None;

    for name in levels.iter().flatten() {
        if let Some(task) = tasks.get(name) {
            for dependency in task.depends_on.iter().filter(|dep| dep.starts_with('^')) {
                if !task.inherited_depends_on {
                    return Err(LpmError::Task(format!(
                        "task '{name}' requires workspace dependency '{dependency}'; use --filter or --all to select workspace tasks"
                    )));
                }
                if !package_has_any_deps {
                    continue;
                }
                let lookup = match &mut workspace_lookup {
                    Some(existing) => existing,
                    None => {
                        workspace_lookup.insert(UpstreamWorkspaceLookup::discover(project_dir)?)
                    }
                };
                let Some(lookup) = lookup.as_mut() else {
                    continue;
                };
                let upstream_task = dependency.trim_start_matches('^');
                let defining_upstreams = lookup.upstreams_defining_task(upstream_task)?;
                if !defining_upstreams.is_empty() {
                    return Err(LpmError::Task(format!(
                        "task '{name}' requires workspace dependency '{dependency}' (defined by {}); use --filter or --all to select workspace tasks",
                        defining_upstreams.join(", ")
                    )));
                }
            }
        }
    }

    Ok(SinglePackageTaskPlan {
        config: lpm_config,
        package,
        levels,
        sequential,
        requested: scripts.to_vec(),
    })
}

#[derive(Clone, Copy)]
struct TaskExecutionOptions<'a> {
    /// The signals of a session these tasks run in. One that arrived ends the
    /// session, so no other task starts.
    stop: Option<&'a lpm_runner::execution::ExecutionSignals>,
    /// With `json_output`, leave the JSON report for the caller to print.
    defer_json_report: bool,
    parallel: bool,
    continue_on_error: bool,
    stream: bool,
    no_cache: bool,
    json_output: bool,
}

fn execute_single_package_task_plan(
    project_dir: &Path,
    plan: &SinglePackageTaskPlan,
    extra_args: &[String],
    env_mode: Option<&str>,
    options: TaskExecutionOptions<'_>,
    bin_hint: &lpm_runner::bin_path::ManagedRuntimeHint,
    session: Option<Arc<lpm_auth::SessionManager>>,
) -> Result<format::TaskRunReport, LpmError> {
    let TaskExecutionOptions {
        stop,
        defer_json_report,
        parallel,
        continue_on_error,
        stream,
        no_cache,
        json_output,
    } = options;
    let tasks = plan.tasks();
    let lpm_config = plan.config.as_ref();
    let pkg_scripts = plan.package.as_ref().map(|p| &p.scripts);
    let levels = &plan.levels;
    // For multi-task plans, fail closed before spawning any task if `--env` or
    // any selected task's configured environment (`tasks.<name>.env`, `env.<script>`,
    // or configured default) is missing (even in `--parallel` / `--stream` / `--json`).
    // Single-task runs skip this pass because the single-task loader validates
    // before spawning with zero duplicate file or vault reads.
    let total_tasks: usize = levels.iter().map(Vec::len).sum();
    if total_tasks > 1 {
        let mut cache = lpm_runner::dotenv::DotenvFileCache::default();
        let mut checked_envs: HashSet<(String, Option<String>, Option<String>, bool)> =
            HashSet::new();
        for task_name in levels.iter().flatten() {
            let target = lpm_runner::script::resolve_script_env_for_prevalidation(
                project_dir,
                task_name,
                env_mode,
                lpm_config,
            )?;
            let key = (
                target.resolved.storage_key.clone(),
                target.resolved.file_path.clone(),
                target.requested_label.clone(),
                target.inherited_outer,
            );
            if checked_envs.insert(key) {
                lpm_runner::dotenv::prevalidate_resolved_environment(
                    project_dir,
                    &target.resolved,
                    target.requested_label.as_deref(),
                    lpm_config,
                    target.inherited_outer.then_some(true),
                    &mut cache,
                )?;
            }
        }
    }
    let mut workspace_dependency_identities = HashMap::new();
    for task_name in levels.iter().flatten() {
        if tasks
            .get(task_name)
            .is_some_and(|task| task.depends_on.iter().any(|dep| dep.starts_with('^')))
        {
            // Single-package runs skip upstream workspace tasks, so they have
            // no upstream cache identities and must not cache or read stale hits.
            workspace_dependency_identities.insert(task_name.clone(), None);
        }
    }
    let initially_failed_tasks = HashSet::new();
    let mut no_cache = no_cache;
    let caches_a_task = levels
        .iter()
        .flatten()
        .any(|task| cache::is_task_cached_with_config(task, lpm_config));
    let workspace_contract = if no_cache || !caches_a_task {
        None
    } else {
        cache::WorkspaceCacheContract::for_cached_project_run(project_dir, &mut no_cache)
    };
    let output_policy = if defer_json_report {
        format::TaskOutputPolicy::standalone_unreported(json_output)
    } else {
        format::TaskOutputPolicy::standalone(json_output)
    };
    let report = if parallel || stream {
        let serial_levels;
        let execution_levels = if parallel {
            levels
        } else {
            serial_levels = plan
                .sequential
                .iter()
                .cloned()
                .map(|task| vec![task])
                .collect::<Vec<_>>();
            &serial_levels
        };
        let start = if parallel {
            TaskStart::WhenReady {
                requested: &plan.requested,
            }
        } else {
            TaskStart::OneByOne
        };
        run_tasks_parallel(
            project_dir,
            workspace_contract.as_ref(),
            &workspace_dependency_identities,
            execution_levels,
            start,
            extra_args,
            env_mode,
            continue_on_error,
            stream,
            no_cache,
            tasks,
            lpm_config,
            output_policy,
            bin_hint,
            pkg_scripts,
            &initially_failed_tasks,
            session,
            None,
            stop,
        )
    } else {
        // Sequential: run tasks in topological order (deps before dependents)
        run_tasks_sequential(
            project_dir,
            workspace_contract.as_ref(),
            &workspace_dependency_identities,
            &plan.sequential,
            extra_args,
            env_mode,
            continue_on_error,
            no_cache,
            tasks,
            lpm_config,
            output_policy,
            bin_hint,
            pkg_scripts,
            &initially_failed_tasks,
            session,
            stop,
        )
    }?;
    Ok(report)
}

/// Synchronous fast path for unknown top-level script/task/binary shortcuts.
/// Returns `Ok(None)` when managed runtime download or remote task caching
/// requires the async path.
pub fn try_run_external_shortcut_sync(
    project_dir: &Path,
    args: &[String],
    json_output: bool,
    lpm_registry_url: Option<&str>,
) -> Result<Option<()>, LpmError> {
    lpm_runner::lpm_json::with_workspace_env_contract_cache(|| {
        try_run_external_shortcut_sync_inner(project_dir, args, json_output, lpm_registry_url)
    })
}

fn try_run_external_shortcut_sync_inner(
    project_dir: &Path,
    args: &[String],
    json_output: bool,
    lpm_registry_url: Option<&str>,
) -> Result<Option<()>, LpmError> {
    let Some(command_name) = args.first() else {
        return Ok(Some(()));
    };
    crate::workspace_focus::check_project_dir_within_focus(project_dir)?;
    let extra_args = match args.get(1..) {
        Some(rest) if rest.first().map(String::as_str) == Some("--") => &rest[1..],
        Some(rest) => rest,
        None => &[],
    };

    let (pkg_content, package) = {
        let pkg_json_path = project_dir.join("package.json");
        match lpm_common::read_text_file_capped(
            &pkg_json_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        ) {
            Ok(content) => {
                let parsed = serde_json::from_str::<lpm_workspace::PackageJson>(
                    lpm_common::strip_utf8_bom_str(&content),
                )
                .map_err(|e| LpmError::PackageJson(format!("failed to read package.json: {e}")))?;
                (Some(content), Some(parsed))
            }
            Err(lpm_common::BoundedReadError::NotFound { .. }) => (None, None),
            Err(e) => {
                return Err(LpmError::PackageJson(format!(
                    "failed to read package.json: {e}"
                )));
            }
        }
    };
    let in_pkg_scripts = package
        .as_ref()
        .is_some_and(|pkg| pkg.scripts.contains_key(command_name));
    let (lpm_config, discovered_ws) =
        read_effective_lpm_json_and_workspace(project_dir, package.as_ref())?;
    let in_lpm_tasks = lpm_config
        .as_ref()
        .and_then(|config| config.tasks.get(command_name))
        .is_some_and(|task| task.command.is_some() || !task.depends_on.is_empty());

    let preloaded = pkg_content.as_deref().zip(package.as_ref());
    let preloaded_ws = Some(
        discovered_ws
            .as_ref()
            .map(DiscoveredWorkspaceRoot::as_verify_info),
    );
    let runtime_ctx = build_preloaded_project_context(
        pkg_content.as_deref(),
        package.as_ref(),
        pkg_content.is_none(),
        discovered_ws.as_ref(),
        Some(lpm_config.as_ref()),
    );
    if in_pkg_scripts || in_lpm_tasks {
        lpm_runner::dotenv::set_cron_cli_explicit_env(None);
        lpm_runner::dotenv::check_cron_env_approval_for_run(
            project_dir,
            None,
            lpm_config.as_ref(),
        )?;
        if crate::commands::remote_cache::remote_cache_requested(lpm_config.as_ref()) {
            return Ok(None);
        }
        ensure_folder_linked_for_run(project_dir, None, lpm_config.as_ref(), json_output)?;
        if matches!(
            crate::verify_deps::verify_deps_sync_with_workspace(
                crate::verify_deps_config::VerifyDepsCommand::Run,
                project_dir,
                false,
                preloaded,
                preloaded_ws,
                lpm_registry_url,
            )?,
            crate::verify_deps::VerifyDepsSyncOutcome::NeedsAsyncInstall
        ) {
            return Ok(None);
        }
        let Some(bin_hint) =
            try_prepare_runtime_sync_with_context(project_dir, json_output, &runtime_ctx)?
        else {
            return Ok(None);
        };
        let scripts = std::slice::from_ref(command_name);
        let plan = prepare_single_package_task_plan_with_loaded(
            project_dir,
            scripts,
            lpm_config,
            package,
        )?;
        if sync_injected::may_follow(
            discovered_ws.as_ref().map(|ws| &ws.root_package),
            &plan.task_names(),
        ) {
            return Ok(None);
        }
        run_single_package_plan_sync(
            project_dir,
            scripts,
            extra_args,
            None,
            false,
            false,
            false,
            false,
            json_output,
            &bin_hint,
            None,
            &plan,
        )
        .finish()?;
        return Ok(Some(()));
    }

    if !lpm_runner::script::local_bin_exists(project_dir, command_name) {
        if !command_name.starts_with('-')
            && lpm_common::validate_portable_command_name(command_name).is_ok()
            && package
                .as_ref()
                .is_some_and(|pkg| !crate::verify_deps::package_has_no_dependencies(pkg))
            && crate::verify_deps::shortcut_missing_bin_needs_install_with_workspace(
                project_dir,
                preloaded,
                preloaded_ws,
                lpm_registry_url,
            )?
        {
            ensure_folder_linked_for_run(project_dir, None, lpm_config.as_ref(), json_output)?;
            return Ok(None);
        }
        return Err(missing_external_shortcut_error(project_dir, command_name));
    }

    ensure_folder_linked_for_run(project_dir, None, lpm_config.as_ref(), json_output)?;
    if matches!(
        crate::verify_deps::verify_deps_sync_with_workspace(
            crate::verify_deps_config::VerifyDepsCommand::Exec,
            project_dir,
            false,
            preloaded,
            preloaded_ws,
            lpm_registry_url,
        )?,
        crate::verify_deps::VerifyDepsSyncOutcome::NeedsAsyncInstall
    ) {
        return Ok(None);
    }

    let Some(bin_hint) =
        try_prepare_runtime_sync_with_context(project_dir, json_output, &runtime_ctx)?
    else {
        return Ok(None);
    };
    install_ui::phase_line(crate::install_ui::terminal_line!(
        "Executing {}",
        install_ui::yellow(command_name)
    ));
    let start = std::time::Instant::now();
    nested_pm::run_local_tool(
        project_dir,
        command_name,
        extra_args,
        None,
        false,
        &bin_hint,
    )?;
    install_ui::done_line(crate::install_ui::terminal_line!(
        "Done · exited 0 in {}",
        install_ui::green(&install_ui::format_duration(start.elapsed())),
    ));
    Ok(Some(()))
}

/// Run an unknown top-level command as a script/task shortcut, then as a
/// project-local binary shorthand when no script/task surface exists.
pub async fn run_external_shortcut(
    project_dir: &Path,
    args: &[String],
    json_output: bool,
    session: Option<Arc<lpm_auth::SessionManager>>,
    client: &lpm_registry::RegistryClient,
) -> Result<(), LpmError> {
    let Some(command_name) = args.first() else {
        return Ok(());
    };
    crate::workspace_focus::check_project_dir_within_focus(project_dir)?;
    let extra_args = match args.get(1..) {
        Some(rest) if rest.first().map(String::as_str) == Some("--") => &rest[1..],
        Some(rest) => rest,
        None => &[],
    };

    if script_or_task_exists(project_dir, command_name)? {
        ensure_folder_linked_for_run(project_dir, None, None, json_output)?;
        crate::verify_deps::verify_deps_async(
            client,
            crate::verify_deps_config::VerifyDepsCommand::Run,
            project_dir,
            false,
            false,
            json_output,
        )
        .await?;
        return run_multi(
            project_dir,
            std::slice::from_ref(command_name),
            extra_args,
            None,
            false,
            false,
            false,
            false,
            json_output,
            session,
            client,
        )
        .await;
    }

    let mut verified_for_bin = false;
    if !lpm_runner::script::local_bin_exists(project_dir, command_name) {
        if !command_name.starts_with('-')
            && lpm_common::validate_portable_command_name(command_name).is_ok()
        {
            verified_for_bin = crate::verify_deps::verify_missing_shortcut_bin_if_needed(
                client,
                project_dir,
                json_output,
            )
            .await?;
        }
        if !lpm_runner::script::local_bin_exists(project_dir, command_name) {
            return Err(missing_external_shortcut_error(project_dir, command_name));
        }
    }

    if !verified_for_bin {
        ensure_folder_linked_for_run(project_dir, None, None, json_output)?;
        crate::verify_deps::verify_deps_async(
            client,
            crate::verify_deps_config::VerifyDepsCommand::Exec,
            project_dir,
            false,
            false,
            json_output,
        )
        .await?;
    }

    let bin_hint = prepare_runtime(project_dir, json_output).await?;
    install_ui::phase_line(crate::install_ui::terminal_line!(
        "Executing {}",
        install_ui::yellow(command_name)
    ));
    let start = std::time::Instant::now();
    nested_pm::run_local_tool(
        project_dir,
        command_name,
        extra_args,
        None,
        false,
        &bin_hint,
    )?;
    install_ui::done_line(crate::install_ui::terminal_line!(
        "Done · exited 0 in {}",
        install_ui::green(&install_ui::format_duration(start.elapsed())),
    ));
    Ok(())
}

pub(crate) fn script_or_task_exists(project_dir: &Path, name: &str) -> Result<bool, LpmError> {
    let pkg_json_path = project_dir.join("package.json");
    let package = if pkg_json_path.exists() {
        Some(
            lpm_workspace::read_package_json(&pkg_json_path)
                .map_err(|e| LpmError::PackageJson(format!("failed to read package.json: {e}")))?,
        )
    } else {
        None
    };
    if package
        .as_ref()
        .is_some_and(|pkg| pkg.scripts.contains_key(name))
    {
        return Ok(true);
    }

    let Some(config) = read_effective_lpm_json_for_project(project_dir, package.as_ref())? else {
        return Ok(false);
    };
    let Some(task) = config.tasks.get(name) else {
        return Ok(false);
    };

    Ok(task.command.is_some() || !task.depends_on.is_empty())
}

fn npm_command_suggestion(command_name: &str) -> Option<&'static str> {
    match command_name {
        "update" | "up" => Some("lpm upgrade"),
        "list" => Some("lpm ls"),
        "view" | "show" => Some("lpm info"),
        "link" => Some("lpm global link"),
        "prune" => Some("lpm install` or `lpm cache prune"),
        "x" => Some("lpm dlx` or `lpm exec"),
        "adduser" => Some("lpm login"),
        "t" => Some("lpm test"),
        "explain" => Some("lpm why"),
        "import" => Some("lpm migrate"),
        "global" => Some("lpm install -g` or `lpm global ls"),
        "bin" => Some("lpm exec <cmd>` to run binaries in `node_modules/.bin"),
        "root" => Some("lpm ls` to inspect installed packages in `node_modules"),
        "node" => Some("lpm exec -- node` or `lpm use node"),
        _ => None,
    }
}

fn is_common_project_script_name(name: &str) -> bool {
    matches!(
        name,
        "start"
            | "build"
            | "dev"
            | "lint"
            | "format"
            | "check"
            | "typecheck"
            | "clean"
            | "watch"
            | "preview"
            | "serve"
            | "compile"
            | "prepare"
            | "prebuild"
            | "postbuild"
            | "test"
    )
}

fn damerau_levenshtein_chars(a: &[char], b: &[char]) -> usize {
    let (m, n) = (a.len(), b.len());
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }
    let mut prev_prev = vec![0usize; n + 1];
    let mut prev: Vec<usize> = (0..=n).collect();
    let mut curr = vec![0usize; n + 1];
    for i in 1..=m {
        curr[0] = i;
        for j in 1..=n {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut best = (prev[j] + 1).min(curr[j - 1] + 1).min(prev[j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(prev_prev[j - 2] + 1);
            }
            curr[j] = best;
        }
        std::mem::swap(&mut prev_prev, &mut prev);
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[n]
}

fn nearest_project_script_or_task(
    project_dir: &Path,
    command_name: &str,
) -> Option<(usize, String)> {
    let a_chars: Vec<char> = command_name.chars().collect();
    if a_chars.len() < 2 {
        return None;
    }
    let max_dist = if a_chars.len() <= 4 { 1 } else { 2 };
    let mut candidates: Vec<String> = Vec::new();
    if let Ok(scripts) = lpm_runner::script::list_scripts(project_dir) {
        candidates.extend(scripts.into_iter().map(|script| script.name));
    }
    if let Ok(Some(cfg)) = lpm_runner::lpm_json::read_lpm_json_detailed(project_dir) {
        for (name, task) in cfg.tasks {
            if task.command.is_some() || !task.depends_on.is_empty() {
                candidates.push(name);
            }
        }
    }
    candidates.sort();
    candidates.dedup();

    let mut best: Option<(usize, String)> = None;
    let mut b_chars: Vec<char> = Vec::new();
    for name in candidates {
        if name.starts_with('.') {
            continue;
        }
        b_chars.clear();
        b_chars.extend(name.chars());
        if a_chars.len().abs_diff(b_chars.len()) > max_dist {
            continue;
        }
        let dist = damerau_levenshtein_chars(&a_chars, &b_chars);
        if dist <= max_dist && best.as_ref().is_none_or(|(best_dist, _)| dist < *best_dist) {
            best = Some((dist, name));
        }
    }
    best
}

#[cfg(test)]
fn nearest_cli_subcommand(command_name: &str) -> Option<String> {
    nearest_cli_subcommand_with_distance(command_name).map(|(_, cmd)| cmd)
}

fn nearest_cli_subcommand_with_distance(command_name: &str) -> Option<(usize, String)> {
    use clap::CommandFactory as _;
    let a_chars: Vec<char> = command_name.chars().collect();
    if a_chars.len() < 3 || is_common_project_script_name(command_name) {
        return None;
    }
    let cmd = crate::cli::args::Cli::command();
    let max_dist = if a_chars.len() <= 4 { 1 } else { 2 };
    let mut best: Option<(usize, String)> = None;
    let mut b_chars: Vec<char> = Vec::new();
    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() {
            continue;
        }
        let name = sub.get_name();
        b_chars.clear();
        b_chars.extend(name.chars());
        if a_chars.len().abs_diff(b_chars.len()) > max_dist {
            continue;
        }
        let dist = damerau_levenshtein_chars(&a_chars, &b_chars);
        if dist <= max_dist && best.as_ref().is_none_or(|(best_dist, _)| dist < *best_dist) {
            best = Some((dist, name.to_owned()));
        }
    }
    best.map(|(dist, name)| (dist, format!("lpm {name}")))
}

fn missing_external_shortcut_error(project_dir: &Path, command_name: &str) -> LpmError {
    let suggestion = npm_command_suggestion(command_name)
        .map(str::to_owned)
        .or_else(|| {
            let script_match = nearest_project_script_or_task(project_dir, command_name)
                .map(|(dist, name)| (dist, format!("lpm run {name}")));
            let cli_match = nearest_cli_subcommand_with_distance(command_name);
            match (script_match, cli_match) {
                (Some((sd, s)), Some((cd, c))) => {
                    if sd <= cd {
                        Some(s)
                    } else {
                        Some(c)
                    }
                }
                (Some((_, s)), None) => Some(s),
                (None, Some((_, c))) => Some(c),
                (None, None) => None,
            }
        });
    let hint = match suggestion {
        Some(cmd) => format!(" Did you mean `{cmd}`?"),
        None => String::new(),
    };
    LpmError::NotFound(format!(
        "command '{command_name}' was not found as a package.json script, lpm.json task, or project-local binary in node_modules/.bin.{hint} Run `lpm run` to list scripts, or `lpm --help` to list commands."
    ))
}

#[cfg(test)]
mod tests;
