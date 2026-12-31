use super::cache::{
    CompletedTaskCacheIdentity, TaskDependencyIdentity, WorkspaceCacheContract,
    WorkspaceDependencyIdentities, capture_pre_execution_outputs_for_task,
    is_task_cached_with_config, record_uncached_outputs_for_task,
};
use super::format::{
    TaskCacheNotice, TaskResult, TaskRunReport, format_run_failure_detail,
    format_workspace_member_scripts_header,
};
use super::parallel::{TaskStart, run_tasks_parallel};
use super::runtime::{
    ensure_runtime, validate_runtime_requirements_with_cache_and_root_constraints,
};
use super::sequential::run_tasks_sequential;
use super::task::{is_meta_task, reject_direct_hidden_scripts, run_task};
use crate::install_ui;
use lpm_common::LpmError;
use lpm_runner::bin_path::ManagedRuntimeHint;
use std::collections::{HashMap, HashSet, VecDeque};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

struct WorkspaceMemberTaskConfig {
    package_scripts: HashMap<String, String>,
    lpm_config: Option<lpm_runner::lpm_json::LpmJsonConfig>,
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct WorkspaceTaskRef {
    member_idx: usize,
    task_name: String,
}

struct WorkspaceMemberTaskPlan {
    config: WorkspaceMemberTaskConfig,
    requested_tasks: Vec<String>,
    task_levels: Vec<Vec<String>>,
    sequential_tasks: Vec<String>,
    direct_workspace_task_dependencies: HashMap<String, Vec<WorkspaceTaskRef>>,
    passthrough_upstream_members: HashMap<String, Vec<usize>>,
}

impl WorkspaceMemberTaskConfig {
    fn tasks(&self) -> &HashMap<String, lpm_runner::lpm_json::TaskConfig> {
        match &self.lpm_config {
            Some(config) => &config.tasks,
            None => empty_task_config(),
        }
    }

    fn has_task(&self, name: &str) -> bool {
        self.package_scripts.contains_key(name)
            || self
                .tasks()
                .get(name)
                .is_some_and(|task| task.command.is_some() || !task.depends_on.is_empty())
    }
}

fn empty_task_config() -> &'static HashMap<String, lpm_runner::lpm_json::TaskConfig> {
    static EMPTY: std::sync::OnceLock<HashMap<String, lpm_runner::lpm_json::TaskConfig>> =
        std::sync::OnceLock::new();
    EMPTY.get_or_init(HashMap::new)
}

fn annotate_workspace_env_error(member_name: &str, err: LpmError) -> LpmError {
    match err {
        LpmError::EnvNotFound(mut ctx) => {
            ctx.message = format!("workspace package `{member_name}`: {}", ctx.message);
            LpmError::EnvNotFound(ctx)
        }
        other => other,
    }
}

fn prevalidate_root_configured_env_file(
    workspace_root: &Path,
    requested_env: &str,
    root_lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
) -> Result<lpm_env::ResolvedEnv, LpmError> {
    let root_resolved =
        lpm_runner::dotenv::resolve_project_environment(Some(requested_env), root_lpm_config)?;
    let mut root_cache = lpm_runner::dotenv::DotenvFileCache::default();
    lpm_runner::dotenv::prevalidate_resolved_environment(
        workspace_root,
        &root_resolved,
        Some(requested_env),
        root_lpm_config,
        Some(true),
        &mut root_cache,
    )?;
    Ok(root_resolved)
}

/// Validate root configured files for `requested_env` (even under `--allow-missing-env`)
/// and, when `check_existence` is true, confirm that at least one workspace member or
/// the workspace root recognizes `requested_env`. Used by direct member runs when
/// `tasks.<name>.env` was inherited from the workspace root `lpm.json`.
pub(super) fn validate_workspace_root_inherited_env(
    workspace_root: &Path,
    requested_env: &str,
    check_existence: bool,
) -> Result<(), LpmError> {
    let root_lpm_config = super::read_workspace_root_tasks_config(workspace_root)?;
    let root_resolved = prevalidate_root_configured_env_file(
        workspace_root,
        requested_env,
        root_lpm_config.as_ref(),
    )?;
    if !check_existence {
        return Ok(());
    }
    if lpm_runner::dotenv::project_knows_environment(
        workspace_root,
        &root_resolved,
        root_lpm_config.as_ref(),
    )? {
        return Ok(());
    }
    let workspace = lpm_workspace::discover_workspace(workspace_root)
        .map_err(|error| LpmError::Workspace(error.to_string()))?;
    let mut member_configs = Vec::new();
    if let Some(ws) = &workspace {
        for member in &ws.members {
            let member_config = lpm_runner::lpm_json::read_lpm_json(&member.path)
                .ok()
                .flatten();
            let resolved = lpm_runner::dotenv::resolve_project_environment(
                Some(requested_env),
                member_config.as_ref(),
            )?;
            let mut cache = lpm_runner::dotenv::DotenvFileCache::default();
            if lpm_runner::dotenv::prevalidate_resolved_environment(
                &member.path,
                &resolved,
                Some(requested_env),
                member_config.as_ref(),
                Some(true),
                &mut cache,
            )
            .is_ok()
                && lpm_runner::dotenv::project_knows_environment(
                    &member.path,
                    &resolved,
                    member_config.as_ref(),
                )?
            {
                return Ok(());
            }
            member_configs.push((&member.path, member_config));
        }
    }
    let mut available = std::collections::BTreeSet::new();
    available.extend(lpm_runner::dotenv::available_environments_for_project(
        workspace_root,
        requested_env,
        root_lpm_config.as_ref(),
    )?);
    for (member_dir, member_config) in &member_configs {
        available.extend(lpm_runner::dotenv::available_environments_for_project(
            member_dir,
            requested_env,
            member_config.as_ref(),
        )?);
    }
    Err(lpm_runner::dotenv::build_env_not_found_error(
        requested_env,
        available.into_iter().collect(),
    ))
}

fn ensure_workspace_knows_env(
    requested_env: &str,
    workspace: &lpm_workspace::Workspace,
    root_lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    ws_graph: &lpm_task::graph::WorkspaceGraph,
    member_task_plans: &[Option<Arc<WorkspaceMemberTaskPlan>>],
    runnable_indices: &[usize],
) -> Result<(), LpmError> {
    // 1. Validate root mappings/chains BEFORE counting the root as knowing `requested_env`.
    let root_resolved =
        prevalidate_root_configured_env_file(&workspace.root, requested_env, root_lpm_config)?;
    if lpm_runner::dotenv::project_knows_environment(
        &workspace.root,
        &root_resolved,
        root_lpm_config,
    )? {
        return Ok(());
    }

    // 2. Check selected runnable members using their already-loaded configs.
    let runnable_set: HashSet<usize> = runnable_indices.iter().copied().collect();
    for &idx in runnable_indices {
        let member_dir = &ws_graph.members[idx].path;
        let member_config = member_task_plans[idx]
            .as_ref()
            .and_then(|plan| plan.config.lpm_config.as_ref());
        let resolved =
            lpm_runner::dotenv::resolve_project_environment(Some(requested_env), member_config)?;
        let mut cache = lpm_runner::dotenv::DotenvFileCache::default();
        if lpm_runner::dotenv::prevalidate_resolved_environment(
            member_dir,
            &resolved,
            Some(requested_env),
            member_config,
            Some(true),
            &mut cache,
        )
        .is_ok()
            && lpm_runner::dotenv::project_knows_environment(member_dir, &resolved, member_config)?
        {
            return Ok(());
        }
    }

    // 3. Check remaining (unaffected/filtered-out) workspace members so `--affected`
    //    or `--filter` on a member without `.env.<name>` succeeds when another
    //    workspace member owns that environment.
    let mut extra_member_configs: Vec<(usize, Option<lpm_runner::lpm_json::LpmJsonConfig>)> =
        Vec::new();
    for (idx, member) in ws_graph.members.iter().enumerate() {
        if runnable_set.contains(&idx) {
            continue;
        }
        let member_config = lpm_runner::lpm_json::read_lpm_json(&member.path)
            .ok()
            .flatten();
        let resolved = lpm_runner::dotenv::resolve_project_environment(
            Some(requested_env),
            member_config.as_ref(),
        )?;
        let mut cache = lpm_runner::dotenv::DotenvFileCache::default();
        if lpm_runner::dotenv::prevalidate_resolved_environment(
            &member.path,
            &resolved,
            Some(requested_env),
            member_config.as_ref(),
            Some(true),
            &mut cache,
        )
        .is_ok()
            && lpm_runner::dotenv::project_knows_environment(
                &member.path,
                &resolved,
                member_config.as_ref(),
            )?
        {
            return Ok(());
        }
        extra_member_configs.push((idx, member_config));
    }

    // Collect available environments across the root and all workspace members.
    let mut available = std::collections::BTreeSet::new();
    available.extend(lpm_runner::dotenv::available_environments_for_project(
        &workspace.root,
        requested_env,
        root_lpm_config,
    )?);
    for &idx in runnable_indices {
        let member_dir = &ws_graph.members[idx].path;
        let member_config = member_task_plans[idx]
            .as_ref()
            .and_then(|plan| plan.config.lpm_config.as_ref());
        available.extend(lpm_runner::dotenv::available_environments_for_project(
            member_dir,
            requested_env,
            member_config,
        )?);
    }
    for (idx, member_config) in &extra_member_configs {
        let member_dir = &ws_graph.members[*idx].path;
        available.extend(lpm_runner::dotenv::available_environments_for_project(
            member_dir,
            requested_env,
            member_config.as_ref(),
        )?);
    }
    Err(lpm_runner::dotenv::build_env_not_found_error(
        requested_env,
        available.into_iter().collect(),
    ))
}

#[derive(Eq, Hash, PartialEq)]
struct WorkspacePrevalidationKey {
    storage_key: String,
    file_path: Option<String>,
    requested_label: Option<String>,
    inherited_outer: bool,
    workspace_scoped: bool,
}

fn prevalidate_workspace_environments(
    workspace: &lpm_workspace::Workspace,
    root_lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    ws_graph: &lpm_task::graph::WorkspaceGraph,
    member_task_plans: &[Option<Arc<WorkspaceMemberTaskPlan>>],
    runnable_indices: &[usize],
    env_mode: Option<&str>,
) -> Result<Option<lpm_runner::dotenv::ScopedWorkspaceAllowedMissingEnvs>, LpmError> {
    if runnable_indices.is_empty() {
        return Ok(None);
    }
    if lpm_runner::dotenv::is_cron_env_preloaded() {
        lpm_runner::dotenv::check_cron_env_approval_for_run(
            &workspace.root,
            env_mode,
            root_lpm_config,
        )?;
        let preloaded_matches = match env_mode {
            None => lpm_runner::dotenv::cron_preloaded_env_for_project(&workspace.root).is_some(),
            Some(m) => lpm_runner::dotenv::cron_preloaded_env_matching_explicit(
                &workspace.root,
                m,
                root_lpm_config,
            )
            .is_some(),
        };
        if preloaded_matches {
            return Ok(None);
        }
    }

    let global_allow_missing = lpm_runner::dotenv::allow_missing_env();
    let mut workspace_scoped_checks: Vec<(String, PathBuf, String, bool)> = Vec::new();
    let mut member_strict_checks: Vec<(usize, lpm_runner::script::ScriptEnvPrevalidationTarget)> =
        Vec::new();

    // Pass 1: Validate EVERY runnable member's explicitly configured env files BEFORE
    // running workspace-wide discovery, so a member's missing configured file error
    // (`missing_file`, `config_key`, member name) is always surfaced deterministically
    // regardless of member sort order.
    for &idx in runnable_indices {
        let member_dir = &ws_graph.members[idx].path;
        let member_name = &ws_graph.members[idx].name;
        let Some(plan) = &member_task_plans[idx] else {
            continue;
        };
        let member_config = plan.config.lpm_config.as_ref();
        let mut cache = lpm_runner::dotenv::DotenvFileCache::default();
        let mut checked_envs: HashSet<WorkspacePrevalidationKey> = HashSet::new();
        for task_name in plan.task_levels.iter().flatten() {
            let target = lpm_runner::script::resolve_script_env_for_prevalidation(
                member_dir,
                task_name,
                env_mode,
                member_config,
            )?;
            let inherited_root_task_env = env_mode
                .is_none()
                .then(|| {
                    let member_set_env = member_config
                        .and_then(|cfg| cfg.task_fields_set.get(task_name))
                        .is_some_and(|fields| fields.env);
                    if member_set_env {
                        None
                    } else {
                        root_lpm_config
                            .and_then(|root| root.tasks.get(task_name))
                            .and_then(|task| task.env.as_deref())
                    }
                })
                .flatten();
            let workspace_scoped_env = env_mode.or(inherited_root_task_env);
            let key = WorkspacePrevalidationKey {
                storage_key: target.resolved.storage_key.clone(),
                file_path: target.resolved.file_path.clone(),
                requested_label: target.requested_label.clone(),
                inherited_outer: target.inherited_outer,
                workspace_scoped: workspace_scoped_env.is_some(),
            };
            if !checked_envs.insert(key) {
                continue;
            }
            // Enforce configured file existence on this member (even with `--allow-missing-env`).
            lpm_runner::dotenv::prevalidate_resolved_environment(
                member_dir,
                &target.resolved,
                target.requested_label.as_deref(),
                member_config,
                Some(true),
                &mut cache,
            )
            .map_err(|err| annotate_workspace_env_error(member_name, err))?;

            if let Some(ws_env_name) = workspace_scoped_env {
                let needs_allowance = !target.resolved.implicit_default
                    && target.resolved.storage_key != lpm_env::DEFAULT_ENVIRONMENT;
                workspace_scoped_checks.push((
                    ws_env_name.to_owned(),
                    member_dir.clone(),
                    target.resolved.storage_key,
                    needs_allowance,
                ));
            } else {
                member_strict_checks.push((idx, target));
            }
        }
    }

    // Pass 2: Validate root configured files unconditionally (even under `--allow-missing-env`),
    // then verify workspace-wide env existence and member-own env existence.
    let mut verified_workspace_envs: HashSet<String> = HashSet::new();
    let mut allowed_member_envs: Vec<(PathBuf, String)> = Vec::new();
    for (ws_env_name, member_dir, storage_key, needs_allowance) in workspace_scoped_checks {
        if verified_workspace_envs.insert(ws_env_name.clone()) {
            if global_allow_missing {
                let _ = prevalidate_root_configured_env_file(
                    &workspace.root,
                    &ws_env_name,
                    root_lpm_config,
                )?;
            } else {
                ensure_workspace_knows_env(
                    &ws_env_name,
                    workspace,
                    root_lpm_config,
                    ws_graph,
                    member_task_plans,
                    runnable_indices,
                )?;
            }
        }
        if !global_allow_missing && needs_allowance {
            allowed_member_envs.push((member_dir, storage_key));
        }
    }

    for (idx, target) in member_strict_checks {
        let member_dir = &ws_graph.members[idx].path;
        let member_name = &ws_graph.members[idx].name;
        let member_config = member_task_plans[idx]
            .as_ref()
            .and_then(|plan| plan.config.lpm_config.as_ref());
        let mut cache = lpm_runner::dotenv::DotenvFileCache::default();
        lpm_runner::dotenv::prevalidate_resolved_environment(
            member_dir,
            &target.resolved,
            target.requested_label.as_deref(),
            member_config,
            target.inherited_outer.then_some(true),
            &mut cache,
        )
        .map_err(|err| annotate_workspace_env_error(member_name, err))?;
    }

    if allowed_member_envs.is_empty() {
        Ok(None)
    } else {
        Ok(Some(
            lpm_runner::dotenv::ScopedWorkspaceAllowedMissingEnvs::allow(allowed_member_envs),
        ))
    }
}

fn load_workspace_member_task_config(
    workspace: &lpm_workspace::Workspace,
    root_lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    member_dir: &Path,
    package_scripts: HashMap<String, String>,
) -> Result<WorkspaceMemberTaskConfig, LpmError> {
    let member_lpm_config = match lpm_runner::lpm_json::read_lpm_json_detailed(member_dir) {
        Ok(cfg) => cfg,
        Err(
            err @ (lpm_runner::lpm_json::ConfigReadError::UnknownKey { .. }
            | lpm_runner::lpm_json::ConfigReadError::InvalidCacheEnv { .. }),
        ) => return Err(err.into_lpm_error()),
        Err(error) => {
            return Err(LpmError::Task(format!(
                "failed to read {}: {error}",
                member_dir.join("lpm.json").display()
            )));
        }
    };
    let lpm_config = if let Some(root_cfg) = root_lpm_config
        && !lpm_workspace::is_same_directory(&workspace.root, member_dir)
    {
        lpm_runner::lpm_json::inherit_workspace_root_tasks(
            &workspace.root,
            root_cfg,
            member_lpm_config,
            &package_scripts,
        )
    } else {
        member_lpm_config
    };
    Ok(WorkspaceMemberTaskConfig {
        package_scripts,
        lpm_config,
    })
}

fn ensure_workspace_member_task_config(
    member_idx: usize,
    workspace: &lpm_workspace::Workspace,
    root_lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    workspace_graph: &lpm_task::graph::WorkspaceGraph,
    package_scripts: &mut [Option<HashMap<String, String>>],
    configs: &mut [Option<WorkspaceMemberTaskConfig>],
) -> Result<(), LpmError> {
    if configs[member_idx].is_none() {
        let member_scripts = package_scripts[member_idx].take().ok_or_else(|| {
            LpmError::Internal(format!(
                "internal package scripts missing for workspace member '{}'",
                workspace_graph.members[member_idx].name
            ))
        })?;
        configs[member_idx] = Some(load_workspace_member_task_config(
            workspace,
            root_lpm_config,
            &workspace_graph.members[member_idx].path,
            member_scripts,
        )?);
    }
    Ok(())
}

fn sort_direct_workspace_task_dependencies(
    direct_dependencies: HashMap<String, HashSet<WorkspaceTaskRef>>,
) -> HashMap<String, Vec<WorkspaceTaskRef>> {
    direct_dependencies
        .into_iter()
        .map(|(task_name, dependencies)| {
            let mut dependencies: Vec<_> = dependencies.into_iter().collect();
            dependencies.sort_unstable();
            (task_name, dependencies)
        })
        .collect()
}

fn build_workspace_task_schedule(
    workspace: &lpm_workspace::Workspace,
    root_lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    workspace_graph: &lpm_task::graph::WorkspaceGraph,
    package_scripts: Vec<HashMap<String, String>>,
    target_set: &HashSet<usize>,
    requested_tasks: &[String],
) -> Result<Vec<Option<Arc<WorkspaceMemberTaskPlan>>>, LpmError> {
    let member_count = workspace_graph.members.len();
    let mut package_scripts: Vec<_> = package_scripts.into_iter().map(Some).collect();
    let mut configs: Vec<Option<WorkspaceMemberTaskConfig>> =
        (0..member_count).map(|_| None).collect();
    let mut scheduled_tasks = vec![Vec::new(); member_count];
    let mut scheduled_names: Vec<HashSet<String>> =
        (0..member_count).map(|_| HashSet::new()).collect();
    let mut direct_upstream_task_dependencies: Vec<HashMap<String, HashSet<WorkspaceTaskRef>>> =
        (0..member_count).map(|_| HashMap::new()).collect();
    let mut passthrough_upstream_members: Vec<HashMap<String, HashSet<usize>>> =
        (0..member_count).map(|_| HashMap::new()).collect();
    let mut pending = VecDeque::new();

    let mut targets: Vec<usize> = target_set.iter().copied().collect();
    targets.sort_unstable();
    for member_idx in targets {
        ensure_workspace_member_task_config(
            member_idx,
            workspace,
            root_lpm_config,
            workspace_graph,
            &mut package_scripts,
            &mut configs,
        )?;
        let config = configs[member_idx].as_ref().ok_or_else(|| {
            LpmError::Internal(format!(
                "internal task config missing for workspace member '{}'",
                workspace_graph.members[member_idx].name
            ))
        })?;
        if !requested_tasks.iter().any(|task| config.has_task(task)) {
            continue;
        }
        for task in requested_tasks {
            if scheduled_names[member_idx].insert(task.clone()) {
                scheduled_tasks[member_idx].push(task.clone());
                pending.push_back((member_idx, task.clone()));
            }
        }
    }

    let mut expanded = HashSet::new();
    let mut expanded_upstream = HashSet::new();
    while let Some((member_idx, task_name)) = pending.pop_front() {
        if !expanded.insert((member_idx, task_name.clone())) {
            continue;
        }
        ensure_workspace_member_task_config(
            member_idx,
            workspace,
            root_lpm_config,
            workspace_graph,
            &mut package_scripts,
            &mut configs,
        )?;
        let (dependencies, inherited_depends_on) = {
            let config = configs[member_idx].as_ref().ok_or_else(|| {
                LpmError::Internal(format!(
                    "internal task config missing for workspace member '{}'",
                    workspace_graph.members[member_idx].name
                ))
            })?;
            if !config.has_task(&task_name) {
                return Err(LpmError::NotFound(format!(
                    "workspace member '{}' does not define requested task '{task_name}'. Run `lpm run` to list scripts.",
                    workspace_graph.members[member_idx].name
                )));
            }
            config
                .tasks()
                .get(&task_name)
                .map(|task| (task.depends_on.clone(), task.inherited_depends_on))
                .unwrap_or_default()
        };
        for dependency in dependencies {
            if let Some(upstream_task) = dependency.strip_prefix('^') {
                if upstream_task.is_empty() || upstream_task.starts_with('^') {
                    return Err(LpmError::Task(format!(
                        "task '{}:{task_name}' has invalid upstream dependency '{dependency}'",
                        workspace_graph.members[member_idx].name
                    )));
                }
                let mut visited_passthrough: HashSet<(usize, String, usize, bool)> = HashSet::new();
                let mut upstream_edges: VecDeque<_> = workspace_graph.edges[member_idx]
                    .iter()
                    .map(|&upstream_idx| {
                        (
                            member_idx,
                            task_name.clone(),
                            upstream_idx,
                            inherited_depends_on,
                        )
                    })
                    .collect();
                while let Some((dependent_idx, dependent_task, upstream_idx, lenient)) =
                    upstream_edges.pop_front()
                {
                    let edge_lenient = lenient
                        || configs[dependent_idx]
                            .as_ref()
                            .and_then(|cfg| cfg.tasks().get(&dependent_task))
                            .is_some_and(|task| task.inherited_depends_on);
                    ensure_workspace_member_task_config(
                        upstream_idx,
                        workspace,
                        root_lpm_config,
                        workspace_graph,
                        &mut package_scripts,
                        &mut configs,
                    )?;
                    let upstream_config = configs[upstream_idx].as_ref().ok_or_else(|| {
                        LpmError::Internal(format!(
                            "internal task config missing for workspace member '{}'",
                            workspace_graph.members[upstream_idx].name
                        ))
                    })?;
                    if !upstream_config.has_task(upstream_task) {
                        if edge_lenient {
                            // Inherited `^task` skips upstream packages without the task
                            // while recording them as source inputs and walking through
                            // them to transitive upstreams.
                            passthrough_upstream_members[dependent_idx]
                                .entry(dependent_task.clone())
                                .or_default()
                                .insert(upstream_idx);
                            if visited_passthrough.insert((
                                dependent_idx,
                                dependent_task.clone(),
                                upstream_idx,
                                edge_lenient,
                            )) {
                                upstream_edges.extend(
                                    workspace_graph.edges[upstream_idx].iter().map(
                                        |&transitive_idx| {
                                            (
                                                dependent_idx,
                                                dependent_task.clone(),
                                                transitive_idx,
                                                edge_lenient,
                                            )
                                        },
                                    ),
                                );
                            }
                            continue;
                        }
                        return Err(LpmError::Task(format!(
                            "task '{}:{dependent_task}' requires '^{upstream_task}', but workspace dependency '{}' does not define task '{upstream_task}'",
                            workspace_graph.members[dependent_idx].name,
                            workspace_graph.members[upstream_idx].name
                        )));
                    }
                    direct_upstream_task_dependencies[dependent_idx]
                        .entry(dependent_task.clone())
                        .or_default()
                        .insert(WorkspaceTaskRef {
                            member_idx: upstream_idx,
                            task_name: upstream_task.to_string(),
                        });
                    if !expanded_upstream.insert((
                        upstream_idx,
                        upstream_task.to_string(),
                        edge_lenient,
                    )) {
                        continue;
                    }
                    if scheduled_names[upstream_idx].insert(upstream_task.to_string()) {
                        scheduled_tasks[upstream_idx].push(upstream_task.to_string());
                        pending.push_back((upstream_idx, upstream_task.to_string()));
                    }
                    upstream_edges.extend(workspace_graph.edges[upstream_idx].iter().map(
                        |&transitive_idx| {
                            (
                                upstream_idx,
                                upstream_task.to_string(),
                                transitive_idx,
                                edge_lenient,
                            )
                        },
                    ));
                }
            } else {
                let config = configs[member_idx].as_ref().ok_or_else(|| {
                    LpmError::Internal(format!(
                        "internal task config missing for workspace member '{}'",
                        workspace_graph.members[member_idx].name
                    ))
                })?;
                if !config.has_task(&dependency) {
                    if inherited_depends_on {
                        continue;
                    }
                    return Err(LpmError::Task(format!(
                        "task '{}:{task_name}' depends on '{dependency}', but that task is not defined",
                        workspace_graph.members[member_idx].name
                    )));
                }
                pending.push_back((member_idx, dependency));
            }
        }
    }

    let env_contract_resolver = lpm_runner::lpm_json::WorkspaceEnvContractResolver::new(workspace);
    let mut plans = Vec::with_capacity(member_count);
    for (member_idx, requested_tasks) in scheduled_tasks.into_iter().enumerate() {
        if requested_tasks.is_empty() {
            plans.push(None);
            continue;
        }
        let mut config = configs[member_idx].take().ok_or_else(|| {
            LpmError::Internal(format!(
                "internal task config missing for workspace member '{}'",
                workspace_graph.members[member_idx].name
            ))
        })?;
        config.lpm_config = env_contract_resolver
            .apply(
                &workspace_graph.members[member_idx].path,
                config.lpm_config.take(),
            )
            .map_err(LpmError::EnvValidation)?;
        let lpm_runner::task_graph::TaskSchedule {
            levels: task_levels,
            sequential: sequential_tasks,
        } = lpm_runner::task_graph::task_schedule(
            &config.package_scripts,
            config.tasks(),
            &requested_tasks,
        )
        .map_err(|error| {
            LpmError::Task(format!(
                "task graph for workspace member '{}': {error}",
                workspace_graph.members[member_idx].name
            ))
        })?;
        let direct_workspace_task_dependencies = sort_direct_workspace_task_dependencies(
            std::mem::take(&mut direct_upstream_task_dependencies[member_idx]),
        );
        let member_passthrough_upstreams: HashMap<String, Vec<usize>> =
            std::mem::take(&mut passthrough_upstream_members[member_idx])
                .into_iter()
                .map(|(task_name, members)| {
                    let mut list: Vec<usize> = members.into_iter().collect();
                    list.sort_unstable();
                    (task_name, list)
                })
                .collect();
        plans.push(Some(Arc::new(WorkspaceMemberTaskPlan {
            config,
            requested_tasks,
            task_levels,
            sequential_tasks,
            direct_workspace_task_dependencies,
            passthrough_upstream_members: member_passthrough_upstreams,
        })));
    }

    Ok(plans)
}

fn resolve_workspace_dependency_identities(
    member_task_plan: &WorkspaceMemberTaskPlan,
    workspace_graph: &lpm_task::graph::WorkspaceGraph,
    completed_task_identities: &[Option<HashMap<String, Arc<CompletedTaskCacheIdentity>>>],
) -> WorkspaceDependencyIdentities {
    let mut task_names: HashSet<&str> = HashSet::new();
    task_names.extend(
        member_task_plan
            .direct_workspace_task_dependencies
            .keys()
            .map(String::as_str),
    );
    task_names.extend(
        member_task_plan
            .passthrough_upstream_members
            .keys()
            .map(String::as_str),
    );
    let mut resolved = HashMap::with_capacity(task_names.len());
    let mut source_identities: HashMap<usize, Option<Arc<CompletedTaskCacheIdentity>>> =
        HashMap::new();
    for task_name in task_names {
        let mut identities = Vec::new();
        let mut missing_identity = false;
        if let Some(dependencies) = member_task_plan
            .direct_workspace_task_dependencies
            .get(task_name)
        {
            for dependency in dependencies {
                let Some(identity) = completed_task_identities
                    .get(dependency.member_idx)
                    .and_then(Option::as_ref)
                    .and_then(|identities| identities.get(&dependency.task_name))
                else {
                    missing_identity = true;
                    break;
                };
                identities.push(TaskDependencyIdentity {
                    label: format!(
                        "workspace:{}#{}",
                        workspace_graph.members[dependency.member_idx].name, dependency.task_name
                    ),
                    node: Arc::clone(identity),
                });
            }
        }
        if !missing_identity
            && let Some(passthrough_members) =
                member_task_plan.passthrough_upstream_members.get(task_name)
        {
            for &upstream_idx in passthrough_members {
                let source_identity = source_identities
                    .entry(upstream_idx)
                    .or_insert_with(|| {
                        match CompletedTaskCacheIdentity::from_package_source(
                            &workspace_graph.members[upstream_idx].path,
                        ) {
                            Ok(identity) => Some(identity),
                            Err(error) => {
                                tracing::warn!(
                                    "could not capture source identity for workspace dependency '{}': {error}; disabling cache for dependent tasks",
                                    lpm_common::sanitize_terminal_inline(
                                        &workspace_graph.members[upstream_idx].name
                                    )
                                );
                                None
                            }
                        }
                    })
                    .as_ref()
                    .map(Arc::clone);
                let Some(identity) = source_identity else {
                    missing_identity = true;
                    break;
                };
                identities.push(TaskDependencyIdentity {
                    label: format!(
                        "workspace-source:{}",
                        workspace_graph.members[upstream_idx].name
                    ),
                    node: identity,
                });
            }
        }
        if missing_identity {
            resolved.insert(task_name.to_string(), None);
        } else {
            identities.sort_unstable_by(|left, right| left.label.cmp(&right.label));
            resolved.insert(task_name.to_string(), Some(identities));
        }
    }
    resolved
}

fn blocked_workspace_tasks(
    member_task_plan: &WorkspaceMemberTaskPlan,
    completed_task_states: &[Option<HashMap<String, bool>>],
) -> HashSet<String> {
    member_task_plan
        .direct_workspace_task_dependencies
        .iter()
        .filter(|(_, dependencies)| {
            dependencies.iter().any(|dependency| {
                !completed_task_states
                    .get(dependency.member_idx)
                    .and_then(Option::as_ref)
                    .and_then(|states| states.get(&dependency.task_name))
                    .copied()
                    .unwrap_or(false)
            })
        })
        .map(|(task_name, _)| task_name.clone())
        .collect()
}

fn required_cache_identities(
    task_report: &TaskRunReport,
    required_tasks: &HashSet<String>,
) -> HashMap<String, Arc<CompletedTaskCacheIdentity>> {
    required_tasks
        .iter()
        .filter_map(|task_name| {
            task_report
                .task_cache_identity(task_name)
                .map(|identity| (task_name.clone(), Arc::clone(identity)))
        })
        .collect()
}

/// Run scripts across workspace packages with task-graph-aware execution.
///
/// For each package in workspace topological order:
/// 1. Build a task dependency graph from the package's lpm.json
/// 2. Expand requested scripts into their full dependency chain
/// 3. Execute the expanded task set (parallel or sequential based on flags)
///
/// This delivers the "packages × tasks" execution matrix.
///
/// Filter selection goes through the shared `lpm_task::filter::FilterEngine`
/// with explicit glob grammar. Bare names no longer substring-match; users must
/// write explicit globs (`*foo*`, `foo-*`, etc.).
#[allow(clippy::too_many_arguments)]
pub async fn run_workspace(
    project_dir: &Path,
    scripts: &[String],
    extra_args: &[String],
    env_mode: Option<&str>,
    filters: &[String],
    filter_prod: &[String],
    affected: bool,
    base_ref: &str,
    changed_files_ignore_pattern: &[String],
    test_pattern: &[String],
    fail_if_no_match: bool,
    no_cache: bool,
    parallel: bool,
    continue_on_error: bool,
    workspace_concurrency: Option<NonZeroUsize>,
    stream: bool,
    json_output: bool,
    session: Option<Arc<lpm_auth::SessionManager>>,
    client: &lpm_registry::RegistryClient,
) -> Result<(), LpmError> {
    reject_direct_hidden_scripts(scripts)?;
    let runtime = tokio::runtime::Handle::current();

    let workspace = lpm_workspace::discover_workspace(project_dir)
        .map_err(|e| LpmError::Workspace(e.to_string()))?
        .ok_or_else(|| {
            LpmError::Workspace(
                "no workspace found. --all/--filter/--affected require a monorepo".into(),
            )
        })?;

    let ws_graph = lpm_task::graph::WorkspaceGraph::from_workspace(&workspace);
    let cli_workspace_concurrency = workspace_concurrency;
    let (resolved_concurrency, concurrency_explicit) =
        crate::workspace_concurrency_config::resolve_workspace_concurrency_with_explicit(
            &workspace.root,
            cli_workspace_concurrency,
        )?;
    let mut workspace_concurrency = resolved_concurrency.get();
    if parallel && !concurrency_explicit {
        workspace_concurrency = workspace_concurrency.max(2);
    }

    let target_set = crate::workspace_select::select_workspace_target_set(
        &ws_graph,
        &workspace.root,
        filters,
        filter_prod,
        changed_files_ignore_pattern,
        test_pattern,
        affected,
        base_ref,
    )?;

    let focus = crate::workspace_focus::resolve_workspace_focus(&workspace, &ws_graph)?;
    let seeds =
        affected.then(|| crate::workspace_focus::minimal_affected_seeds(&ws_graph, &target_set));
    crate::workspace_focus::check_targets_within_focus(
        &workspace,
        &ws_graph,
        &focus,
        &target_set,
        seeds.as_ref(),
        filters.is_empty() && filter_prod.is_empty() && !affected,
    )?;

    // Capture the root hint so members without their own version pin can
    // inherit it; members with local pins still resolve themselves.
    let root_hint = Arc::new(ensure_runtime(project_dir).await?);

    if target_set.is_empty() {
        // Surface the bare-filter migration hint when a name-like filter
        // would have matched under the old substring behavior.
        let hint = crate::commands::filter::format_no_match_hint_for_sets_with_root(
            filters,
            filter_prod,
            workspace.root_package.name.as_deref(),
        );

        if fail_if_no_match {
            let base_msg = "no workspace packages matched the filter (--fail-if-no-match)";
            return Err(LpmError::Workspace(match hint {
                Some(h) => format!("{base_msg}\n\n{h}"),
                None => base_msg.to_string(),
            }));
        }

        if json_output {
            let json = serde_json::json!({
                "success": true,
                "packages": 0,
                "succeeded": 0,
                "duration_ms": 0,
            });
            let rendered = serde_json::to_string_pretty(&json).map_err(|error| {
                crate::output::json_output_error(error, "failed to serialize workspace run summary")
            })?;
            crate::output::write_stdout_line_ignoring_broken_pipe(
                &mut std::io::stdout().lock(),
                &rendered,
            )
            .map_err(LpmError::Io)?;
            return Ok(());
        }

        install_ui::warn("No packages matched");
        if let Some(h) = hint {
            install_ui::detail("");
            for line in h.lines() {
                install_ui::detail_line(crate::install_ui::terminal_line!(
                    "  {}",
                    install_ui::dim(line)
                ));
            }
            install_ui::detail("");
        }
        return Ok(());
    }

    let has_any_node_engine = workspace.root_package.engines.contains_key("node")
        || workspace
            .members
            .iter()
            .any(|member| member.package.engines.contains_key("node"));
    let engine_strict = if has_any_node_engine {
        crate::engine_strict_config::resolve_for_root_in_dir(
            false,
            &workspace.root,
            &workspace.root_package,
        )
    } else {
        true
    };
    let member_engine_requirements: Vec<_> = workspace
        .members
        .iter()
        .map(|member| {
            crate::engine_check::workspace_node_engine_requirements(
                &workspace.root_package,
                Some(&member.package),
                engine_strict,
            )
        })
        .collect();
    let root_lpm_config = super::read_workspace_root_tasks_config(&workspace.root)?;
    let package_scripts: Vec<HashMap<String, String>> = workspace
        .members
        .iter()
        .map(|member| member.package.scripts.clone())
        .collect();
    let member_task_plans = build_workspace_task_schedule(
        &workspace,
        root_lpm_config.as_ref(),
        &ws_graph,
        package_scripts,
        &target_set,
        scripts,
    )?;
    let mut no_cache = no_cache;
    let caches_a_task = member_task_plans.iter().flatten().any(|plan| {
        plan.task_levels
            .iter()
            .flatten()
            .any(|task| is_task_cached_with_config(task, plan.config.lpm_config.as_ref()))
    });
    let workspace_contract = if no_cache || !caches_a_task {
        None
    } else {
        WorkspaceCacheContract::for_cached_run(&workspace.root, &mut no_cache)
    };
    let mut required_task_identities: Vec<HashSet<String>> = (0..ws_graph.members.len())
        .map(|_| HashSet::new())
        .collect();
    for member_task_plan in member_task_plans.iter().flatten() {
        for dependency in member_task_plan
            .direct_workspace_task_dependencies
            .values()
            .flatten()
        {
            required_task_identities[dependency.member_idx].insert(dependency.task_name.clone());
        }
    }
    let runnable_members: Vec<bool> = member_task_plans.iter().map(Option::is_some).collect();
    let mut selected_seeds = target_set.clone();
    for (idx, is_runnable) in runnable_members.iter().enumerate() {
        if *is_runnable {
            selected_seeds.insert(idx);
        }
    }
    let selected_members = ws_graph.bridge_closure(&selected_seeds);
    let levels = ws_graph
        .topological_levels_for_subset(&selected_members)
        .map_err(|e| LpmError::Workspace(e.to_string()))?;
    let mut member_runtime_hints = vec![Arc::clone(&root_hint); ws_graph.members.len()];
    let mut node_versions = crate::engine_check::path_node_versions();
    let mut bun_versions = lpm_runtime::effective::PathBunVersionCache::default();
    let root_dev_engine_constraints =
        lpm_runtime::detect::detect_dev_engine_runtime_constraints(&workspace.root, None)?;
    let mut cached_locked_runtimes: Option<
        std::collections::BTreeMap<lpm_runtime::detect::RuntimeKind, lpm_runtime::LockedRuntimePin>,
    > = None;
    let mut cached_root_selectors: Option<Vec<lpm_runtime::detect::DetectedRuntimeVersion>> = None;
    let runnable_indices: Vec<usize> = levels
        .iter()
        .flatten()
        .copied()
        .filter(|idx| runnable_members[*idx])
        .collect();

    let _workspace_allow_missing_guard = prevalidate_workspace_environments(
        &workspace,
        root_lpm_config.as_ref(),
        &ws_graph,
        &member_task_plans,
        &runnable_indices,
        env_mode,
    )?;

    for idx in runnable_indices {
        let member_dir = &ws_graph.members[idx].path;
        let member_selectors = lpm_runtime::detect::detect_runtime_versions(member_dir)?;
        let member_has_local_lock = member_dir.join(lpm_lockfile::LOCKFILE_NAME).is_file();
        if !member_selectors.is_empty() {
            let member_owned_locked;
            let locked_runtimes = if member_has_local_lock {
                member_owned_locked = super::load_locked_runtimes_for_project(member_dir)?;
                &member_owned_locked
            } else {
                match cached_locked_runtimes.as_ref() {
                    Some(cached) => cached,
                    None => {
                        let loaded = super::load_locked_runtimes_for_project(&workspace.root)?;
                        cached_locked_runtimes.insert(loaded)
                    }
                }
            };
            let member_hint = super::ensure_member_runtimes_with_root(
                member_dir,
                &workspace.root,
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
            member_runtime_hints[idx] = Arc::new(member_hint);
            validate_runtime_requirements_with_cache_and_root_constraints(
                member_dir,
                member_runtime_hints[idx].as_ref(),
                json_output,
                &mut node_versions,
                &mut bun_versions,
                &member_engine_requirements[idx],
                &root_dev_engine_constraints,
            )?;
        } else {
            if member_has_local_lock {
                let member_locked = super::load_locked_runtimes_for_project(member_dir)?;
                super::verify_runtime_hint_against_locked(
                    &workspace.root,
                    &[],
                    root_hint.as_ref(),
                    &member_locked,
                    &mut cached_root_selectors,
                )?;
            }
            validate_runtime_requirements_with_cache_and_root_constraints(
                member_dir,
                root_hint.as_ref(),
                json_output,
                &mut node_versions,
                &mut bun_versions,
                &member_engine_requirements[idx],
                &root_dev_engine_constraints,
            )?;
        }
    }

    let total = runnable_members
        .iter()
        .filter(|runnable| **runnable)
        .count();
    let unfiltered_workspace_run = !affected && filters.is_empty() && filter_prod.is_empty();
    if total == 0 && (unfiltered_workspace_run || fail_if_no_match) {
        let missing = if scripts.len() == 1 {
            format!("script \"{}\"", scripts[0])
        } else {
            format!(
                "any of scripts {}",
                scripts
                    .iter()
                    .map(|s| format!("\"{s}\""))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        return Err(LpmError::NotFound(format!(
            "No matched workspace package defines {missing}"
        )));
    }
    let start = std::time::Instant::now();
    let succeeded = AtomicUsize::new(0);
    let failed = AtomicUsize::new(0);
    let failed_flag = AtomicBool::new(false);
    let mut completed_task_identities: Vec<
        Option<HashMap<String, Arc<CompletedTaskCacheIdentity>>>,
    > = (0..ws_graph.members.len()).map(|_| None).collect();
    let mut completed_task_states: Vec<Option<HashMap<String, bool>>> =
        (0..ws_graph.members.len()).map(|_| None).collect();

    let env_access = lpm_runner::env_access::EnvAccessScope::current_or_new();
    let signals = Arc::new(lpm_runner::execution::ExecutionSignals::new()?);
    let shared_client = Arc::new(client.clone_with_config());
    // Consumers whose copies a refresh failed to update: under --no-bail
    // they don't run on stale copies.
    let stale_consumers: Arc<Mutex<HashSet<PathBuf>>> = Arc::default();
    let injected_copies: Arc<Mutex<super::sync_injected::RefreshReport>> = Arc::default();
    let mut failed_task_summaries: Vec<serde_json::Value> = Vec::new();
    let mut untracked_outputs: Vec<String> = Vec::new();
    let mut output_conflicts: Vec<serde_json::Value> = Vec::new();
    let mut warnings: Vec<serde_json::Value> = Vec::new();

    if total > 0 {
        let runnable_dag = (workspace_concurrency > 1).then(|| {
            workspace_member_dag_for_subset(
                &ws_graph,
                &member_task_plans,
                &runnable_members,
                &selected_members,
                parallel,
            )
        });
        if runnable_dag
            .as_ref()
            .is_none_or(RunnableWorkspaceDag::is_linear_chain)
        {
            for idx in levels
                .iter()
                .flatten()
                .copied()
                .filter(|idx| runnable_members[*idx])
            {
                if signals.is_stopped()
                    || (!continue_on_error && failed_flag.load(Ordering::Relaxed))
                {
                    break;
                }
                let member_task_plan = member_task_plans[idx].as_ref().ok_or_else(|| {
                    LpmError::Internal(format!(
                        "internal task plan missing for workspace member '{}'",
                        ws_graph.members[idx].name
                    ))
                })?;
                let workspace_dependency_identities = resolve_workspace_dependency_identities(
                    member_task_plan,
                    &ws_graph,
                    &completed_task_identities,
                );
                let mut initially_failed_tasks =
                    blocked_workspace_tasks(member_task_plan, &completed_task_states);
                block_stale_consumer(
                    &mut initially_failed_tasks,
                    member_task_plan,
                    &ws_graph.members[idx].path,
                    &stale_consumers,
                );
                let report = env_access.run(|| {
                    run_workspace_package(
                        &ws_graph.members[idx].path,
                        workspace_contract.as_ref(),
                        &ws_graph.members[idx].name,
                        extra_args,
                        env_mode,
                        no_cache,
                        parallel,
                        continue_on_error,
                        stream,
                        json_output,
                        member_runtime_hints[idx].as_ref(),
                        member_task_plan,
                        &workspace_dependency_identities,
                        &initially_failed_tasks,
                        session.clone(),
                        Some(signals.as_ref()),
                    )
                })?;
                if !no_cache {
                    completed_task_identities[idx] = Some(required_cache_identities(
                        &report,
                        &required_task_identities[idx],
                    ));
                }
                // A dependent runs next, so it must see the refreshed copies.
                // Skip refresh if a stop signal already arrived.
                let refresh_skipped = signals.is_stopped();
                let refreshed = if refresh_skipped {
                    false
                } else {
                    settle_refresh(
                        super::sync_injected::refresh_member_after(
                            &ws_graph.members[idx].path,
                            &report.succeeded_tasks(),
                            Arc::clone(&shared_client),
                            json_output,
                            continue_on_error,
                        )
                        .await,
                        &stale_consumers,
                        &injected_copies,
                        continue_on_error,
                    )?
                };
                completed_task_states[idx] = Some(member_task_states(&report, refreshed));
                collect_failed_task_summaries(
                    &mut failed_task_summaries,
                    &ws_graph.members[idx].name,
                    &report,
                    refreshed || refresh_skipped,
                    env_mode,
                    no_cache,
                    extra_args,
                );
                collect_workspace_cache_notices(
                    &ws_graph.members[idx].name,
                    &report,
                    &mut untracked_outputs,
                    &mut output_conflicts,
                    &mut warnings,
                );
                if report.is_successful() && refreshed {
                    succeeded.fetch_add(1, Ordering::Relaxed);
                } else {
                    failed.fetch_add(1, Ordering::Relaxed);
                    failed_flag.store(true, Ordering::Relaxed);
                }
            }
        } else {
            let runnable_dag = runnable_dag.expect("DAG constructed for workspace_concurrency > 1");
            let mut dag_state = (&mut completed_task_identities, &mut completed_task_states);
            runnable_dag.execute_parallel_with_stop(
                workspace_concurrency,
                continue_on_error,
                Some(signals.as_ref()),
                &ws_graph.members,
                &mut dag_state,
                |idx, isolated, (completed_identities, completed_states)| {
                    // Concurrent members need prefixed, piped output so their
                    // logs do not interleave; an isolated member (nothing else
                    // running or ready) keeps inherited stdio unless --stream
                    // was requested.
                    let member_stream = stream || (!isolated && !json_output);
                    let member_name = ws_graph.members[idx].name.clone();
                    let member_task_plan =
                        member_task_plans[idx].as_ref().cloned().ok_or_else(|| {
                            LpmError::Internal(format!(
                                "internal task plan missing for workspace member '{member_name}'"
                            ))
                        })?;
                    let workspace_dependency_identities = resolve_workspace_dependency_identities(
                        member_task_plan.as_ref(),
                        &ws_graph,
                        completed_identities,
                    );
                    let mut initially_failed_tasks =
                        blocked_workspace_tasks(member_task_plan.as_ref(), completed_states);
                    block_stale_consumer(
                        &mut initially_failed_tasks,
                        member_task_plan.as_ref(),
                        &ws_graph.members[idx].path,
                        &stale_consumers,
                    );
                    let member_dir = ws_graph.members[idx].path.clone();
                    let stale_consumers = Arc::clone(&stale_consumers);
                    let injected_copies = Arc::clone(&injected_copies);
                    let args_owned = extra_args.to_vec();
                    let mode_owned = env_mode.map(str::to_owned);
                    let workspace_contract = workspace_contract.clone();
                    let session = session.clone();
                    let member_runtime_hint = Arc::clone(&member_runtime_hints[idx]);
                    let required_task_identities = required_task_identities[idx].clone();
                    let worker_env_access = env_access.clone();
                    let worker_signals = Arc::clone(&signals);
                    let runtime = runtime.clone();
                    let client = Arc::clone(&shared_client);
                    Ok(move || {
                        worker_env_access.run(|| {
                            let report = run_workspace_package(
                                &member_dir,
                                workspace_contract.as_ref(),
                                &member_name,
                                &args_owned,
                                mode_owned.as_deref(),
                                no_cache,
                                parallel,
                                continue_on_error,
                                member_stream,
                                json_output,
                                member_runtime_hint.as_ref(),
                                member_task_plan.as_ref(),
                                &workspace_dependency_identities,
                                &initially_failed_tasks,
                                session,
                                Some(worker_signals.as_ref()),
                            )?;
                            // Before the member counts as done, so a
                            // dependent never starts on stale copies.
                            let refresh_skipped = worker_signals.is_stopped();
                            let refreshed = if refresh_skipped {
                                false
                            } else {
                                settle_refresh(
                                    super::sync_injected::refresh_member_after_blocking(
                                        &runtime,
                                        &member_dir,
                                        &report.succeeded_tasks(),
                                        &client,
                                        json_output,
                                        continue_on_error,
                                    ),
                                    &stale_consumers,
                                    &injected_copies,
                                    continue_on_error,
                                )?
                            };
                            let identities = if !no_cache {
                                Some(required_cache_identities(
                                    &report,
                                    &required_task_identities,
                                ))
                            } else {
                                None
                            };
                            Ok((report, identities, refreshed, refresh_skipped))
                        })
                    })
                },
                |idx,
                 (report, identities, refreshed, refresh_skipped),
                 (completed_identities, completed_states)| {
                    completed_identities[idx] = identities;
                    completed_states[idx] = Some(member_task_states(&report, refreshed));
                    collect_failed_task_summaries(
                        &mut failed_task_summaries,
                        &ws_graph.members[idx].name,
                        &report,
                        refreshed || refresh_skipped,
                        env_mode,
                        no_cache,
                        extra_args,
                    );
                    collect_workspace_cache_notices(
                        &ws_graph.members[idx].name,
                        &report,
                        &mut untracked_outputs,
                        &mut output_conflicts,
                        &mut warnings,
                    );
                    if report.is_successful() && refreshed {
                        succeeded.fetch_add(1, Ordering::Relaxed);
                        true
                    } else {
                        failed.fetch_add(1, Ordering::Relaxed);
                        failed_flag.store(true, Ordering::Relaxed);
                        false
                    }
                },
            )?;
        }
    }

    let summary = WorkspaceRunSummary {
        total,
        succeeded: succeeded.load(Ordering::Relaxed),
        failed: failed.load(Ordering::Relaxed),
        has_failed: failed_flag.load(Ordering::Relaxed),
        interrupted: signals.is_stopped(),
        elapsed: start.elapsed(),
        failed_tasks: failed_task_summaries,
        injected_copies: std::mem::take(
            &mut *injected_copies
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        ),
        untracked_outputs,
        output_conflicts,
        warnings,
    };
    finalize_workspace_run(summary, json_output, signals.check(), |json| {
        let rendered = serde_json::to_string_pretty(json).map_err(|error| {
            crate::output::json_output_error(error, "failed to serialize workspace run summary")
        })?;
        crate::output::write_stdout_line_ignoring_broken_pipe(
            &mut std::io::stdout().lock(),
            &rendered,
        )
        .map_err(LpmError::Io)
    })
}

struct WorkspaceRunSummary {
    total: usize,
    succeeded: usize,
    failed: usize,
    has_failed: bool,
    interrupted: bool,
    elapsed: std::time::Duration,
    failed_tasks: Vec<serde_json::Value>,
    injected_copies: super::sync_injected::RefreshReport,
    untracked_outputs: Vec<String>,
    output_conflicts: Vec<serde_json::Value>,
    warnings: Vec<serde_json::Value>,
}

fn collect_workspace_cache_notices(
    member_name: &str,
    report: &TaskRunReport,
    untracked_outputs: &mut Vec<String>,
    output_conflicts: &mut Vec<serde_json::Value>,
    warnings: &mut Vec<serde_json::Value>,
) {
    for result in report.results() {
        if !result.cache_notice.untracked_outputs.is_empty() {
            untracked_outputs.extend(result.cache_notice.untracked_outputs.iter().cloned());
            warnings.push(serde_json::json!({
                "code": "untracked_outputs",
                "package": member_name,
                "task": result.name,
                "paths": result.cache_notice.untracked_outputs,
            }));
        }
        if let Some(reason) = &result.cache_notice.cache_miss_reason {
            output_conflicts.push(serde_json::json!({
                "package": member_name,
                "task": result.name,
                "cache_hit": false,
                "cache_miss_reason": reason,
                "conflict_outputs": result.cache_notice.conflict_outputs,
            }));
        }
        for warning in &result.cache_notice.warnings {
            let mut item = warning.clone();
            if let Some(obj) = item.as_object_mut() {
                obj.insert("package".to_string(), serde_json::json!(member_name));
            }
            warnings.push(item);
        }
    }
}

fn finalize_workspace_run(
    mut summary: WorkspaceRunSummary,
    json_output: bool,
    signal_result: Result<(), LpmError>,
    mut emit_json: impl FnMut(&serde_json::Value) -> Result<(), LpmError>,
) -> Result<(), LpmError> {
    let interrupted = summary.interrupted || signal_result.is_err();
    if json_output {
        let mut json = serde_json::json!({
            "success": !summary.has_failed && !interrupted,
            "packages": summary.total,
            "succeeded": summary.succeeded,
            "duration_ms": summary.elapsed.as_millis() as u64,
        });
        if !summary.failed_tasks.is_empty() {
            summary.failed_tasks.sort_by(|a, b| {
                let a_key = (
                    a["package"].as_str().unwrap_or(""),
                    a["task"].as_str().unwrap_or(""),
                );
                let b_key = (
                    b["package"].as_str().unwrap_or(""),
                    b["task"].as_str().unwrap_or(""),
                );
                a_key.cmp(&b_key)
            });
            json["failed_tasks"] = serde_json::Value::Array(summary.failed_tasks);
        }
        if !summary.injected_copies.is_empty() {
            json["injected_copies"] = summary.injected_copies.to_json();
        }
        if !summary.untracked_outputs.is_empty() {
            summary.untracked_outputs.sort_unstable();
            summary.untracked_outputs.dedup();
            json["untracked_outputs"] = serde_json::json!(summary.untracked_outputs);
        }
        if !summary.output_conflicts.is_empty() {
            json["cache_hit"] = serde_json::json!(false);
            json["cache_miss_reason"] = serde_json::json!("output_conflict");
            json["output_conflicts"] = serde_json::Value::Array(summary.output_conflicts);
        }
        if !summary.warnings.is_empty() {
            json["warnings"] = serde_json::Value::Array(summary.warnings);
        }
        let stripped_env = lpm_common::child_env::stripped_inherited_env_names_for_policy(
            lpm_runner::shell::active_child_env_policy(),
        );
        if !stripped_env.is_empty() {
            json["stripped_env"] = serde_json::json!(stripped_env);
        }
        lpm_common::secret_mask::mask_json_values_only(&mut json);
        emit_json(&json)?;
    } else if !interrupted {
        if summary.has_failed {
            install_ui::failed_untrusted(&format_workspace_failure_summary(
                summary.total,
                summary.succeeded,
                summary.failed,
                summary.elapsed,
            ));
        } else {
            install_ui::done_untrusted(&format!(
                "{} packages, {} succeeded ({:.1}s)",
                summary.total,
                summary.succeeded,
                summary.elapsed.as_secs_f64()
            ));
        }
    }

    signal_result?;
    if summary.has_failed {
        Err(LpmError::ExitCode(1))
    } else {
        Ok(())
    }
}

fn format_workspace_failure_summary(
    total: usize,
    succeeded: usize,
    failed: usize,
    elapsed: std::time::Duration,
) -> String {
    let skipped = total.saturating_sub(succeeded.saturating_add(failed));
    if skipped > 0 {
        format!(
            "{total} packages, {succeeded} succeeded, {failed} failed, {skipped} skipped ({:.1}s)",
            elapsed.as_secs_f64()
        )
    } else {
        format!(
            "{total} packages, {succeeded} succeeded, {failed} failed ({:.1}s)",
            elapsed.as_secs_f64()
        )
    }
}

/// Whether a member's injected copies were all refreshed after its tasks,
/// from the refresh's `outcome`, whose report joins `injected_copies`. Under
/// `continue_on_error` a failed refresh fails the member, is printed whole,
/// and leaves its consumers in `stale_consumers`, so they don't run on the
/// stale copies while the rest of the run goes on; otherwise it ends the
/// run.
fn settle_refresh(
    outcome: super::sync_injected::RefreshOutcome,
    stale_consumers: &Mutex<HashSet<PathBuf>>,
    injected_copies: &Mutex<super::sync_injected::RefreshReport>,
    continue_on_error: bool,
) -> Result<bool, LpmError> {
    let super::sync_injected::RefreshOutcome { report, failures } = outcome;
    injected_copies
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .extend(report);
    if failures.is_empty() {
        return Ok(true);
    }
    if !continue_on_error {
        return Err(failures
            .into_iter()
            .next()
            .map(|(_, error)| error)
            .expect("a failure"));
    }
    let mut stale = stale_consumers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (consumer, error) in failures {
        crate::cli::render_lpm_error(&error);
        stale.insert(crate::workspace_discovery_cache::canonicalize_or_original(
            &consumer,
        ));
    }
    Ok(false)
}

/// Marks every task of the member at `member_dir` failed before it runs
/// when a refresh left its copies stale (see [`settle_refresh`]).
fn block_stale_consumer(
    initially_failed_tasks: &mut HashSet<String>,
    member_task_plan: &WorkspaceMemberTaskPlan,
    member_dir: &Path,
    stale_consumers: &Mutex<HashSet<PathBuf>>,
) {
    let stale = stale_consumers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(&crate::workspace_discovery_cache::canonicalize_or_original(
            member_dir,
        ));
    if stale {
        initially_failed_tasks.extend(member_task_plan.task_levels.iter().flatten().cloned());
    }
}

fn collect_failed_task_summaries(
    out: &mut Vec<serde_json::Value>,
    member_name: &str,
    report: &TaskRunReport,
    refreshed: bool,
    env_mode: Option<&str>,
    no_cache: bool,
    extra_args: &[String],
) {
    let mut added_any = false;
    for result in report.results() {
        if !result.success && !result.skipped {
            let mut item = serde_json::json!({
                "package": member_name,
                "task": result.name,
            });
            if !lpm_runner::script::is_hidden_script_name(&result.name) {
                let rerun_argv = super::format::build_rerun_argv(
                    Some(member_name),
                    &result.name,
                    env_mode,
                    no_cache,
                    extra_args,
                );
                let rerun_command = super::format::format_rerun_command(&rerun_argv);
                item["rerun_command"] = rerun_command.into();
                item["rerun_argv"] = serde_json::json!(rerun_argv);
            }
            if let Some(code) = result.exit_code {
                item["exit_code"] = code.into();
            }
            if let Some(phase) = &result.phase {
                item["phase"] = phase.clone().into();
            }
            if let Some(tail) = &result.failure_tail {
                item["failure_tail"] = tail.clone().into();
            }
            out.push(item);
            added_any = true;
        }
    }
    if !refreshed && !added_any {
        out.push(serde_json::json!({
            "package": member_name,
            "task": "sync-injected-copies",
            "failure_tail": "failed to refresh injected workspace copies after task completion",
        }));
    }
}

/// The states of `report`'s tasks as a dependent sees them: all failed when
/// the member's copies couldn't be refreshed after them.
fn member_task_states(report: &TaskRunReport, refreshed: bool) -> HashMap<String, bool> {
    let mut states = report.task_states();
    if !refreshed {
        states.values_mut().for_each(|success| *success = false);
    }
    states
}

/// Execute scripts in a single workspace package with task-graph awareness.
///
/// This is the per-package workhorse called from `run_workspace()`.
/// It runs synchronously so it can be spawned in threads for package-level
/// parallelism.
#[allow(clippy::too_many_arguments)]
fn run_workspace_package(
    member_dir: &Path,
    workspace_contract: Option<&WorkspaceCacheContract>,
    member_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    no_cache: bool,
    parallel: bool,
    continue_on_error: bool,
    stream: bool,
    json_output: bool,
    bin_hint: &ManagedRuntimeHint,
    member_task_plan: &WorkspaceMemberTaskPlan,
    workspace_dependency_identities: &WorkspaceDependencyIdentities,
    initially_failed_tasks: &HashSet<String>,
    session: Option<Arc<lpm_auth::SessionManager>>,
    stop: Option<&lpm_runner::execution::ExecutionSignals>,
) -> Result<TaskRunReport, LpmError> {
    let member_task_config = &member_task_plan.config;
    let scripts = &member_task_plan.requested_tasks;
    let tasks = member_task_config.tasks();
    let lpm_config = member_task_config.lpm_config.as_ref();

    install_ui::detail("");
    install_ui::detail_line(format_workspace_member_scripts_header(member_name, scripts));

    let task_count: usize = member_task_plan.task_levels.iter().map(Vec::len).sum();

    // Single task, no deps → simple run
    if !json_output
        && !stream
        && task_count == 1
        && scripts.len() == 1
        && !initially_failed_tasks.contains(&scripts[0])
        && (no_cache || !is_task_cached_with_config(&scripts[0], lpm_config))
        && !is_meta_task(
            &scripts[0],
            tasks,
            Some(&member_task_config.package_scripts),
        )
    {
        let pre_outputs =
            capture_pre_execution_outputs_for_task(member_dir, &scripts[0], lpm_config);
        let start = std::time::Instant::now();
        let (success, exit_code, phase, failure_tail) = match run_task(
            member_dir,
            &scripts[0],
            extra_args,
            env_mode,
            tasks,
            bin_hint,
            lpm_config,
        ) {
            Ok(()) => {
                record_uncached_outputs_for_task(
                    member_dir,
                    &scripts[0],
                    lpm_config,
                    &pre_outputs,
                    None,
                );
                (true, None, None, None)
            }
            Err(e @ LpmError::EnvNotFound(_)) => return Err(e),
            Err(e) => {
                record_uncached_outputs_for_task(
                    member_dir,
                    &scripts[0],
                    lpm_config,
                    &pre_outputs,
                    None,
                );
                let (code, phase) = super::format::task_failure(&e);
                let tail = super::format::failure_tail_from_error(&e);
                install_ui::detail_line(format_run_failure_detail(member_name, e));
                (false, code, phase, tail)
            }
        };
        let (rerun_command, rerun_argv) = if !success {
            let argv = super::format::build_rerun_argv(
                Some(member_name),
                &scripts[0],
                env_mode,
                no_cache,
                extra_args,
            );
            let cmd = super::format::format_rerun_command(&argv);
            (Some(cmd), Some(argv))
        } else {
            (None, None)
        };
        return Ok(TaskRunReport::new(vec![TaskResult {
            name: scripts[0].clone(),
            success,
            exit_code,
            phase,
            duration: start.elapsed(),
            cached: false,
            skipped: false,
            failure_tail,
            rerun_command,
            rerun_argv,
            cache_notice: TaskCacheNotice::default(),
        }]));
    }

    if parallel || stream {
        let serial_levels;
        let execution_levels = if parallel {
            &member_task_plan.task_levels
        } else {
            serial_levels = member_task_plan
                .sequential_tasks
                .iter()
                .cloned()
                .map(|task| vec![task])
                .collect::<Vec<_>>();
            &serial_levels
        };
        let start = if parallel {
            TaskStart::WhenReady { requested: scripts }
        } else {
            TaskStart::OneByOne
        };
        run_tasks_parallel(
            member_dir,
            workspace_contract,
            workspace_dependency_identities,
            execution_levels,
            start,
            extra_args,
            env_mode,
            continue_on_error,
            stream,
            no_cache,
            tasks,
            lpm_config,
            super::format::TaskOutputPolicy::nested(json_output),
            bin_hint,
            Some(&member_task_config.package_scripts),
            initially_failed_tasks,
            session,
            Some(member_name),
            stop,
        )
    } else {
        let topo_order = &member_task_plan.sequential_tasks;
        run_tasks_sequential(
            member_dir,
            workspace_contract,
            workspace_dependency_identities,
            topo_order,
            extra_args,
            env_mode,
            continue_on_error,
            no_cache,
            tasks,
            lpm_config,
            super::format::TaskOutputPolicy::nested(json_output),
            bin_hint,
            Some(&member_task_config.package_scripts),
            initially_failed_tasks,
            session,
            stop,
        )
    }
}

/// Effective dependency DAG across workspace members.
///
/// Stores the original O(V + E) graph and propagates readiness immediately
/// through non-runnable intermediate members so a runnable member starts as
/// soon as its own runnable ancestors finish without expanding transitive
/// bridges into quadratic edge lists.
#[cfg(test)]
fn workspace_member_dag(
    ws_graph: &lpm_task::graph::WorkspaceGraph,
    member_task_plans: &[Option<Arc<WorkspaceMemberTaskPlan>>],
    runnable: &[bool],
    parallel: bool,
) -> RunnableWorkspaceDag {
    let all: HashSet<usize> = (0..ws_graph.members.len()).collect();
    workspace_member_dag_for_subset(ws_graph, member_task_plans, runnable, &all, parallel)
}

fn workspace_member_dag_for_subset(
    ws_graph: &lpm_task::graph::WorkspaceGraph,
    member_task_plans: &[Option<Arc<WorkspaceMemberTaskPlan>>],
    runnable: &[bool],
    selected: &HashSet<usize>,
    parallel: bool,
) -> RunnableWorkspaceDag {
    if !parallel {
        let subset_edges: Vec<Vec<usize>> = ws_graph
            .edges
            .iter()
            .enumerate()
            .map(|(idx, deps)| {
                if selected.contains(&idx) {
                    deps.iter()
                        .copied()
                        .filter(|dep| selected.contains(dep))
                        .collect()
                } else {
                    Vec::new()
                }
            })
            .collect();
        return RunnableWorkspaceDag::from_edges(&subset_edges, runnable);
    }
    let edges: Vec<Vec<usize>> = member_task_plans
        .iter()
        .map(|plan| {
            let Some(plan) = plan.as_ref() else {
                return Vec::new();
            };
            let mut deps: Vec<usize> = plan
                .direct_workspace_task_dependencies
                .values()
                .flatten()
                .map(|dep| dep.member_idx)
                .filter(|dep| selected.contains(dep))
                .collect();
            deps.sort_unstable();
            deps.dedup();
            deps
        })
        .collect();
    RunnableWorkspaceDag::from_edges(&edges, runnable)
}

struct RunnableWorkspaceDag {
    runnable: Vec<bool>,
    remaining_deps: Vec<usize>,
    dependents: Vec<Vec<usize>>,
}

impl RunnableWorkspaceDag {
    fn from_edges(edges: &[Vec<usize>], runnable: &[bool]) -> Self {
        let count = edges.len();
        let mut remaining_deps = vec![0usize; count];
        let mut dependents = vec![Vec::new(); count];
        let mut seen_epoch = vec![0u32; count];
        let mut epoch = 0u32;
        for (member_idx, deps) in edges.iter().enumerate() {
            epoch = epoch.wrapping_add(1);
            if epoch == 0 {
                seen_epoch.fill(0);
                epoch = 1;
            }
            for &dep_idx in deps {
                if dep_idx < count && seen_epoch[dep_idx] != epoch {
                    seen_epoch[dep_idx] = epoch;
                    remaining_deps[member_idx] += 1;
                    dependents[dep_idx].push(member_idx);
                }
            }
        }
        Self {
            runnable: runnable.to_vec(),
            remaining_deps,
            dependents,
        }
    }

    fn release_node(
        &self,
        idx: usize,
        remaining: &mut [usize],
        ready_runnable: &mut std::collections::BTreeSet<usize>,
    ) {
        let mut zero_work_queue = vec![idx];
        while let Some(completed_idx) = zero_work_queue.pop() {
            for &dep_idx in &self.dependents[completed_idx] {
                remaining[dep_idx] -= 1;
                if remaining[dep_idx] == 0 {
                    if self.runnable[dep_idx] {
                        ready_runnable.insert(dep_idx);
                    } else {
                        zero_work_queue.push(dep_idx);
                    }
                }
            }
        }
    }

    fn initial_ready(&self, remaining: &mut [usize]) -> std::collections::BTreeSet<usize> {
        let mut ready_runnable = std::collections::BTreeSet::new();
        let mut zero_work_roots = Vec::new();
        for (idx, &is_runnable) in self.runnable.iter().enumerate() {
            if remaining[idx] == 0 {
                if is_runnable {
                    ready_runnable.insert(idx);
                } else {
                    zero_work_roots.push(idx);
                }
            }
        }
        for root in zero_work_roots {
            self.release_node(root, remaining, &mut ready_runnable);
        }
        ready_runnable
    }

    fn is_linear_chain(&self) -> bool {
        let mut remaining = self.remaining_deps.clone();
        let mut ready = self.initial_ready(&mut remaining);
        while let Some(idx) = ready.pop_first() {
            if !ready.is_empty() {
                return false;
            }
            self.release_node(idx, &mut remaining, &mut ready);
        }
        true
    }

    #[cfg(test)]
    fn execute_parallel<S, T, F, Prep, Done>(
        &self,
        workspace_concurrency: usize,
        continue_on_error: bool,
        members: &[lpm_task::graph::GraphNode],
        state: &mut S,
        prepare: Prep,
        on_complete: Done,
    ) -> Result<(), LpmError>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, LpmError> + Send + 'static,
        Prep: FnMut(usize, bool, &S) -> Result<F, LpmError>,
        Done: FnMut(usize, T, &mut S) -> bool,
    {
        self.execute_parallel_with_stop(
            workspace_concurrency,
            continue_on_error,
            None,
            members,
            state,
            prepare,
            on_complete,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_parallel_with_stop<S, T, F, Prep, Done>(
        &self,
        workspace_concurrency: usize,
        continue_on_error: bool,
        stop: Option<&lpm_runner::execution::ExecutionSignals>,
        members: &[lpm_task::graph::GraphNode],
        state: &mut S,
        mut prepare: Prep,
        mut on_complete: Done,
    ) -> Result<(), LpmError>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, LpmError> + Send + 'static,
        Prep: FnMut(usize, bool, &S) -> Result<F, LpmError>,
        Done: FnMut(usize, T, &mut S) -> bool,
    {
        let concurrency = workspace_concurrency.max(1);
        let mut remaining = self.remaining_deps.clone();
        let mut ready = self.initial_ready(&mut remaining);
        // Hard errors (env denial, worker error, panic) stop unstarted members
        // even under --no-bail while waiting for already-started members to finish.
        let stop_requested = Arc::new(AtomicBool::new(false));
        let mut failed = false;
        let mut first_error: Option<LpmError> = None;

        std::thread::scope(|scope| {
            let (tx, rx) =
                std::sync::mpsc::channel::<(usize, std::thread::Result<Result<T, LpmError>>)>();
            let mut handles: HashMap<usize, std::thread::ScopedJoinHandle<'_, ()>> = HashMap::new();

            loop {
                while !stop_requested.load(Ordering::Acquire)
                    && !stop.is_some_and(lpm_runner::execution::ExecutionSignals::is_stopped)
                    && (continue_on_error || !failed)
                    && handles.len() < concurrency
                    && let Some(idx) = ready.pop_first()
                {
                    let isolated = handles.is_empty() && ready.is_empty();
                    let job = match prepare(idx, isolated, state) {
                        Ok(job) => job,
                        Err(error) => {
                            stop_requested.store(true, Ordering::Release);
                            first_error.get_or_insert(error);
                            break;
                        }
                    };
                    let tx = tx.clone();
                    let worker_stop = Arc::clone(&stop_requested);
                    let handle = scope.spawn(move || {
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
                        if !matches!(&result, Ok(Ok(_))) {
                            worker_stop.store(true, Ordering::Release);
                        }
                        let _ = tx.send((idx, result));
                    });
                    handles.insert(idx, handle);
                }

                if handles.is_empty() {
                    break;
                }

                let Ok(first_completion) = rx.recv() else {
                    break;
                };
                // Drain every already-queued completion before refilling slots
                // so a queued hard error stops pending dependents even when a
                // success message was queued just ahead of it.
                let mut completions = vec![first_completion];
                while let Ok(next) = rx.try_recv() {
                    completions.push(next);
                }

                for (idx, worker_result) in completions {
                    if let Some(handle) = handles.remove(&idx) {
                        let _ = handle.join();
                    }
                    match worker_result {
                        Ok(Ok(value)) => {
                            let succeeded = on_complete(idx, value, state);
                            if !succeeded {
                                failed = true;
                            }
                            if !stop_requested.load(Ordering::Acquire)
                                && (continue_on_error || !failed)
                            {
                                self.release_node(idx, &mut remaining, &mut ready);
                            }
                        }
                        Ok(Err(error)) => {
                            stop_requested.store(true, Ordering::Release);
                            first_error.get_or_insert(error);
                        }
                        Err(_) => {
                            stop_requested.store(true, Ordering::Release);
                            first_error.get_or_insert_with(|| {
                                LpmError::Task(format!(
                                    "workspace task thread panicked for '{}'",
                                    members[idx].name
                                ))
                            });
                        }
                    }
                }
            }
        });

        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_members(names: &[&str]) -> Vec<lpm_task::graph::GraphNode> {
        names
            .iter()
            .map(|name| lpm_task::graph::GraphNode {
                name: (*name).to_string(),
                path: std::path::PathBuf::from(name),
            })
            .collect()
    }

    #[test]
    fn dag_scheduler_starts_dependent_before_unrelated_slow_peer_finishes() {
        // Graph: 0 (fast-lib), 1 (slow-lib), 2 (app -> depends on 0 only).
        let edges = vec![vec![], vec![], vec![0]];
        let runnable = vec![true, true, true];
        let dag = RunnableWorkspaceDag::from_edges(&edges, &runnable);
        assert!(!dag.is_linear_chain());

        let members = test_members(&["fast-lib", "slow-lib", "app"]);
        let (slow_started_tx, slow_started_rx) = std::sync::mpsc::channel();
        let slow_started_rx = Arc::new(std::sync::Mutex::new(slow_started_rx));
        let (app_done_tx, app_done_rx) = std::sync::mpsc::channel();
        let app_done_rx = Arc::new(std::sync::Mutex::new(app_done_rx));
        let finished = Arc::new(std::sync::Mutex::new(Vec::new()));
        let peak = Arc::new(AtomicUsize::new(0));
        let running = Arc::new(AtomicUsize::new(0));

        dag.execute_parallel(
            2,
            false,
            &members,
            &mut (),
            |idx, isolated, ()| {
                assert!(!isolated || idx == 2);
                let slow_started_tx = slow_started_tx.clone();
                let slow_started_rx = Arc::clone(&slow_started_rx);
                let app_done_tx = app_done_tx.clone();
                let app_done_rx = Arc::clone(&app_done_rx);
                let finished = Arc::clone(&finished);
                let peak = Arc::clone(&peak);
                let running = Arc::clone(&running);
                Ok(move || {
                    let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    if idx == 1 {
                        slow_started_tx.send(()).unwrap();
                        app_done_rx
                            .lock()
                            .unwrap()
                            .recv_timeout(std::time::Duration::from_secs(10))
                            .expect("app must complete while slow-lib is still running");
                    } else if idx == 0 {
                        slow_started_rx
                            .lock()
                            .unwrap()
                            .recv_timeout(std::time::Duration::from_secs(10))
                            .expect("slow-lib must start concurrently with fast-lib");
                    }
                    finished.lock().unwrap().push(idx);
                    running.fetch_sub(1, Ordering::SeqCst);
                    if idx == 2 {
                        app_done_tx.send(()).unwrap();
                    }
                    Ok(idx)
                })
            },
            |_idx, _val, ()| true,
        )
        .unwrap();

        assert_eq!(peak.load(Ordering::SeqCst), 2);
        assert_eq!(*finished.lock().unwrap(), vec![0, 2, 1]);
    }

    #[test]
    fn dag_scheduler_preserves_transitive_order_through_non_runnable_member() {
        // Graph: 0 (runnable) <- 1 (non-runnable) <- 2 (runnable)
        let edges = vec![vec![], vec![0], vec![1]];
        let runnable = vec![true, false, true];
        let dag = RunnableWorkspaceDag::from_edges(&edges, &runnable);
        assert!(dag.is_linear_chain());
        let members = test_members(&["lib", "skip", "app"]);
        let order = Arc::new(std::sync::Mutex::new(Vec::new()));
        dag.execute_parallel(
            2,
            false,
            &members,
            &mut (),
            |idx, isolated, ()| {
                assert!(isolated, "linear chain member {idx} must be isolated");
                let order = Arc::clone(&order);
                Ok(move || {
                    order.lock().unwrap().push(idx);
                    Ok(idx)
                })
            },
            |_idx, _val, ()| true,
        )
        .unwrap();
        assert_eq!(*order.lock().unwrap(), vec![0, 2]);
    }

    #[test]
    fn dag_scheduler_keeps_linear_edge_storage_for_shared_non_runnable_bridge() {
        // 100 producers -> 1 non-runnable bridge -> 100 consumers (200 edges, not 10,000).
        let producers = 100usize;
        let bridge = producers;
        let consumers = 100usize;
        let total = producers + 1 + consumers;
        let mut edges = vec![Vec::new(); total];
        edges[bridge] = (0..producers).collect();
        for edge in &mut edges[(bridge + 1)..total] {
            *edge = vec![bridge];
        }
        let mut runnable = vec![true; total];
        runnable[bridge] = false;

        let dag = RunnableWorkspaceDag::from_edges(&edges, &runnable);
        let stored_edges: usize = dag.dependents.iter().map(Vec::len).sum();
        assert_eq!(stored_edges, producers + consumers);
    }

    #[test]
    fn dag_scheduler_marks_fan_in_final_member_as_isolated() {
        // 0 (a), 1 (b), 2 (app depends on 0 and 1).
        let edges = vec![vec![], vec![], vec![0, 1]];
        let runnable = vec![true, true, true];
        let dag = RunnableWorkspaceDag::from_edges(&edges, &runnable);
        let members = test_members(&["a", "b", "app"]);
        let isolated_seen = Arc::new(std::sync::Mutex::new(HashMap::new()));

        dag.execute_parallel(
            2,
            false,
            &members,
            &mut (),
            |idx, isolated, ()| {
                isolated_seen.lock().unwrap().insert(idx, isolated);
                Ok(move || Ok(idx))
            },
            |_idx, _val, ()| true,
        )
        .unwrap();

        let map = isolated_seen.lock().unwrap();
        assert_eq!(map.get(&0), Some(&false));
        assert_eq!(map.get(&2), Some(&true));
    }

    #[test]
    fn dag_scheduler_stops_pending_dependents_on_queued_hard_error_even_with_no_bail() {
        // 0 (succeeds), 1 (hard Err), 2 (depends on 0).
        let edges = vec![vec![], vec![], vec![0]];
        let runnable = vec![true, true, true];
        let dag = RunnableWorkspaceDag::from_edges(&edges, &runnable);
        let members = test_members(&["ok", "fatal", "dep"]);
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let started = Arc::new(std::sync::Mutex::new(Vec::new()));

        let err = dag
            .execute_parallel(
                2,
                true, // --no-bail
                &members,
                &mut (),
                |idx, _isolated, ()| {
                    started.lock().unwrap().push(idx);
                    let barrier = Arc::clone(&barrier);
                    Ok(move || {
                        if idx == 0 {
                            barrier.wait();
                            std::thread::sleep(std::time::Duration::from_millis(20));
                            Ok(idx)
                        } else if idx == 1 {
                            barrier.wait();
                            Err(LpmError::Task("fatal env error".into()))
                        } else {
                            Ok(idx)
                        }
                    })
                },
                |_idx, _val, ()| true,
            )
            .unwrap_err();

        assert!(err.to_string().contains("fatal env error"));
        assert!(!started.lock().unwrap().contains(&2));
    }

    #[test]
    fn dag_scheduler_starts_ready_members_in_workspace_order_with_concurrency_one() {
        let edges = vec![vec![], vec![], vec![], vec![]];
        let runnable = vec![true, true, true, true];
        let dag = RunnableWorkspaceDag::from_edges(&edges, &runnable);
        let members = test_members(&["a", "b", "c", "d"]);
        let started = Arc::new(std::sync::Mutex::new(Vec::new()));

        dag.execute_parallel(
            1,
            false,
            &members,
            &mut (),
            |idx, _isolated, ()| {
                let started = Arc::clone(&started);
                Ok(move || {
                    started.lock().unwrap().push(idx);
                    Ok(idx)
                })
            },
            |_idx, _val, ()| true,
        )
        .unwrap();

        assert_eq!(*started.lock().unwrap(), vec![0, 1, 2, 3]);
    }

    #[test]
    fn workspace_plan_retains_only_direct_upstream_task_references() {
        let upstream = WorkspaceTaskRef {
            member_idx: 2,
            task_name: "build".into(),
        };
        let direct = HashMap::from([("build".into(), HashSet::from([upstream.clone()]))]);

        let dependencies = sort_direct_workspace_task_dependencies(direct);

        assert_eq!(dependencies.get("build"), Some(&vec![upstream]));
        assert!(!dependencies.contains_key("deploy"));
    }

    #[test]
    fn interrupted_workspace_json_run_emits_summary_before_returning_signal_exit_code() {
        let mut emitted = None;
        let result = finalize_workspace_run(
            WorkspaceRunSummary {
                total: 3,
                succeeded: 1,
                failed: 0,
                has_failed: false,
                interrupted: true,
                elapsed: std::time::Duration::from_millis(42),
                failed_tasks: Vec::new(),
                injected_copies: super::super::sync_injected::RefreshReport::default(),
                untracked_outputs: Vec::new(),
                output_conflicts: Vec::new(),
                warnings: Vec::new(),
            },
            true,
            Err(LpmError::ExitCode(130)),
            |json| {
                emitted = Some(json.clone());
                Ok(())
            },
        );

        assert!(
            matches!(result, Err(LpmError::ExitCode(130))),
            "expected signal exit code 130, got {result:?}"
        );
        let json = emitted.expect("interrupted --json run must emit a JSON summary");
        assert_eq!(json["success"], false);
        assert_eq!(json["packages"], 3);
        assert_eq!(json["succeeded"], 1);
        assert_eq!(json["duration_ms"], 42);
    }

    #[test]
    fn parallel_workspace_dag_runs_dependent_members_concurrently_without_caret_task_dep() {
        let ws_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(ws_dir.path().join("packages/lib")).unwrap();
        std::fs::create_dir_all(ws_dir.path().join("packages/app")).unwrap();
        std::fs::write(
            ws_dir.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            ws_dir.path().join("packages/lib/package.json"),
            r#"{"name":"lib","version":"1.0.0","scripts":{"dev":"echo lib","build":"echo lib"}}"#,
        )
        .unwrap();
        std::fs::write(
            ws_dir.path().join("packages/app/package.json"),
            r#"{"name":"app","version":"1.0.0","dependencies":{"lib":"workspace:*"},"scripts":{"dev":"echo app","build":"echo app"}}"#,
        )
        .unwrap();

        let workspace = lpm_workspace::discover_workspace(ws_dir.path())
            .unwrap()
            .unwrap();
        let ws_graph = lpm_task::graph::WorkspaceGraph::from_workspace(&workspace);
        let target_set: HashSet<usize> = (0..ws_graph.members.len()).collect();
        let scripts_per_member: Vec<HashMap<String, String>> = workspace
            .members
            .iter()
            .map(|m| m.package.scripts.clone())
            .collect();

        let dev_plans = build_workspace_task_schedule(
            &workspace,
            None,
            &ws_graph,
            scripts_per_member.clone(),
            &target_set,
            &["dev".to_string()],
        )
        .unwrap();
        let runnable: Vec<bool> = dev_plans.iter().map(Option::is_some).collect();

        let serial_dag = workspace_member_dag(&ws_graph, &dev_plans, &runnable, false);
        assert!(
            serial_dag.is_linear_chain(),
            "without --parallel, app must still wait for lib"
        );

        let parallel_dag = workspace_member_dag(&ws_graph, &dev_plans, &runnable, true);
        assert!(
            !parallel_dag.is_linear_chain(),
            "with --parallel and no ^dev dependency, lib and app must start concurrently"
        );

        let root_build_cfg: lpm_runner::lpm_json::LpmJsonConfig =
            serde_json::from_str(r#"{"tasks":{"build":{"dependsOn":["^build"]}}}"#).unwrap();
        let build_plans = build_workspace_task_schedule(
            &workspace,
            Some(&root_build_cfg),
            &ws_graph,
            scripts_per_member,
            &target_set,
            &["build".to_string()],
        )
        .unwrap();
        let build_runnable: Vec<bool> = build_plans.iter().map(Option::is_some).collect();
        let parallel_build_dag =
            workspace_member_dag(&ws_graph, &build_plans, &build_runnable, true);
        assert!(
            parallel_build_dag.is_linear_chain(),
            "with --parallel and explicit ^build dependency, app must still wait for lib"
        );
    }

    #[test]
    fn workspace_failure_summary_counts_failed_and_unstarted_skipped_separately() {
        let fail_fast =
            format_workspace_failure_summary(5, 1, 1, std::time::Duration::from_millis(1200));
        assert_eq!(
            fail_fast,
            "5 packages, 1 succeeded, 1 failed, 3 skipped (1.2s)"
        );

        let all_ran =
            format_workspace_failure_summary(3, 1, 2, std::time::Duration::from_millis(500));
        assert_eq!(all_ran, "3 packages, 1 succeeded, 2 failed (0.5s)");
    }
}
