use super::{
    AllReadyCallback, EndpointChangedCallback, InitialReadinessOptions, InitialServiceReadiness,
    MAX_RESTART_ATTEMPTS, OrchestratorCommand, OrchestratorCommandController, OrchestratorEvent,
    OutputReaderOptions, RED, RESET, ServiceEndpointMap, ServicePortMap, ServiceProcess,
    ServiceStatus, YELLOW, invoke_all_ready_callback, send_status, service_ready_port,
    spawn_output_readers, terminate_service_tree, ui_readiness_timing, ui_service_note,
    ui_service_status, wait_for_initial_service_readiness,
};
use crate::dev_endpoint::DevEndpoint;
use crate::lpm_json::ServiceConfig;
use crate::service_graph;
use lpm_common::{LpmError, sanitize_terminal_inline};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum ServiceGoal {
    Running,
    StoppedByUser,
    Completed,
    Failed,
    BlockedByDependency,
}

#[derive(Debug, Clone, Eq, PartialEq)]
enum ServicePhase {
    Ready(Instant),
    Starting,
    RestartScheduled(Instant),
    WaitingForDependencies(String),
    Stopped,
}

#[derive(Debug, Clone)]
struct ServiceRuntimeState {
    goal: ServiceGoal,
    phase: ServicePhase,
    restart_attempts: u32,
    terminal_error: Option<String>,
}

struct EndpointPublication<'a> {
    initial_complete: bool,
    initial_endpoints: ServiceEndpointMap,
    /// When each service passed its readiness check, until the initial
    /// publication.
    ready_at: HashMap<String, std::time::SystemTime>,
    on_all_ready: Option<AllReadyCallback>,
    on_endpoint_changed: Option<&'a EndpointChangedCallback>,
}

impl EndpointPublication<'_> {
    fn service_ready(
        &mut self,
        states: &HashMap<String, ServiceRuntimeState>,
        name: &str,
        endpoint: Option<DevEndpoint>,
        ready_at: Instant,
    ) -> Result<(), LpmError> {
        if self.initial_complete {
            if let (Some(callback), Some(endpoint)) = (self.on_endpoint_changed, endpoint) {
                invoke_endpoint_changed_callback(
                    callback,
                    endpoint,
                    super::wall_time_of(ready_at),
                )?;
            }
            return Ok(());
        }

        if let Some(endpoint) = endpoint {
            self.initial_endpoints.insert(name.to_string(), endpoint);
        } else {
            self.initial_endpoints.remove(name);
        }
        self.ready_at
            .insert(name.to_string(), super::wall_time_of(ready_at));

        if states
            .values()
            .all(|state| state.goal != ServiceGoal::Running || state.is_ready())
        {
            self.initial_endpoints.retain(|service, _| {
                states
                    .get(service)
                    .is_some_and(ServiceRuntimeState::is_ready)
            });
            self.initial_complete = true;
            if let Some(callback) = self.on_all_ready.take() {
                invoke_all_ready_callback(
                    callback,
                    std::mem::take(&mut self.initial_endpoints),
                    std::mem::take(&mut self.ready_at),
                )?;
            } else {
                self.initial_endpoints.clear();
            }
        }

        Ok(())
    }
}

fn invoke_endpoint_changed_callback(
    callback: &EndpointChangedCallback,
    endpoint: DevEndpoint,
    ready_at: std::time::SystemTime,
) -> Result<(), LpmError> {
    std::thread::scope(
        |scope| match scope.spawn(move || callback(endpoint, ready_at)).join() {
            Ok(result) => result,
            Err(_) => Err(LpmError::Internal(
                "endpoint-changed callback panicked".to_string(),
            )),
        },
    )
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum RestartDecision {
    Scheduled { delay_secs: u64, attempt: u32 },
    Exhausted,
}

impl ServiceRuntimeState {
    fn initial(ready_at: Option<Instant>, spawned: bool, now: Instant) -> Self {
        Self {
            goal: ServiceGoal::Running,
            phase: if let Some(ready_at) = ready_at {
                ServicePhase::Ready(ready_at)
            } else if spawned {
                ServicePhase::Starting
            } else {
                ServicePhase::RestartScheduled(now)
            },
            restart_attempts: 0,
            terminal_error: None,
        }
    }

    fn is_ready(&self) -> bool {
        self.goal == ServiceGoal::Running && matches!(self.phase, ServicePhase::Ready(_))
    }

    fn has_pending_work(&self) -> bool {
        self.goal == ServiceGoal::Running
            && matches!(
                self.phase,
                ServicePhase::Starting
                    | ServicePhase::RestartScheduled(_)
                    | ServicePhase::WaitingForDependencies(_)
            )
    }
}

pub(super) struct RecoveryContext<'a> {
    pub(super) project_dir: &'a Path,
    pub(super) active_services: &'a HashMap<String, ServiceConfig>,
    pub(super) service_cwds: &'a HashMap<String, PathBuf>,
    pub(super) groups: &'a [Vec<String>],
    pub(super) service_runtime_hints: &'a HashMap<String, crate::bin_path::ManagedRuntimeHint>,
    pub(super) service_envs: &'a HashMap<String, crate::dotenv::ChildEnv>,
    pub(super) env_validator: Option<&'a lpm_env::EnvValidator<'a>>,
    pub(super) env_name: &'a str,
    pub(super) validate_env_schema: bool,
    pub(super) broker_trusted_env: &'a [(String, String)],
    pub(super) port_map: &'a ServicePortMap,
    pub(super) color_map: &'a HashMap<String, &'static str>,
    pub(super) service_names: &'a [String],
    pub(super) initial_ready: &'a HashMap<String, Instant>,
    pub(super) children: &'a Arc<Mutex<Vec<(String, ServiceProcess)>>>,
    pub(super) shutdown_state: &'a Arc<AtomicU8>,
    pub(super) event_tx: &'a Option<std::sync::mpsc::SyncSender<OrchestratorEvent>>,
    pub(super) command_controller: Option<&'a OrchestratorCommandController>,
    pub(super) initial_publication_complete: bool,
    pub(super) initial_endpoints: ServiceEndpointMap,
    pub(super) on_all_ready: Option<AllReadyCallback>,
    pub(super) on_endpoint_changed: Option<&'a EndpointChangedCallback>,
}

pub(super) fn supervise_services(mut context: RecoveryContext<'_>) -> Result<(), LpmError> {
    let mut publication = EndpointPublication {
        initial_complete: context.initial_publication_complete,
        initial_endpoints: std::mem::take(&mut context.initial_endpoints),
        ready_at: context
            .initial_ready
            .iter()
            .map(|(name, ready_at)| (name.clone(), super::wall_time_of(*ready_at)))
            .collect(),
        on_all_ready: context.on_all_ready.take(),
        on_endpoint_changed: context.on_endpoint_changed,
    };
    let spawned: HashSet<String> = context
        .children
        .lock()
        .iter()
        .map(|(name, _)| name.clone())
        .collect();
    let now = Instant::now();
    let mut states: HashMap<String, ServiceRuntimeState> = context
        .service_names
        .iter()
        .map(|name| {
            (
                name.clone(),
                ServiceRuntimeState::initial(
                    context.initial_ready.get(name).copied(),
                    spawned.contains(name),
                    now,
                ),
            )
        })
        .collect();

    let mut pending = PendingRestarts::default();
    loop {
        if context.shutdown_state.load(Ordering::Relaxed) > 0 {
            break;
        }

        // Exits taken out came before the shutdown, even if it began while
        // lpm collected them, so they're reported as the services' own.
        let exited = collect_exited_children(context.children, context.shutdown_state);
        for (name, status) in exited {
            handle_service_exit(&context, &mut states, &name, status);
        }
        if context.shutdown_state.load(Ordering::Relaxed) > 0 {
            break;
        }

        process_commands(&context, &mut states);
        pending.retain_current(|job| restart_job_is_current(&context, &states, job));
        let mut index = 0;
        while index < pending.jobs.len() {
            if pending.jobs[index]
                .readiness
                .as_ref()
                .is_some_and(|worker| worker.is_finished())
            {
                let job = pending.jobs.swap_remove(index);
                settle_restart_job(&context, &mut states, &mut publication, job)?;
            } else {
                index += 1;
            }
        }
        resume_waiting_services(&context, &mut states);
        process_due_restarts(&context, &mut states, &mut pending);
        resume_waiting_services(&context, &mut states);

        if states
            .values()
            .any(|state| state.goal == ServiceGoal::Failed)
        {
            break;
        }

        let has_children = !context.children.lock().is_empty();
        let has_pending_work = states.values().any(ServiceRuntimeState::has_pending_work);
        if !has_children && !has_pending_work && pending.jobs.is_empty() {
            break;
        }

        std::thread::sleep(Duration::from_millis(if pending.jobs.is_empty() {
            500
        } else {
            50
        }));
    }
    drop(pending);

    let mut failures: Vec<_> = states
        .iter()
        .filter(|(_, state)| state.goal == ServiceGoal::Failed)
        .map(|(name, state)| {
            format!(
                "{name}: {}",
                state.terminal_error.as_deref().unwrap_or("service failed")
            )
        })
        .collect();
    failures.sort_unstable();
    if failures.is_empty() {
        Ok(())
    } else {
        Err(LpmError::Script(format!(
            "lpm dev service failure: {}",
            failures.join("; ")
        )))
    }
}

/// Takes the services that exited out of `children`, ending what they left
/// running, with their statuses. A service whose exit lies behind the
/// shutdown stays, for the shutdown to stop with the rest.
pub(super) fn collect_exited_children(
    children: &Arc<Mutex<Vec<(String, ServiceProcess)>>>,
    shutdown_state: &AtomicU8,
) -> Vec<(String, ExitStatus)> {
    let exited: Vec<(String, u32)> = children
        .lock()
        .iter_mut()
        .filter_map(|(name, child)| {
            matches!(child.try_wait(), Ok(Some(_))).then(|| (name.clone(), child.id()))
        })
        .collect();
    exited
        .into_iter()
        .filter_map(
            |(name, pid)| match take_exited_service(children, shutdown_state, &name, pid) {
                ServiceExit::Taken(status) => Some((name, status)),
                ServiceExit::Running | ServiceExit::KeptForShutdown => None,
            },
        )
        .collect()
}

fn handle_service_exit(
    context: &RecoveryContext<'_>,
    states: &mut HashMap<String, ServiceRuntimeState>,
    name: &str,
    status: ExitStatus,
) {
    let color = context.color_map.get(name).copied().unwrap_or(RESET);
    if status.success() {
        ui_service_note(color, name, "exited");
        send_status(
            context.event_tx,
            context.service_names,
            name,
            ServiceStatus::Stopped,
        );
        if let Some(state) = states.get_mut(name) {
            state.goal = ServiceGoal::Completed;
            state.phase = ServicePhase::Stopped;
        }
        stop_dependents(context, states, name, false, "stopped");
        return;
    }

    let code = status.code().unwrap_or(-1);
    let should_restart = context
        .active_services
        .get(name)
        .is_some_and(|config| config.restart);
    let message = if should_restart {
        format!("crashed (exit {code}), restarting...")
    } else {
        format!("crashed (exit {code})")
    };
    ui_service_status(
        RESET,
        name,
        if should_restart { YELLOW } else { RED },
        if should_restart { "!" } else { "✗" },
        &message,
    );
    send_status(
        context.event_tx,
        context.service_names,
        name,
        ServiceStatus::Crashed(code),
    );
    if let Some(state) = states.get_mut(name) {
        state.terminal_error = Some(format!("exited with code {code}"));
    }

    if should_restart {
        schedule_after_failure(context, states, name);
        if states
            .get(name)
            .is_some_and(|state| state.goal == ServiceGoal::Running)
        {
            stop_dependents(context, states, name, true, "restarting");
        }
    } else {
        if let Some(state) = states.get_mut(name) {
            state.goal = ServiceGoal::Failed;
            state.phase = ServicePhase::Stopped;
            state.terminal_error = Some(format!("exited with code {code}"));
        }
        stop_dependents(context, states, name, false, "crashed");
    }
}

fn schedule_after_failure(
    context: &RecoveryContext<'_>,
    states: &mut HashMap<String, ServiceRuntimeState>,
    name: &str,
) {
    let now = Instant::now();
    let Some(decision) = states
        .get_mut(name)
        .map(|state| schedule_restart(state, now))
    else {
        return;
    };

    let RestartDecision::Scheduled {
        delay_secs,
        attempt,
    } = decision
    else {
        ui_service_status(
            context.color_map.get(name).copied().unwrap_or(RESET),
            name,
            RED,
            "✗",
            &format!(
                "exceeded max restart attempts ({MAX_RESTART_ATTEMPTS}), marking as permanently failed"
            ),
        );
        tracing::error!(
            "{name} exceeded max restart attempts ({MAX_RESTART_ATTEMPTS}), marking as permanently failed"
        );
        send_status(
            context.event_tx,
            context.service_names,
            name,
            ServiceStatus::Stopped,
        );
        stop_dependents(context, states, name, false, "permanently failed");
        return;
    };

    ui_service_status(
        context.color_map.get(name).copied().unwrap_or(RESET),
        name,
        YELLOW,
        "!",
        &format!("restarting in {delay_secs}s (attempt {attempt}/{MAX_RESTART_ATTEMPTS})..."),
    );
}

fn schedule_restart(state: &mut ServiceRuntimeState, now: Instant) -> RestartDecision {
    if matches!(state.phase, ServicePhase::Ready(since) if now.duration_since(since) > Duration::from_secs(60))
    {
        state.restart_attempts = 0;
    }
    state.restart_attempts += 1;

    if state.restart_attempts > MAX_RESTART_ATTEMPTS {
        state.goal = ServiceGoal::Failed;
        state.phase = ServicePhase::Stopped;
        return RestartDecision::Exhausted;
    }

    let delay_secs = std::cmp::min(1u64 << (state.restart_attempts - 1), 30);
    let attempt = state.restart_attempts;
    state.phase = ServicePhase::RestartScheduled(now + Duration::from_secs(delay_secs));
    RestartDecision::Scheduled {
        delay_secs,
        attempt,
    }
}

fn stop_dependents(
    context: &RecoveryContext<'_>,
    states: &mut HashMap<String, ServiceRuntimeState>,
    dependency: &str,
    recoverable: bool,
    reason: &str,
) {
    let dependents = service_graph::transitive_dependents(dependency, context.active_services);
    if dependents.is_empty() {
        return;
    }

    for group in context.groups.iter().rev() {
        for name in group {
            if !dependents.contains(name)
                || !states
                    .get(name)
                    .is_some_and(|state| state.goal == ServiceGoal::Running)
            {
                continue;
            }

            terminate_service(context.children, name);
            if let Some(state) = states.get_mut(name) {
                if recoverable {
                    state.phase = ServicePhase::WaitingForDependencies(dependency.to_string());
                } else {
                    state.goal = ServiceGoal::BlockedByDependency;
                    state.phase = ServicePhase::Stopped;
                }
            }

            if recoverable {
                ui_service_status(
                    RESET,
                    name,
                    YELLOW,
                    "!",
                    &format!("waiting for dependency {dependency}"),
                );
                send_status(
                    context.event_tx,
                    context.service_names,
                    name,
                    waiting_status(dependency),
                );
            } else {
                ui_service_status(
                    RESET,
                    name,
                    RED,
                    "✗",
                    &format!("stopped (dependency {dependency} {reason})"),
                );
                send_status(
                    context.event_tx,
                    context.service_names,
                    name,
                    ServiceStatus::Stopped,
                );
            }
        }
    }
}

fn terminate_service(children: &Arc<Mutex<Vec<(String, ServiceProcess)>>>, name: &str) {
    let child = {
        let mut locked = children.lock();
        locked
            .iter()
            .position(|(service_name, _)| service_name == name)
            .map(|position| locked.remove(position).1)
    };
    if let Some(mut child) = child {
        terminate_service_tree(&mut child);
    }
}

fn resume_waiting_services(
    context: &RecoveryContext<'_>,
    states: &mut HashMap<String, ServiceRuntimeState>,
) {
    let now = Instant::now();
    for group in context.groups {
        for name in group {
            if !states.get(name).is_some_and(|state| {
                state.goal == ServiceGoal::Running
                    && matches!(state.phase, ServicePhase::WaitingForDependencies(_))
            }) {
                continue;
            }

            if let Some(dependency) = first_unready_dependency(context, states, name) {
                let changed = states.get(name).is_some_and(|state| {
                    state.phase != ServicePhase::WaitingForDependencies(dependency.clone())
                });
                if changed {
                    if let Some(state) = states.get_mut(name) {
                        state.phase = ServicePhase::WaitingForDependencies(dependency.clone());
                    }
                    send_status(
                        context.event_tx,
                        context.service_names,
                        name,
                        waiting_status(&dependency),
                    );
                }
                continue;
            }

            if let Some(state) = states.get_mut(name) {
                state.phase = ServicePhase::RestartScheduled(now);
            }
            ui_service_status(
                context.color_map.get(name).copied().unwrap_or(RESET),
                name,
                YELLOW,
                "!",
                "dependencies recovered, restarting...",
            );
        }
    }
}

fn first_unready_dependency(
    context: &RecoveryContext<'_>,
    states: &HashMap<String, ServiceRuntimeState>,
    name: &str,
) -> Option<String> {
    context
        .active_services
        .get(name)
        .and_then(|config| first_unready_dependency_for(config, states))
}

fn first_unready_dependency_for(
    config: &ServiceConfig,
    states: &HashMap<String, ServiceRuntimeState>,
) -> Option<String> {
    config
        .depends_on
        .iter()
        .find(|dependency| {
            !states
                .get(*dependency)
                .is_some_and(ServiceRuntimeState::is_ready)
        })
        .cloned()
}

fn process_due_restarts(
    context: &RecoveryContext<'_>,
    states: &mut HashMap<String, ServiceRuntimeState>,
    pending: &mut PendingRestarts,
) {
    pending.retain_current(|job| restart_job_is_current(context, states, job));
    let now = Instant::now();
    let due: Vec<String> = context
        .groups
        .iter()
        .flatten()
        .filter(|name| {
            states.get(*name).is_some_and(|state| {
                state.goal == ServiceGoal::Running
                    && matches!(state.phase, ServicePhase::RestartScheduled(at) if now >= at)
            })
        })
        .cloned()
        .collect();

    pending.jobs.extend(start_restart_batch(
        due,
        states,
        restart_is_due,
        |states, name| {
            if context.shutdown_state.load(Ordering::Relaxed) > 0 {
                return None;
            }
            if let Some(dependency) = first_unready_dependency(context, states, name) {
                wait_for_dependency(context, states, name, dependency);
                return None;
            }
            start_restart_service(context, states, name)
        },
    ));
}

fn restart_is_due(states: &HashMap<String, ServiceRuntimeState>, name: &str) -> bool {
    states.get(name).is_some_and(|state| {
        state.goal == ServiceGoal::Running
            && matches!(state.phase, ServicePhase::RestartScheduled(at) if Instant::now() >= at)
    })
}

fn start_restart_batch<State, Job>(
    due: Vec<String>,
    state: &mut State,
    is_current: impl Fn(&State, &str) -> bool,
    mut start: impl FnMut(&mut State, &str) -> Option<Job>,
) -> Vec<Job> {
    let mut jobs = Vec::with_capacity(due.len());
    for name in due {
        if is_current(state, &name)
            && let Some(job) = start(state, &name)
        {
            jobs.push(job);
        }
    }
    jobs
}

fn wait_for_dependency(
    context: &RecoveryContext<'_>,
    states: &mut HashMap<String, ServiceRuntimeState>,
    name: &str,
    dependency: String,
) {
    if let Some(state) = states.get_mut(name) {
        state.phase = ServicePhase::WaitingForDependencies(dependency.clone());
    }
    ui_service_status(
        context.color_map.get(name).copied().unwrap_or(RESET),
        name,
        YELLOW,
        "!",
        &format!("waiting for dependency {dependency}"),
    );
    send_status(
        context.event_tx,
        context.service_names,
        name,
        waiting_status(&dependency),
    );
}

fn waiting_status(dependency: &str) -> ServiceStatus {
    ServiceStatus::WaitingForDep(sanitize_terminal_inline(dependency).into_owned())
}

struct RestartJob {
    name: String,
    child_pid: u32,
    cancel: Arc<AtomicBool>,
    readiness: Option<std::thread::JoinHandle<Result<InitialServiceReadiness, String>>>,
}

impl Drop for RestartJob {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        if let Some(worker) = self.readiness.take() {
            let _ = worker.join();
        }
    }
}

#[derive(Default)]
struct PendingRestarts {
    jobs: Vec<RestartJob>,
}

impl PendingRestarts {
    fn retain_current(&mut self, mut is_current: impl FnMut(&RestartJob) -> bool) {
        for job in &self.jobs {
            if !is_current(job) {
                job.cancel.store(true, Ordering::Release);
            }
        }
        self.jobs.retain(|job| !job.cancel.load(Ordering::Acquire));
    }
}

impl Drop for PendingRestarts {
    fn drop(&mut self) {
        for job in &self.jobs {
            job.cancel.store(true, Ordering::Release);
        }
    }
}

fn restart_job_is_current(
    context: &RecoveryContext<'_>,
    states: &HashMap<String, ServiceRuntimeState>,
    job: &RestartJob,
) -> bool {
    context.shutdown_state.load(Ordering::Relaxed) == 0
        && states.get(&job.name).is_some_and(|state| {
            state.goal == ServiceGoal::Running && state.phase == ServicePhase::Starting
        })
        && context
            .children
            .lock()
            .iter()
            .any(|(name, child)| name == &job.name && child.id() == job.child_pid)
}

/// Whether a service's exit lies behind the shutdown, which then stops it
/// with what it started, as it does the rest, rather than taking it for a
/// service that crashed or finished.
pub(super) fn exit_behind_shutdown(status: ExitStatus, shutdown_state: &AtomicU8) -> bool {
    crate::execution::exit_follows_stop(status, || shutdown_state.load(Ordering::Relaxed) > 0)
}

fn restart_child_stopped(
    children: &Arc<Mutex<Vec<(String, ServiceProcess)>>>,
    name: &str,
    pid: u32,
) -> bool {
    let mut children = children.lock();
    let Some((_, child)) = children
        .iter_mut()
        .find(|(service, child)| service == name && child.id() == pid)
    else {
        return true;
    };
    matches!(child.try_wait(), Ok(Some(_)))
}

fn restart_command_with_managed_port(
    command: &str,
    cwd: &Path,
    port: Option<u16>,
) -> Result<String, String> {
    let planner = port.map(|_| lpm_cert::framework::CommandPortPlanner::load(cwd));
    super::command_with_managed_port(command, planner.as_ref(), port)
}

fn revalidate_restart_cwd(project_dir: &Path, cached_cwd: &Path) -> Result<PathBuf, String> {
    super::revalidate_service_cwd(project_dir, cached_cwd)
}

fn start_restart_service(
    context: &RecoveryContext<'_>,
    states: &mut HashMap<String, ServiceRuntimeState>,
    name: &str,
) -> Option<RestartJob> {
    if !restart_is_due(states, name) {
        return None;
    }
    let config = context.active_services.get(name)?;
    if let Some(state) = states.get_mut(name) {
        state.phase = ServicePhase::Starting;
    }
    send_status(
        context.event_tx,
        context.service_names,
        name,
        ServiceStatus::Starting,
    );

    let cwd = match revalidate_restart_cwd(context.project_dir, context.service_cwds.get(name)?) {
        Ok(cwd) => cwd,
        Err(error) => {
            report_restart_failure(context, states, name, &error, false);
            return None;
        }
    };

    let mut env = context.service_envs.get(name)?.clone();

    let service_command = match restart_command_with_managed_port(
        &config.command,
        &cwd,
        context.port_map.get(name).copied(),
    ) {
        Ok(command) => command,
        Err(error) => {
            report_restart_failure(context, states, name, &error, false);
            return None;
        }
    };
    let service_runtime_hint = context
        .service_runtime_hints
        .get(name)
        .unwrap_or(&crate::bin_path::ManagedRuntimeHint::Unknown);
    let service_path = match super::service_path_for_cwd(&cwd, service_runtime_hint) {
        Ok(path) => path,
        Err(error) => {
            report_restart_failure(context, states, name, &error.to_string(), false);
            return None;
        }
    };
    if let Err(error) = crate::dotenv::validate_child_env_with_trusted(
        &mut env,
        context.env_validator,
        lpm_env::EvalContext {
            environment: context.env_name,
            stage: lpm_env::EnvStage::Development,
            service: Some(name),
        },
        &service_path.value,
        context.validate_env_schema,
        context.broker_trusted_env,
    ) {
        let error = sanitize_terminal_inline(&error.to_string()).into_owned();
        if let Some(state) = states.get_mut(name) {
            state.goal = ServiceGoal::Failed;
            state.phase = ServicePhase::Stopped;
            state.terminal_error = Some(error.clone());
        }
        ui_service_status(RESET, name, RED, "✗", &format!("restart failed - {error}"));
        send_status(
            context.event_tx,
            context.service_names,
            name,
            ServiceStatus::Stopped,
        );
        stop_dependents(
            context,
            states,
            name,
            false,
            "environment validation failed",
        );
        return None;
    }
    let assigned_port = context.port_map.get(name).copied();
    let mut command = match crate::shell::shell_process(&service_command) {
        Ok(command) => command,
        Err(error) => {
            report_restart_failure(context, states, name, &error.to_string(), false);
            return None;
        }
    };
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    crate::shell::strip_inherited_env_hooks(&mut command);
    command.env_remove(crate::dotenv::LPM_INJECTED_ENV_MANIFEST);
    crate::shell::strip_command_env_keys(&mut command, &env.removed_env_keys());
    command.envs(&*env.vars_for(context.project_dir, &cwd, &service_command));
    command.env(crate::passive_session::LPM_NO_SESSION_ENV, "1");

    let mut new_child = match super::spawn_service_command_with(
        &mut command,
        context.project_dir,
        &cwd,
        &service_path,
        || Ok(()),
    ) {
        Ok(child) => child,
        Err(error) => {
            report_restart_failure(context, states, name, &error.to_string(), false);
            return None;
        }
    };
    let child_pid = new_child.id();
    let child_stdout = new_child.stdout.take();
    let child_stderr = new_child.stderr.take();
    context.children.lock().push((name.to_string(), new_child));

    let service_index = context
        .service_names
        .iter()
        .position(|service_name| service_name == name)
        .unwrap_or(0);
    let (endpoint_tx, endpoint_rx) =
        std::sync::mpsc::sync_channel(super::MAX_PENDING_ENDPOINT_CANDIDATES);
    let endpoint_candidates = super::EndpointCandidateSink::new(endpoint_tx);
    spawn_output_readers(
        child_stdout,
        child_stderr,
        OutputReaderOptions {
            name,
            color: context.color_map.get(name).copied().unwrap_or(RESET),
            service_index,
            event_tx: context.event_tx,
            endpoint_candidates: Some(endpoint_candidates.clone()),
        },
    );

    let ready_url = super::service_ready_url(config, assigned_port);
    let ready_port = service_ready_port(config, assigned_port);
    let timeout_secs = config.ready_timeout;
    let readiness_requires_running_process =
        assigned_port.is_some() || ready_url.is_some() || ready_port.is_some();
    let readiness_children = Arc::clone(context.children);
    let readiness_shutdown = Arc::clone(context.shutdown_state);
    let readiness_controller = context.command_controller.cloned();
    let readiness_name = name.to_string();
    let job_name = readiness_name.clone();
    let cancel = Arc::new(AtomicBool::new(false));
    let readiness_cancel = Arc::clone(&cancel);
    let readiness = std::thread::spawn(move || {
        let result = wait_for_initial_service_readiness(
            InitialReadinessOptions {
                service_dir: &cwd,
                root_pid: child_pid,
                assigned_port,
                candidates: &endpoint_rx,
                ready_url,
                ready_port,
                timeout_secs,
            },
            || {
                readiness_cancel.load(Ordering::Acquire)
                    || readiness_shutdown.load(Ordering::Relaxed) > 0
                    || readiness_controller
                        .as_ref()
                        .is_some_and(|controller| controller.has_pending_service(service_index))
                    || (readiness_requires_running_process
                        && restart_child_stopped(&readiness_children, &readiness_name, child_pid))
            },
        );
        endpoint_candidates.deactivate();
        result
    });

    Some(RestartJob {
        name: job_name,
        child_pid,
        cancel,
        readiness: Some(readiness),
    })
}

fn settle_restart_job(
    context: &RecoveryContext<'_>,
    states: &mut HashMap<String, ServiceRuntimeState>,
    publication: &mut EndpointPublication<'_>,
    mut job: RestartJob,
) -> Result<(), LpmError> {
    process_commands(context, states);
    if !restart_job_is_current(context, states, &job) {
        return Ok(());
    }
    let worker = job
        .readiness
        .take()
        .ok_or_else(|| LpmError::Internal("restart readiness worker is unavailable".into()))?;
    let readiness = worker.join().map_err(|_| {
        LpmError::Internal(format!(
            "service `{}` readiness worker panicked during restart",
            job.name
        ))
    })?;
    process_commands(context, states);
    if !restart_job_is_current(context, states, &job) {
        return Ok(());
    }
    let name = std::mem::take(&mut job.name);
    match take_exited_service(
        context.children,
        context.shutdown_state,
        &name,
        job.child_pid,
    ) {
        ServiceExit::Taken(status) => {
            handle_service_exit(context, states, &name, status);
            return Ok(());
        }
        ServiceExit::KeptForShutdown => return Ok(()),
        ServiceExit::Running => {}
    }

    match readiness {
        Ok(mut readiness) => {
            if context.shutdown_state.load(Ordering::Relaxed) > 0
                || !states.get(&name).is_some_and(|state| {
                    state.goal == ServiceGoal::Running && state.phase == ServicePhase::Starting
                })
            {
                return Ok(());
            }
            if let Some(endpoint) = &mut readiness.endpoint {
                endpoint.service = Some(name.clone());
            }
            if let Some(state) = states.get_mut(&name) {
                state.goal = ServiceGoal::Running;
                state.phase = ServicePhase::Ready(readiness.ready_at);
                state.terminal_error = None;
            }
            let timing = ui_readiness_timing(readiness.duration);
            ui_service_status(
                context.color_map.get(&name).copied().unwrap_or(RESET),
                &name,
                super::GREEN,
                "✓",
                &format!("restarted{timing}"),
            );
            send_status(
                context.event_tx,
                context.service_names,
                &name,
                ServiceStatus::Ready,
            );
            publication.service_ready(states, &name, readiness.endpoint, readiness.ready_at)?;
        }
        Err(error) => {
            if context.shutdown_state.load(Ordering::Relaxed) > 0
                || !states.get(&name).is_some_and(|state| {
                    state.goal == ServiceGoal::Running && state.phase == ServicePhase::Starting
                })
            {
                return Ok(());
            }
            terminate_service(context.children, &name);
            report_restart_failure(context, states, &name, &error, true);
        }
    }

    Ok(())
}

/// What became of a service that may have exited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceExit {
    /// It still runs, or `children` no longer holds it.
    Running,
    /// It exited, and was taken out of `children`, with what it left running
    /// ended.
    Taken(ExitStatus),
    /// Its exit lies behind the shutdown, which stops it with what it left.
    KeptForShutdown,
}

/// Takes the service `name`, started as `pid`, out of `children` if it has
/// exited, unless its exit lies behind the shutdown, ending what it left
/// running.
fn take_exited_service(
    children: &Arc<Mutex<Vec<(String, ServiceProcess)>>>,
    shutdown_state: &AtomicU8,
    name: &str,
    pid: u32,
) -> ServiceExit {
    let is_it = |(service_name, child): &(String, ServiceProcess)| {
        service_name == name && child.id() == pid
    };
    let status = children
        .lock()
        .iter_mut()
        .find(|service| is_it(service))
        .and_then(|(_, child)| child.try_wait().ok().flatten());
    let Some(status) = status else {
        return ServiceExit::Running;
    };
    // Unlocked: this may wait for lpm's console handler, whose second press
    // takes the lock to force-kill.
    if exit_behind_shutdown(status, shutdown_state) {
        return ServiceExit::KeptForShutdown;
    }
    let child = {
        let mut locked = children.lock();
        let Some(position) = locked.iter().position(is_it) else {
            return ServiceExit::Running;
        };
        locked.remove(position).1
    };
    // Unlocked as well: ending a Job waits for its processes to be gone.
    super::cleanup_exited_service_tree(&child);
    ServiceExit::Taken(status)
}

fn report_restart_failure(
    context: &RecoveryContext<'_>,
    states: &mut HashMap<String, ServiceRuntimeState>,
    name: &str,
    error: &str,
    readiness_failure: bool,
) {
    let (first_line, detail_lines) = super::format_multiline_service_error(error);
    let display_error = if detail_lines.is_empty() {
        first_line.clone()
    } else {
        format!("{first_line}\n{}", detail_lines.join("\n"))
    };
    if let Some(state) = states.get_mut(name) {
        state.terminal_error = Some(display_error);
    }
    ui_service_status(
        RESET,
        name,
        YELLOW,
        "!",
        &format!("restart failed - {first_line}"),
    );
    super::ui_service_error_details(&detail_lines);
    if readiness_failure {
        send_status(
            context.event_tx,
            context.service_names,
            name,
            ServiceStatus::ReadinessFailed(first_line),
        );
    }
    schedule_after_failure(context, states, name);
}

fn process_commands(
    context: &RecoveryContext<'_>,
    states: &mut HashMap<String, ServiceRuntimeState>,
) {
    let Some(command_controller) = context.command_controller else {
        return;
    };
    for command in command_controller.drain() {
        match command {
            OrchestratorCommand::StopAll => {
                context.shutdown_state.store(1, Ordering::Relaxed);
                break;
            }
            OrchestratorCommand::StopService(index) => {
                if let Some(name) = context.service_names.get(index) {
                    stop_dependents(context, states, name, true, "stopped by user");
                    terminate_service(context.children, name);
                    if let Some(state) = states.get_mut(name) {
                        state.goal = ServiceGoal::StoppedByUser;
                        state.phase = ServicePhase::Stopped;
                    }
                    ui_service_status(RESET, name, YELLOW, "!", "stopped by user");
                    send_status(
                        context.event_tx,
                        context.service_names,
                        name,
                        ServiceStatus::Stopped,
                    );
                }
            }
            OrchestratorCommand::RestartService(index) => {
                if let Some(name) = context.service_names.get(index) {
                    reactivate_blocked_dependents(context, states, name);
                    stop_dependents(context, states, name, true, "restarting");
                    terminate_service(context.children, name);
                    let dependency = first_unready_dependency(context, states, name);
                    if let Some(state) = states.get_mut(name) {
                        state.goal = ServiceGoal::Running;
                        state.restart_attempts = 0;
                        state.terminal_error = None;
                        state.phase = ServicePhase::Stopped;
                    }
                    if let Some(dependency) = dependency {
                        wait_for_dependency(context, states, name, dependency);
                    } else if let Some(state) = states.get_mut(name) {
                        state.phase = ServicePhase::RestartScheduled(Instant::now());
                    }
                }
            }
        }
    }
}

fn reactivate_blocked_dependents(
    context: &RecoveryContext<'_>,
    states: &mut HashMap<String, ServiceRuntimeState>,
    dependency: &str,
) {
    let dependents = service_graph::transitive_dependents(dependency, context.active_services);
    for name in dependents {
        let Some(state) = states.get_mut(&name) else {
            continue;
        };
        if state.goal == ServiceGoal::BlockedByDependency {
            state.goal = ServiceGoal::Running;
            state.phase = ServicePhase::WaitingForDependencies(dependency.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restarted_endpoint_callback_runs_outside_the_orchestrator_thread() {
        let orchestrator_thread = std::thread::current().id();
        let callback: EndpointChangedCallback = Box::new(move |_, _| {
            assert_ne!(std::thread::current().id(), orchestrator_thread);
            Ok(())
        });
        let mut publication = EndpointPublication {
            initial_complete: true,
            initial_endpoints: ServiceEndpointMap::new(),
            ready_at: HashMap::new(),
            on_all_ready: None,
            on_endpoint_changed: Some(&callback),
        };
        let endpoint = DevEndpoint {
            target: lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, 3000),
            owner_pid: None,
            owner_identity: None,
            service: Some("web".to_string()),
        };

        publication
            .service_ready(&HashMap::new(), "web", Some(endpoint), Instant::now())
            .unwrap();
    }

    #[test]
    fn a_restarted_endpoint_reports_when_it_became_ready_not_when_it_was_published() {
        let reported = std::sync::Arc::new(std::sync::Mutex::new(None));
        let callback: EndpointChangedCallback = {
            let reported = std::sync::Arc::clone(&reported);
            Box::new(move |_, ready_at| {
                *reported.lock().unwrap() = Some(ready_at);
                Ok(())
            })
        };
        let mut publication = EndpointPublication {
            initial_complete: true,
            initial_endpoints: ServiceEndpointMap::new(),
            ready_at: HashMap::new(),
            on_all_ready: None,
            on_endpoint_changed: Some(&callback),
        };
        let endpoint = DevEndpoint {
            target: lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, 3000),
            owner_pid: None,
            owner_identity: None,
            service: Some("web".to_string()),
        };
        // Ready a while before a sibling's publication let this one run.
        let ready = Instant::now() - std::time::Duration::from_secs(5);

        publication
            .service_ready(&HashMap::new(), "web", Some(endpoint), ready)
            .unwrap();

        let reported = reported.lock().unwrap().expect("the callback did not run");
        let age = std::time::SystemTime::now()
            .duration_since(reported)
            .unwrap();
        assert!(
            age >= std::time::Duration::from_secs(4),
            "the endpoint reported its publication time, {age:?} ago"
        );
    }

    #[test]
    fn restarted_endpoint_callback_panic_is_reported_as_an_error() {
        let callback: EndpointChangedCallback =
            Box::new(|_, _| panic!("injected endpoint callback panic"));
        let mut publication = EndpointPublication {
            initial_complete: true,
            initial_endpoints: ServiceEndpointMap::new(),
            ready_at: HashMap::new(),
            on_all_ready: None,
            on_endpoint_changed: Some(&callback),
        };
        let endpoint = DevEndpoint {
            target: lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, 3000),
            owner_pid: None,
            owner_identity: None,
            service: Some("web".to_string()),
        };

        let error = publication
            .service_ready(&HashMap::new(), "web", Some(endpoint), Instant::now())
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("endpoint-changed callback panicked")
        );
    }

    #[test]
    fn pending_restart_cleanup_cancels_every_worker_before_joining() {
        let flags: Vec<_> = (0..2).map(|_| Arc::new(AtomicBool::new(false))).collect();
        let (tx, rx) = std::sync::mpsc::channel();
        let jobs = flags
            .iter()
            .map(|cancel| {
                let flags = flags.clone();
                let tx = tx.clone();
                RestartJob {
                    name: "fixture".into(),
                    child_pid: 0,
                    cancel: Arc::clone(cancel),
                    readiness: Some(std::thread::spawn(move || {
                        let deadline = Instant::now() + Duration::from_secs(2);
                        while !flags.iter().all(|flag| flag.load(Ordering::Acquire))
                            && Instant::now() < deadline
                        {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        tx.send(flags.iter().all(|flag| flag.load(Ordering::Acquire)))
                            .unwrap();
                        Err("cancelled".into())
                    })),
                }
            })
            .collect();
        drop(PendingRestarts { jobs });
        assert!(rx.recv().unwrap());
        assert!(rx.recv().unwrap());
    }

    #[test]
    fn obsolete_restart_cleanup_cancels_every_worker_before_joining() {
        let flags: Vec<_> = (0..2).map(|_| Arc::new(AtomicBool::new(false))).collect();
        let (tx, rx) = std::sync::mpsc::channel();
        let jobs = flags
            .iter()
            .map(|cancel| {
                let flags = flags.clone();
                let tx = tx.clone();
                RestartJob {
                    name: "fixture".into(),
                    child_pid: 0,
                    cancel: Arc::clone(cancel),
                    readiness: Some(std::thread::spawn(move || {
                        let deadline = Instant::now() + Duration::from_secs(2);
                        while !flags.iter().all(|flag| flag.load(Ordering::Acquire))
                            && Instant::now() < deadline
                        {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        tx.send(flags.iter().all(|flag| flag.load(Ordering::Acquire)))
                            .unwrap();
                        Err("cancelled".into())
                    })),
                }
            })
            .collect();
        let mut pending = PendingRestarts { jobs };
        pending.retain_current(|_| false);
        assert!(rx.recv().unwrap());
        assert!(rx.recv().unwrap());
    }

    /// A service that crashed before the shutdown began is reported as
    /// crashed, even when the shutdown begins while lpm takes the services
    /// that exited; one whose exit lies behind it is left to it.
    #[test]
    fn an_exit_before_the_shutdown_is_reported_when_the_shutdown_begins_while_lpm_collects() {
        let project = tempfile::tempdir().unwrap();
        let exited_with = |code: u8| {
            let mut command = if cfg!(windows) {
                let mut command = std::process::Command::new("cmd");
                command.args(["/d", "/c", &format!("exit {code}")]);
                command
            } else {
                let mut command = std::process::Command::new("sh");
                command.args(["-c", &format!("exit {code}")]);
                command
            };
            let mut child = command.spawn().unwrap();
            child.wait().unwrap();
            ServiceProcess::from(child)
        };
        let children = Arc::new(Mutex::new(vec![
            ("crashed".into(), exited_with(7)),
            ("stopping".into(), exited_with(1)),
        ]));
        let services = HashMap::from([
            ("crashed".into(), ServiceConfig::default()),
            ("stopping".into(), ServiceConfig::default()),
        ]);
        let service_names: Vec<String> = vec!["crashed".into(), "stopping".into()];
        let groups = vec![service_names.clone()];
        let initial_ready = HashMap::from([
            ("crashed".to_string(), Instant::now()),
            ("stopping".to_string(), Instant::now()),
        ]);
        let shutdown_state = Arc::new(AtomicU8::new(0));
        let (tx, rx) = std::sync::mpsc::sync_channel(16);
        let context = RecoveryContext {
            project_dir: project.path(),
            active_services: &services,
            service_cwds: &HashMap::new(),
            groups: &groups,
            service_runtime_hints: &HashMap::new(),
            service_envs: &HashMap::new(),
            env_validator: None,
            env_name: "default",
            validate_env_schema: false,
            broker_trusted_env: &[],
            port_map: &ServicePortMap::new(),
            color_map: &HashMap::new(),
            service_names: &service_names,
            initial_ready: &initial_ready,
            children: &children,
            shutdown_state: &shutdown_state,
            event_tx: &Some(tx),
            command_controller: None,
            initial_publication_complete: true,
            initial_endpoints: ServiceEndpointMap::new(),
            on_all_ready: None,
            on_endpoint_changed: None,
        };
        // `crashed` is checked first, before the shutdown; it begins as lpm
        // checks `stopping`.
        let handler = Arc::clone(&shutdown_state);
        crate::execution::on_next_stop_check(move || {
            crate::execution::on_next_stop_check(move || handler.store(1, Ordering::Release));
        });

        let result = supervise_services(context);
        let events: Vec<_> = rx.try_iter().collect();

        assert!(
            events.iter().any(|event| matches!(
                event,
                OrchestratorEvent::StatusChange {
                    status: ServiceStatus::Crashed(7),
                    ..
                }
            )),
            "the crash before the shutdown went unreported: {events:?}"
        );
        assert!(result.is_err(), "the crash didn't fail the session");
        let kept: Vec<String> = children
            .lock()
            .iter()
            .map(|(name, _)| name.clone())
            .collect();
        assert_eq!(kept, ["stopping"]);
    }

    /// A restarted service whose readiness succeeded, found exited as the
    /// shutdown begins, is the shutdown's: it isn't reported or published as
    /// restarted while the session stops.
    #[test]
    fn a_restart_found_exited_behind_the_shutdown_is_not_reported_as_restarted() {
        let project = tempfile::tempdir().unwrap();
        let mut command = if cfg!(windows) {
            let mut command = std::process::Command::new("cmd");
            command.args(["/d", "/c", "exit 7"]);
            command
        } else {
            let mut command = std::process::Command::new("sh");
            command.args(["-c", "exit 7"]);
            command
        };
        let mut child = command.spawn().unwrap();
        child.wait().unwrap();
        let pid = child.id();
        let children = Arc::new(Mutex::new(vec![(
            "worker".into(),
            ServiceProcess::from(child),
        )]));
        let services = HashMap::from([(
            "worker".into(),
            ServiceConfig {
                restart: true,
                ..Default::default()
            },
        )]);
        let service_names = vec!["worker".into()];
        let groups = vec![service_names.clone()];
        let shutdown_state = Arc::new(AtomicU8::new(0));
        let (tx, rx) = std::sync::mpsc::sync_channel(16);
        let context = RecoveryContext {
            project_dir: project.path(),
            active_services: &services,
            service_cwds: &HashMap::new(),
            groups: &groups,
            service_runtime_hints: &HashMap::new(),
            service_envs: &HashMap::new(),
            env_validator: None,
            env_name: "default",
            validate_env_schema: false,
            broker_trusted_env: &[],
            port_map: &ServicePortMap::new(),
            color_map: &HashMap::new(),
            service_names: &service_names,
            initial_ready: &HashMap::new(),
            children: &children,
            shutdown_state: &shutdown_state,
            event_tx: &Some(tx),
            command_controller: None,
            initial_publication_complete: true,
            initial_endpoints: ServiceEndpointMap::new(),
            on_all_ready: None,
            on_endpoint_changed: None,
        };
        let mut states = HashMap::from([(
            "worker".into(),
            ServiceRuntimeState::initial(None, true, Instant::now()),
        )]);
        let mut publication = EndpointPublication {
            initial_complete: true,
            initial_endpoints: ServiceEndpointMap::new(),
            ready_at: HashMap::new(),
            on_all_ready: None,
            on_endpoint_changed: None,
        };
        let job = RestartJob {
            name: "worker".into(),
            child_pid: pid,
            cancel: Arc::new(AtomicBool::new(false)),
            readiness: Some(std::thread::spawn(|| {
                Ok(super::super::InitialServiceReadiness {
                    ready_at: Instant::now(),
                    duration: None,
                    endpoint: None,
                })
            })),
        };
        while !job.readiness.as_ref().unwrap().is_finished() {
            std::thread::yield_now();
        }
        let handler = Arc::clone(&shutdown_state);
        crate::execution::on_next_stop_check(move || handler.store(1, Ordering::Release));

        settle_restart_job(&context, &mut states, &mut publication, job).unwrap();

        assert_eq!(states["worker"].phase, ServicePhase::Starting);
        assert!(
            !rx.try_iter().any(|event| matches!(
                event,
                OrchestratorEvent::StatusChange {
                    status: ServiceStatus::Ready,
                    ..
                }
            )),
            "the stopped service was reported as restarted"
        );
        assert_eq!(children.lock().len(), 1, "the service was taken out");
    }

    #[cfg(unix)]
    #[test]
    fn exited_restart_reports_the_exit_status_instead_of_cancelled_readiness() {
        for code in [0, 7] {
            let project = tempfile::tempdir().unwrap();
            let mut child = std::process::Command::new("sh")
                .args(["-c", &format!("exit {code}")])
                .spawn()
                .unwrap();
            child.wait().unwrap();
            let pid = child.id();
            let children = Arc::new(Mutex::new(vec![(
                "worker".into(),
                ServiceProcess::from(child),
            )]));
            let services = HashMap::from([(
                "worker".into(),
                ServiceConfig {
                    restart: true,
                    ..Default::default()
                },
            )]);
            let service_names = vec!["worker".into()];
            let groups = vec![service_names.clone()];
            let (tx, rx) = std::sync::mpsc::sync_channel(16);
            let context = RecoveryContext {
                project_dir: project.path(),
                active_services: &services,
                service_cwds: &HashMap::new(),
                groups: &groups,
                service_runtime_hints: &HashMap::new(),
                service_envs: &HashMap::new(),
                env_validator: None,
                env_name: "default",
                validate_env_schema: false,
                broker_trusted_env: &[],
                port_map: &ServicePortMap::new(),
                color_map: &HashMap::new(),
                service_names: &service_names,
                initial_ready: &HashMap::new(),
                children: &children,
                shutdown_state: &Arc::new(AtomicU8::new(0)),
                event_tx: &Some(tx),
                command_controller: None,
                initial_publication_complete: true,
                initial_endpoints: ServiceEndpointMap::new(),
                on_all_ready: None,
                on_endpoint_changed: None,
            };
            let mut states = HashMap::from([(
                "worker".into(),
                ServiceRuntimeState::initial(None, true, Instant::now()),
            )]);
            let mut publication = EndpointPublication {
                initial_complete: true,
                initial_endpoints: ServiceEndpointMap::new(),
                ready_at: HashMap::new(),
                on_all_ready: None,
                on_endpoint_changed: None,
            };
            let job = RestartJob {
                name: "worker".into(),
                child_pid: pid,
                cancel: Arc::new(AtomicBool::new(false)),
                readiness: Some(std::thread::spawn(|| Err("readiness cancelled".into()))),
            };
            while !job.readiness.as_ref().unwrap().is_finished() {
                std::thread::yield_now();
            }
            settle_restart_job(&context, &mut states, &mut publication, job).unwrap();
            if code == 0 {
                assert_eq!(states["worker"].goal, ServiceGoal::Completed);
                assert!(!states["worker"].has_pending_work());
            } else {
                assert_eq!(
                    states["worker"].terminal_error.as_deref(),
                    Some("exited with code 7")
                );
            }
            let expected = if code == 0 {
                ServiceStatus::Stopped
            } else {
                ServiceStatus::Crashed(code)
            };
            assert!(rx.try_iter().any(|event| matches!(event,
                OrchestratorEvent::StatusChange { status, .. } if status == expected)));
        }
    }

    #[cfg(unix)]
    #[test]
    fn obsolete_restart_cannot_remove_a_later_child_with_the_same_service_name() {
        let mut old = std::process::Command::new("sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        old.wait().unwrap();
        let mut current = std::process::Command::new("sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        current.wait().unwrap();
        let current_pid = current.id();
        let children = Arc::new(Mutex::new(vec![(
            "service".into(),
            ServiceProcess::from(current),
        )]));
        let running = AtomicU8::new(0);
        assert_eq!(
            take_exited_service(&children, &running, "service", old.id()),
            ServiceExit::Running
        );
        assert_eq!(children.lock().len(), 1);
        assert!(restart_child_stopped(&children, "service", old.id()));
        assert!(matches!(
            take_exited_service(&children, &running, "service", current_pid),
            ServiceExit::Taken(status) if status.success()
        ));
    }

    #[test]
    fn slow_readiness_and_backoff_do_not_reset_restart_attempts() {
        let now = Instant::now();
        let mut state = ServiceRuntimeState {
            goal: ServiceGoal::Running,
            phase: ServicePhase::Starting,
            restart_attempts: 7,
            terminal_error: None,
        };
        assert_eq!(
            schedule_restart(&mut state, now),
            RestartDecision::Scheduled {
                delay_secs: 30,
                attempt: 8
            }
        );
    }

    #[test]
    fn retry_budget_resets_only_after_more_than_sixty_seconds_ready() {
        let now = Instant::now();
        for (duration, attempt) in [
            (Duration::from_secs(5), 8),
            (Duration::from_secs(60), 8),
            (Duration::from_secs(60) + Duration::from_nanos(1), 1),
        ] {
            let mut state = ServiceRuntimeState::initial(Some(now - duration), true, now);
            state.restart_attempts = 7;
            assert_eq!(
                schedule_restart(&mut state, now),
                RestartDecision::Scheduled {
                    delay_secs: if attempt == 1 { 1 } else { 30 },
                    attempt,
                }
            );
        }
    }

    #[test]
    fn stable_service_resets_restart_attempts_before_scheduling() {
        let now = Instant::now();
        let mut state = ServiceRuntimeState {
            goal: ServiceGoal::Running,
            phase: ServicePhase::Ready(now - Duration::from_secs(61)),
            restart_attempts: 7,
            terminal_error: None,
        };

        let decision = schedule_restart(&mut state, now);

        assert_eq!(
            decision,
            RestartDecision::Scheduled {
                delay_secs: 1,
                attempt: 1
            }
        );
    }

    #[test]
    fn restart_command_reloads_a_manifest_changed_to_vite() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"scripts":{"dev":"node server.js"}}"#,
        )
        .unwrap();
        let cached = lpm_cert::framework::CommandPortPlanner::load(project.path());
        assert_eq!(
            super::super::command_with_managed_port("npm run dev", Some(&cached), Some(5_174))
                .unwrap(),
            "npm run dev"
        );
        std::fs::write(
            project.path().join("package.json"),
            r#"{"scripts":{"dev":"vite"},"devDependencies":{"vite":"^7.0.0"}}"#,
        )
        .unwrap();

        let command =
            restart_command_with_managed_port("npm run dev", project.path(), Some(5_174)).unwrap();

        assert_eq!(command, "npm run dev -- --port 5174 --strictPort");
    }

    #[cfg(unix)]
    #[test]
    fn restart_cwd_rejects_a_cached_service_path_replaced_by_an_external_symlink() {
        let project = tempfile::tempdir().unwrap();
        let service = project.path().join("service");
        std::fs::create_dir(&service).unwrap();
        let cached_cwd = service.canonicalize().unwrap();
        std::fs::rename(&service, project.path().join("displaced-service")).unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), &service).unwrap();

        let result = revalidate_restart_cwd(project.path(), &cached_cwd);

        assert!(result.is_err(), "restart accepted an out-of-project cwd");
    }

    #[test]
    fn restart_attempt_after_the_limit_marks_service_failed() {
        let now = Instant::now();
        let mut state = ServiceRuntimeState {
            goal: ServiceGoal::Running,
            phase: ServicePhase::Ready(now),
            restart_attempts: MAX_RESTART_ATTEMPTS,
            terminal_error: None,
        };

        let decision = schedule_restart(&mut state, now);

        assert_eq!(
            (decision, state.goal),
            (RestartDecision::Exhausted, ServiceGoal::Failed)
        );
    }

    #[test]
    fn manually_stopped_service_has_no_pending_work() {
        let state = ServiceRuntimeState {
            goal: ServiceGoal::StoppedByUser,
            phase: ServicePhase::Stopped,
            restart_attempts: 0,
            terminal_error: None,
        };

        assert!(!state.has_pending_work());
    }

    #[test]
    fn stale_restart_batch_does_not_process_a_service_stopped_by_an_earlier_restart() {
        let mut running = HashMap::from([("a".to_string(), true), ("b".to_string(), true)]);
        let mut processed = Vec::new();

        let jobs = start_restart_batch(
            vec!["a".to_string(), "b".to_string()],
            &mut running,
            |running, name| running.get(name).copied().unwrap_or(false),
            |running, name| {
                processed.push(name.to_string());
                if name == "a" {
                    running.insert("b".to_string(), false);
                }
                Some(())
            },
        );
        assert_eq!(jobs.len(), 1);

        assert_eq!(processed, vec!["a"]);
    }

    #[test]
    fn restart_batch_starts_every_current_job_before_settling_any_job() {
        let mut state = (
            HashMap::from([("a".to_string(), true), ("b".to_string(), true)]),
            0,
        );

        let jobs = start_restart_batch(
            vec!["a".to_string(), "b".to_string()],
            &mut state,
            |state, name| state.0.get(name).copied().unwrap_or(false),
            |state, name| {
                state.1 += 1;
                Some(name.to_string())
            },
        );
        assert_eq!(state.1, 2);
        assert_eq!(jobs, ["a", "b"]);
    }

    #[test]
    fn service_waits_until_every_direct_dependency_is_ready() {
        let config = ServiceConfig {
            depends_on: vec!["cache".to_string(), "db".to_string()],
            ..Default::default()
        };
        let now = Instant::now();
        let states = HashMap::from([
            (
                "cache".to_string(),
                ServiceRuntimeState::initial(Some(now), true, now),
            ),
            (
                "db".to_string(),
                ServiceRuntimeState::initial(None, true, now),
            ),
        ]);

        let dependency = first_unready_dependency_for(&config, &states);

        assert_eq!(dependency.as_deref(), Some("db"));
    }

    #[cfg(windows)]
    #[test]
    fn a_service_the_console_interrupt_ended_waits_for_the_shutdown_it_began() {
        use std::os::windows::process::ExitStatusExt as _;
        let shutdown_state = Arc::new(AtomicU8::new(0));
        let handler = Arc::clone(&shutdown_state);
        crate::execution::on_next_stop_check(move || handler.store(1, Ordering::Relaxed));

        assert!(exit_behind_shutdown(
            ExitStatus::from_raw(crate::execution::STATUS_CONTROL_C_EXIT),
            &shutdown_state
        ));
    }

    #[cfg(windows)]
    #[test]
    fn other_exits_are_not_taken_for_a_console_interrupt() {
        use std::os::windows::process::ExitStatusExt as _;
        let shutdown_state = AtomicU8::new(0);
        let started = Instant::now();

        assert!(!exit_behind_shutdown(
            ExitStatus::from_raw(1),
            &shutdown_state
        ));
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "an ordinary exit waited"
        );
        assert!(!exit_behind_shutdown(
            ExitStatus::from_raw(crate::execution::STATUS_CONTROL_C_EXIT),
            &shutdown_state
        ));
    }

    /// Once the shutdown has begun, an exited service stays for it, with
    /// what it started, rather than being taken out and its tree ended.
    #[cfg(unix)]
    #[test]
    fn an_exited_service_is_left_to_a_shutdown_under_way_with_what_it_started() {
        let children = Arc::new(Mutex::new(Vec::new()));
        let mut command = std::process::Command::new("sh");
        command.arg("-c").arg("sleep 60 & exit 1");
        super::super::isolate_service_process_tree(&mut command);
        let mut child = command.spawn().unwrap();
        let root_pid = child.id();
        assert!(!child.wait().unwrap().success());
        children.lock().push(("worker".to_string(), child.into()));
        let shutting_down = AtomicU8::new(1);

        let exited = collect_exited_children(&children, &shutting_down);

        assert!(exited.is_empty());
        assert_eq!(children.lock().len(), 1, "the service was taken out");
        assert!(
            super::super::service_process_group_exists(root_pid),
            "what the service started was ended before the shutdown's grace"
        );
        let running = AtomicU8::new(0);
        assert_eq!(collect_exited_children(&children, &running).len(), 1);
        assert!(children.lock().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn taking_an_exited_service_cleans_its_surviving_process_group() {
        let children = Arc::new(Mutex::new(Vec::new()));
        let mut command = std::process::Command::new("sh");
        command.arg("-c").arg("trap '' TERM; sleep 60 & exit 1");
        super::super::isolate_service_process_tree(&mut command);
        let child = command.spawn().unwrap();
        let root_pid = child.id();
        children.lock().push(("worker".to_string(), child.into()));

        let deadline = Instant::now() + Duration::from_secs(2);
        let status = loop {
            if let ServiceExit::Taken(status) =
                take_exited_service(&children, &AtomicU8::new(0), "worker", root_pid)
            {
                break status;
            }
            assert!(Instant::now() < deadline, "root process did not exit");
            std::thread::sleep(Duration::from_millis(10));
        };

        assert!(!status.success());
        let cleanup_deadline = Instant::now() + Duration::from_secs(2);
        while super::super::service_process_group_exists(root_pid)
            && Instant::now() < cleanup_deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!super::super::service_process_group_exists(root_pid));
    }

    #[test]
    fn waiting_status_removes_terminal_controls_from_dependency_name() {
        let status = waiting_status("db\n\x1b[31mspoofed");

        assert_eq!(
            status,
            ServiceStatus::WaitingForDep("db?spoofed".to_string())
        );
    }
}
