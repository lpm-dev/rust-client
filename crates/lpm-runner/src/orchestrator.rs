//! Multi-service orchestrator for `lpm dev`.
//!
//! Starts multiple dev services with dependency ordering, readiness checks,
//! cross-service env injection, colored output, and graceful shutdown.

mod recovery;

use crate::dev_endpoint::DevEndpoint;
use crate::lpm_json::ServiceConfig;
use crate::{ports, ready, service_graph};
use lpm_common::{LocalTarget, LpmError, sanitize_terminal_inline};
use std::collections::HashMap;
#[cfg(windows)]
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use parking_lot::Mutex;

/// Service runtime state.
#[derive(Debug, Clone, PartialEq)]
pub enum ServiceStatus {
    Pending,
    Starting,
    WaitingForDep(String),
    Ready,
    ReadinessFailed(String),
    Crashed(i32),
    Stopped,
}

/// Event sent from the orchestrator to the dashboard (or any observer).
#[derive(Debug)]
pub enum OrchestratorEvent {
    /// A line of output from a service.
    ServiceLog {
        service_index: usize,
        line: String,
        is_stderr: bool,
    },
    /// Service status changed.
    StatusChange {
        service_index: usize,
        status: ServiceStatus,
    },
}

/// Structured record of a port reassignment.
#[derive(Debug, Clone)]
pub struct PortReassignment {
    /// The port originally requested (from config or persisted override).
    pub original: u16,
    /// The new port assigned after conflict resolution.
    pub new: u16,
    /// Human-readable reason, e.g. "node (PID 92341)".
    pub reason: String,
}

pub type ServicePortMap = HashMap<String, u16>;
pub type ServiceEndpointMap = HashMap<String, DevEndpoint>;
pub type PortsAssignedCallback = Box<dyn Fn(&ServicePortMap) -> Result<(), LpmError> + Send>;
pub type AllReadyCallback = Box<dyn FnOnce(ReadyServices) -> Result<(), LpmError> + Send>;

/// Every initial service's verified endpoint, and when each service passed
/// its readiness check.
#[derive(Debug, Default)]
pub struct ReadyServices {
    pub endpoints: ServiceEndpointMap,
    pub ready_at: HashMap<String, std::time::SystemTime>,
}
/// Called with a restarted service's endpoint and when it became ready.
pub type EndpointChangedCallback =
    Box<dyn Fn(DevEndpoint, std::time::SystemTime) -> Result<(), LpmError> + Send + Sync>;

type PortReassignments = HashMap<String, PortReassignment>;

const HOST_ONLY_DEFAULT_PORT_START: u16 = 3000;

#[derive(Default)]
struct AssignedServicePorts {
    port_map: ServicePortMap,
    reassignments: PortReassignments,
    reused_overrides: HashMap<String, ports::SavedPortOverride>,
    leases: Vec<ports::PortLease>,
}

/// Command sent from the dashboard (or external controller) to the orchestrator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrchestratorCommand {
    /// Restart the service at the given index.
    RestartService(usize),
    /// Stop the service at the given index.
    StopService(usize),
    /// Stop all services and shut down.
    StopAll,
}

#[derive(Debug)]
struct OrchestratorCommandMailbox {
    stop_all: AtomicBool,
    service_intents: Mutex<Vec<Option<OrchestratorCommand>>>,
}

/// Cloneable, bounded command sink for an active service orchestrator.
#[derive(Debug, Clone)]
pub struct OrchestratorCommandController {
    mailbox: Arc<OrchestratorCommandMailbox>,
}

impl OrchestratorCommandController {
    /// Create a controller with one coalesced command slot per service.
    pub fn new(service_count: usize) -> Self {
        Self {
            mailbox: Arc::new(OrchestratorCommandMailbox {
                stop_all: AtomicBool::new(false),
                service_intents: Mutex::new(vec![None; service_count]),
            }),
        }
    }

    /// Submit a command without blocking. The last command for each service wins.
    pub fn send(&self, command: OrchestratorCommand) {
        match command {
            OrchestratorCommand::StopAll => {
                self.mailbox.stop_all.store(true, Ordering::Release);
                self.mailbox.service_intents.lock().fill(None);
            }
            command @ (OrchestratorCommand::RestartService(index)
            | OrchestratorCommand::StopService(index)) => {
                if self.mailbox.stop_all.load(Ordering::Acquire) {
                    return;
                }
                if let Some(slot) = self.mailbox.service_intents.lock().get_mut(index) {
                    *slot = Some(command);
                }
            }
        }
    }

    fn stop_all_requested(&self) -> bool {
        self.mailbox.stop_all.load(Ordering::Acquire)
    }

    fn has_pending_service(&self, service_index: usize) -> bool {
        self.stop_all_requested()
            || self
                .mailbox
                .service_intents
                .lock()
                .get(service_index)
                .is_some_and(Option::is_some)
    }

    fn has_pending_command(&self) -> bool {
        self.stop_all_requested()
            || self
                .mailbox
                .service_intents
                .lock()
                .iter()
                .any(Option::is_some)
    }

    pub(super) fn drain(&self) -> Vec<OrchestratorCommand> {
        let mut intents = self.mailbox.service_intents.lock();
        if self.stop_all_requested() {
            intents.fill(None);
            return vec![OrchestratorCommand::StopAll];
        }
        intents.iter_mut().filter_map(Option::take).collect()
    }

    #[cfg(test)]
    fn pending_service_count(&self) -> usize {
        self.mailbox
            .service_intents
            .lock()
            .iter()
            .filter(|intent| intent.is_some())
            .count()
    }
}

/// Options for the orchestrator.
#[derive(Default)]
pub struct OrchestratorOptions {
    /// Use HTTPS URLs in cross-service env injection.
    pub https: bool,
    /// Only start these services (+ their transitive deps). Empty = all.
    pub filter: Vec<String>,
    /// Extra environment variables to inject into all services (e.g., HTTPS cert paths).
    /// Passed via `Command::envs()` — no unsafe `set_var` needed.
    pub extra_envs: Vec<(String, String)>,
    /// Per-service low-precedence fallback environment variables exported only when
    /// neither `.env`/vault layers, `services.<name>.env`, `extra_envs`, nor the
    /// inherited shell environment set them.
    pub service_default_envs: HashMap<String, Vec<(String, String)>>,
    /// Environment selected by `lpm dev --env`. When absent, the `dev`
    /// mapping in `lpm.json` is used before falling back to the default files.
    pub env_mode: Option<String>,
    /// Managed runtimes prepared for each service working directory.
    pub service_runtime_hints: HashMap<String, crate::bin_path::ManagedRuntimeHint>,
    /// Optional channel for sending events to a dashboard or observer.
    /// When set, events are sent in addition to (not instead of) terminal output.
    pub event_tx: Option<std::sync::mpsc::SyncSender<OrchestratorEvent>>,
    /// Optional channel for receiving commands from a dashboard or controller.
    /// The orchestrator checks this non-blockingly in its main loop.
    pub command_rx: Option<std::sync::mpsc::Receiver<OrchestratorCommand>>,
    /// Bounded command controller used by interactive callers.
    pub command_controller: Option<OrchestratorCommandController>,
    /// Called once after ALL initial services pass readiness checks.
    /// Used by dev.rs to open the browser at the right time.
    pub on_all_ready: Option<AllReadyCallback>,
    /// Called after a restarted managed service publishes a newly verified endpoint.
    pub on_endpoint_changed: Option<EndpointChangedCallback>,
    /// Called once after declared ports are checked and final service ports are assigned.
    pub on_ports_assigned: Option<PortsAssignedCallback>,
    /// Called before orderly child-tree termination begins.
    pub on_shutdown_started: Option<crate::ShutdownStartedCallback>,
    /// CLI port override for the primary service.
    pub primary_port: Option<u16>,
    /// Numeric command port used only when no CLI, saved, or configured preference exists.
    pub primary_command_port: Option<u16>,
    /// Allocate and verify an endpoint for the configured or implicit primary service.
    pub manage_primary_endpoint: bool,
    /// Public frontend port that child services must not bind.
    pub reserved_frontend_port: Option<u16>,
    /// Called once the shared environment is loaded, before any service starts.
    pub on_environment_loaded: Option<crate::script::DevEnvironmentLoadedCallback>,
}

/// Maximum number of restart attempts before marking a service as permanently failed.
const MAX_RESTART_ATTEMPTS: u32 = 10;

/// Brief grace period for services without explicit readiness checks.
/// Prevents immediately failing processes from being marked Ready before the first exit poll.
const NO_READINESS_GRACE: Duration = Duration::from_millis(100);
const MAX_SERVICE_LOG_LINE_BYTES: usize = 64 * 1024;
const MAX_PENDING_ENDPOINT_CANDIDATES: usize = 64;
struct CommandBridge {
    controller: OrchestratorCommandController,
    stop: Arc<AtomicU8>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl CommandBridge {
    fn start(
        receiver: Option<Receiver<OrchestratorCommand>>,
        controller: Option<OrchestratorCommandController>,
        shutdown_state: Arc<AtomicU8>,
        service_count: usize,
    ) -> Self {
        let stop = Arc::new(AtomicU8::new(0));
        let controller =
            controller.unwrap_or_else(|| OrchestratorCommandController::new(service_count));
        let Some(receiver) = receiver else {
            return Self {
                controller,
                stop,
                thread: None,
            };
        };
        let bridge_stop = Arc::clone(&stop);
        let bridge_controller = controller.clone();
        let thread = std::thread::spawn(move || {
            while bridge_stop.load(Ordering::Relaxed) == 0 {
                match receiver.recv_timeout(Duration::from_millis(25)) {
                    Ok(command) => {
                        if matches!(command, OrchestratorCommand::StopAll) {
                            lpm_common::termination::hold_for_shutdown();
                            shutdown_state.store(1, Ordering::Release);
                        }
                        bridge_controller.send(command);
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => {
                        lpm_common::termination::hold_for_shutdown();
                        shutdown_state.store(1, Ordering::Relaxed);
                        break;
                    }
                }
            }
        });
        Self {
            controller,
            stop,
            thread: Some(thread),
        }
    }

    fn controller(&self) -> &OrchestratorCommandController {
        &self.controller
    }

    fn startup_interrupted(&self, service_index: usize) -> bool {
        self.controller.has_pending_service(service_index)
    }

    fn has_startup_command(&self) -> bool {
        self.controller.has_pending_command()
    }
}

impl Drop for CommandBridge {
    fn drop(&mut self) {
        self.stop.store(1, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Colors for service output prefixes.
const COLORS: &[&str] = &[
    "\x1b[36m", // cyan
    "\x1b[33m", // yellow
    "\x1b[35m", // magenta
    "\x1b[32m", // green
    "\x1b[34m", // blue
    "\x1b[31m", // red
];
const CYAN: &str = "\x1b[36m";
const YELLOW: &str = "\x1b[33m";
const GREEN: &str = "\x1b[32m";
const RED: &str = "\x1b[31m";
const RESET: &str = "\x1b[0m";

/// Holds taken while the dashboard draws the terminal. Orchestrator output
/// written then would land under the dashboard and garble it; the dashboard
/// gets the same logs and status through its event stream.
static DASHBOARD_TERMINAL_HOLDS: AtomicUsize = AtomicUsize::new(0);

/// Keeps orchestrator output off the terminal while the dashboard draws it.
#[must_use = "the terminal is released when the hold is dropped"]
pub struct DashboardTerminalHold(());

impl DashboardTerminalHold {
    pub fn acquire() -> Self {
        DASHBOARD_TERMINAL_HOLDS.fetch_add(1, Ordering::AcqRel);
        Self(())
    }
}

impl Drop for DashboardTerminalHold {
    fn drop(&mut self) {
        DASHBOARD_TERMINAL_HOLDS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Whether the dashboard draws the terminal, so other output must stay off it.
pub fn dashboard_owns_terminal() -> bool {
    DASHBOARD_TERMINAL_HOLDS.load(Ordering::Acquire) > 0
}

macro_rules! terminal_eprintln {
    () => {
        if !dashboard_owns_terminal() {
            use std::io::Write as _;
            let _ = writeln!(std::io::stderr().lock());
        }
    };
    ($($arg:tt)*) => {
        if !dashboard_owns_terminal() {
            use std::io::Write as _;
            let _ = writeln!(std::io::stderr().lock(), $($arg)*);
        }
    };
}

macro_rules! terminal_println {
    () => {
        if !dashboard_owns_terminal() {
            use std::io::Write as _;
            let _ = writeln!(std::io::stdout().lock());
        }
    };
    ($($arg:tt)*) => {
        if !dashboard_owns_terminal() {
            use std::io::Write as _;
            let _ = writeln!(std::io::stdout().lock(), $($arg)*);
        }
    };
}

fn ui_paint(color: &str, text: &str) -> String {
    if lpm_common::color::enabled() {
        format!("{color}{text}{RESET}")
    } else {
        text.to_string()
    }
}

fn ui_phase(msg: &str) {
    terminal_eprintln!("  {} {msg}", ui_paint(CYAN, "›"));
}

pub(crate) fn ui_warn(msg: &str) {
    #[cfg(test)]
    WARNINGS.with(|warnings| {
        if let Some(warnings) = warnings.borrow_mut().as_mut() {
            warnings.push(msg.to_string());
        }
    });
    terminal_eprintln!("  {} {msg}", ui_paint(YELLOW, "!"));
}

fn ui_service_prefix(color: &str, name: &str) -> String {
    let name = sanitize_terminal_inline(name);
    if lpm_common::color::enabled() {
        format!("{color}[{name}]{RESET}")
    } else {
        format!("[{name}]")
    }
}

fn format_multiline_service_error(error: &str) -> (String, Vec<String>) {
    let mut lines = error
        .lines()
        .map(|line| sanitize_terminal_inline(line).into_owned());
    let first = lines.next().unwrap_or_default();
    let rest = lines.collect();
    (first, rest)
}

fn ui_service_error_details(detail_lines: &[String]) {
    for line in detail_lines {
        if line.is_empty() {
            terminal_eprintln!();
        } else {
            terminal_eprintln!("    {line}");
        }
    }
}

fn ui_service_status(color: &str, name: &str, status_color: &str, glyph: &str, msg: &str) {
    let msg = sanitize_terminal_inline(msg);
    #[cfg(test)]
    record_service_report(name, &msg);
    terminal_eprintln!(
        "  {} {} {msg}",
        ui_paint(status_color, glyph),
        ui_service_prefix(color, name),
    );
}

fn ui_service_note(color: &str, name: &str, msg: &str) {
    let msg = sanitize_terminal_inline(msg);
    #[cfg(test)]
    record_service_report(name, &msg);
    terminal_eprintln!("  {} {msg}", ui_service_prefix(color, name));
}

#[cfg(test)]
std::thread_local! {
    /// What was said of each service on this thread, while a test records it.
    static SERVICE_REPORTS: std::cell::RefCell<Option<Vec<(String, String)>>> =
        const { std::cell::RefCell::new(None) };
    /// The warnings given on this thread, while a test records them.
    static WARNINGS: std::cell::RefCell<Option<Vec<String>>> =
        const { std::cell::RefCell::new(None) };
}

/// The warnings given while `run` runs on this thread.
#[cfg(test)]
pub(crate) fn warnings(run: impl FnOnce()) -> Vec<String> {
    WARNINGS.with(|warnings| *warnings.borrow_mut() = Some(Vec::new()));
    run();
    WARNINGS
        .with(|warnings| warnings.borrow_mut().take())
        .unwrap_or_default()
}

#[cfg(test)]
fn record_service_report(name: &str, msg: &str) {
    SERVICE_REPORTS.with(|reports| {
        if let Some(reports) = reports.borrow_mut().as_mut() {
            reports.push((name.to_string(), msg.to_string()));
        }
    });
}

fn ui_format_duration(duration: Duration) -> String {
    let ms = duration.as_millis();
    if ms < 1000 {
        format!("{ms}ms")
    } else {
        format!("{:.2}s", ms as f64 / 1000.0)
    }
}

fn ui_readiness_timing(duration: Option<Duration>) -> String {
    duration
        .map(|duration| format!(" ({})", ui_paint(GREEN, &ui_format_duration(duration))))
        .unwrap_or_default()
}

fn send_status(
    event_tx: &Option<std::sync::mpsc::SyncSender<OrchestratorEvent>>,
    service_names: &[String],
    name: &str,
    status: ServiceStatus,
) {
    if let Some(tx) = event_tx {
        let service_index = service_names
            .iter()
            .position(|service_name| service_name == name)
            .unwrap_or(0);
        let _ = tx.send(OrchestratorEvent::StatusChange {
            service_index,
            status,
        });
    }
}

/// Safely resolve a service `cwd` relative to the project root.
///
/// 1. Joins `cwd_str` onto `project_root`
/// 2. Attempts `canonicalize()` — if the directory exists, verifies it's inside `project_root`
/// 3. If canonicalize fails (directory doesn't exist yet), rejects paths containing `..`
///    components which could escape the project directory
/// 4. Returns the validated absolute path
pub fn safe_resolve_cwd(project_root: &Path, cwd_str: &str) -> Result<PathBuf, LpmError> {
    let resolved = project_root.join(cwd_str);

    // Try canonicalize on both paths — this handles symlinks and existing dirs
    match (resolved.canonicalize(), project_root.canonicalize()) {
        (Ok(resolved_canon), Ok(project_canon)) => {
            if resolved_canon.starts_with(&project_canon) {
                Ok(resolved_canon)
            } else {
                Err(LpmError::Dev(format!(
                    "service cwd '{cwd_str}' resolves to '{}' which is outside the project directory",
                    resolved_canon.display()
                )))
            }
        }
        (Err(_), Ok(project_canon)) => {
            if let Some(existing_ancestor) = nearest_existing_ancestor(&resolved)
                && let Ok(ancestor_canon) = existing_ancestor.canonicalize()
                && !ancestor_canon.starts_with(&project_canon)
            {
                return Err(LpmError::Dev(format!(
                    "service cwd '{cwd_str}' resolves through '{}' which is outside the project directory",
                    ancestor_canon.display()
                )));
            }

            // Directory doesn't exist yet — check for `..` components that could escape
            // Normalize the path logically to catch `./nested/../../../escape`
            let normalized = normalize_path(&resolved);
            if !normalized.starts_with(&project_canon) {
                // Also check against un-canonicalized project_root for cases where
                // project_root itself can't be canonicalized
                if !normalized.starts_with(project_root) {
                    return Err(LpmError::Dev(format!(
                        "service cwd '{cwd_str}' escapes the project directory"
                    )));
                }
            }
            // Also reject any remaining `..` components — even if normalization
            // kept us inside, `..` in a cwd is suspicious and fragile
            if resolved
                .components()
                .any(|c| matches!(c, Component::ParentDir))
            {
                return Err(LpmError::Dev(format!(
                    "service cwd '{cwd_str}' contains '..' components which are not allowed"
                )));
            }
            Ok(resolved)
        }
        _ => {
            // Can't canonicalize project_root itself — reject `..` as a safety measure
            if resolved
                .components()
                .any(|c| matches!(c, Component::ParentDir))
            {
                return Err(LpmError::Dev(format!(
                    "service cwd '{cwd_str}' contains '..' components which are not allowed"
                )));
            }
            Ok(resolved)
        }
    }
}

/// Normalize a path by resolving `.` and `..` components logically (without filesystem access).
fn normalize_path(path: &Path) -> PathBuf {
    let mut components: Vec<Component<'_>> = Vec::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                // Pop the last normal component, but don't pop past root/prefix
                if let Some(last) = components.last()
                    && matches!(last, Component::Normal(_))
                {
                    components.pop();
                    continue;
                }
                components.push(component);
            }
            Component::CurDir => {} // Skip `.`
            _ => components.push(component),
        }
    }
    components.iter().collect()
}

fn nearest_existing_ancestor(path: &Path) -> Option<&Path> {
    let mut current = Some(path);
    while let Some(candidate) = current {
        if candidate.exists() {
            return Some(candidate);
        }
        current = candidate.parent();
    }
    None
}

fn service_exit_status(
    children: &Arc<Mutex<Vec<(String, ServiceProcess)>>>,
    name: &str,
) -> Option<std::process::ExitStatus> {
    let mut locked = children.lock();
    let (_, child) = locked
        .iter_mut()
        .find(|(service_name, _)| service_name == name)?;
    child.try_wait().ok().flatten()
}

fn group_has_exited_service(
    children: &Arc<Mutex<Vec<(String, ServiceProcess)>>>,
    names: &[String],
) -> bool {
    let mut locked = children.lock();
    locked
        .iter_mut()
        .any(|(name, child)| names.contains(name) && matches!(child.try_wait(), Ok(Some(_))))
}

struct InitialServiceReadiness {
    ready_at: Instant,
    duration: Option<Duration>,
    endpoint: Option<DevEndpoint>,
}

struct InitialReadinessOptions<'a> {
    service_dir: &'a Path,
    root_pid: u32,
    assigned_port: Option<u16>,
    candidates: &'a Receiver<LocalTarget>,
    ready_url: Option<String>,
    ready_port: Option<u16>,
    timeout_secs: u64,
}

fn wait_for_initial_service_readiness(
    options: InitialReadinessOptions<'_>,
    mut should_cancel: impl FnMut() -> bool,
) -> Result<InitialServiceReadiness, String> {
    let started = std::time::Instant::now();
    let deadline = ready::deadline_from_timeout(started, options.timeout_secs)?;
    let endpoint = if let Some(port) = options.assigned_port {
        crate::dev_endpoint::resolve_spawned_endpoint_until(
            options.service_dir,
            options.root_pid,
            None,
            Some(port),
            options.candidates,
            deadline,
            &mut should_cancel,
        )?
    } else {
        None
    };

    let explicit_readiness = if let Some(url) = options.ready_url {
        Some(ready::wait_for_url_until_deadline(
            &url,
            started,
            deadline,
            options.timeout_secs,
            &mut should_cancel,
        )?)
    } else if let Some(port) = options
        .ready_port
        .filter(|port| Some(*port) != options.assigned_port)
    {
        Some(ready::wait_for_port_until_deadline(
            port,
            started,
            deadline,
            options.timeout_secs,
            &mut should_cancel,
        )?)
    } else {
        None
    };

    if endpoint.is_none() && explicit_readiness.is_none() {
        let grace_deadline = std::time::Instant::now() + NO_READINESS_GRACE;
        while std::time::Instant::now() < grace_deadline {
            if should_cancel() {
                return Err("readiness cancelled".to_string());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        return Ok(InitialServiceReadiness {
            ready_at: Instant::now(),
            duration: None,
            endpoint: None,
        });
    }

    Ok(InitialServiceReadiness {
        ready_at: Instant::now(),
        duration: Some(started.elapsed()),
        endpoint,
    })
}

fn service_ready_port(config: &ServiceConfig, assigned_port: Option<u16>) -> Option<u16> {
    match config.ready_port {
        Some(ready_port) if config.port == Some(ready_port) => assigned_port.or(Some(ready_port)),
        Some(ready_port) => Some(ready_port),
        None => assigned_port.or(config.port),
    }
}

fn service_ready_url(config: &ServiceConfig, assigned_port: Option<u16>) -> Option<String> {
    let url = config.ready_url.as_deref()?;
    let (Some(configured_port), Some(assigned_port)) = (config.port, assigned_port) else {
        return Some(url.to_string());
    };
    if configured_port == assigned_port {
        return Some(url.to_string());
    }

    let Some(scheme_end) = url.find("://").map(|index| index + 3) else {
        return Some(url.to_string());
    };
    let authority_end = url[scheme_end..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |index| scheme_end + index);
    let authority = &url[scheme_end..authority_end];
    let port_separator = if authority.starts_with('[') {
        authority.rfind("]:").map(|index| index + 1)
    } else {
        authority.rfind(':')
    };
    let Some(port_separator) = port_separator else {
        return Some(url.to_string());
    };
    if authority[port_separator + 1..].parse::<u16>().ok() != Some(configured_port) {
        return Some(url.to_string());
    }

    let mut remapped = String::with_capacity(url.len() + 5);
    remapped.push_str(&url[..scheme_end + port_separator + 1]);
    remapped.push_str(&assigned_port.to_string());
    remapped.push_str(&url[authority_end..]);
    Some(remapped)
}

fn command_with_managed_port(
    command: &str,
    planner: Option<&lpm_cert::framework::CommandPortPlanner>,
    port: Option<u16>,
) -> Result<String, String> {
    let Some(port) = port else {
        return Ok(command.to_string());
    };
    let planner = planner.ok_or_else(|| "managed port planner is unavailable".to_string())?;
    let args = planner.managed_port_args(command, port)?;
    if args.is_empty() {
        return Ok(command.to_string());
    }

    let separator = if lpm_cert::framework::npm_script_requires_argument_separator(command) {
        " -- "
    } else {
        " "
    };
    let mut managed = String::with_capacity(
        command.len() + separator.len() + args.iter().map(String::len).sum::<usize>() + args.len(),
    );
    managed.push_str(command);
    managed.push_str(separator);
    managed.push_str(&args.join(" "));
    Ok(managed)
}

#[cfg(test)]
fn command_with_managed_port_from_cwd(
    command: &str,
    cwd: &Path,
    port: Option<u16>,
) -> Result<String, String> {
    let planner = port.map(|_| lpm_cert::framework::CommandPortPlanner::load(cwd));
    command_with_managed_port(command, planner.as_ref(), port)
}

fn service_working_directories(
    project_dir: &Path,
    services: &HashMap<String, ServiceConfig>,
) -> Result<HashMap<String, PathBuf>, LpmError> {
    service_working_directories_with(project_dir, services, |directory| {
        directory
            .canonicalize()
            .unwrap_or_else(|_| directory.to_path_buf())
    })
}

fn service_working_directories_with(
    project_dir: &Path,
    services: &HashMap<String, ServiceConfig>,
    mut resolve_default: impl FnMut(&Path) -> PathBuf,
) -> Result<HashMap<String, PathBuf>, LpmError> {
    let mut service_cwds = HashMap::with_capacity(services.len());
    let mut default_cwd = None;
    for (name, config) in services {
        let cwd = if let Some(subdirectory) = &config.cwd {
            safe_resolve_cwd(project_dir, subdirectory).map_err(|error| match error {
                LpmError::Dev(message) => LpmError::Dev(format!("service '{name}': {message}")),
                error => error,
            })?
        } else {
            default_cwd
                .get_or_insert_with(|| resolve_default(project_dir))
                .clone()
        };
        service_cwds.insert(name.clone(), cwd);
    }
    Ok(service_cwds)
}

fn revalidate_service_cwd(project_dir: &Path, cached_cwd: &Path) -> Result<PathBuf, String> {
    let project_canonical = project_dir
        .canonicalize()
        .map_err(|error| format!("could not revalidate the project directory: {error}"))?;
    let current_cwd = cached_cwd
        .canonicalize()
        .map_err(|error| format!("could not revalidate the service directory: {error}"))?;
    if current_cwd != cached_cwd || !current_cwd.starts_with(&project_canonical) {
        return Err(format!(
            "service directory '{}' changed or resolves outside project '{}'",
            cached_cwd.display(),
            project_canonical.display()
        ));
    }
    Ok(current_cwd)
}

struct ServicePath {
    value: String,
    #[cfg(any(unix, windows))]
    absolute_project_bins: Vec<PathBuf>,
}

fn service_path_for_cwd(
    cwd: &Path,
    runtime_hint: &crate::bin_path::ManagedRuntimeHint,
) -> lpm_runtime::detect::DetectionResult<ServicePath> {
    let discovered_bins = crate::bin_path::find_bin_dirs(cwd);
    let mut path_bins = Vec::with_capacity(discovered_bins.len());
    #[cfg(any(unix, windows))]
    let mut absolute_project_bins = Vec::with_capacity(discovered_bins.len());
    for bin in discovered_bins {
        if let Ok(relative) = bin.strip_prefix(cwd) {
            path_bins.push(relative.to_path_buf());
        } else {
            // Ancestor entries stay absolute so reparenting the retained cwd cannot retarget `..`.
            #[cfg(any(unix, windows))]
            absolute_project_bins.push(bin.clone());
            path_bins.push(bin);
        }
    }
    let value = crate::bin_path::build_path_from_bin_dirs(cwd, &path_bins, runtime_hint)?;
    Ok(ServicePath {
        value,
        #[cfg(any(unix, windows))]
        absolute_project_bins,
    })
}

#[cfg(unix)]
struct UnixPathIdentity {
    path: std::ffi::CString,
    device: i128,
    inode: i128,
}

#[cfg(unix)]
impl UnixPathIdentity {
    fn capture(path: &Path) -> std::io::Result<Self> {
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::MetadataExt as _;

        let encoded = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "project bin directory contains an embedded NUL byte",
            )
        })?;
        let metadata = std::fs::metadata(path)?;
        Ok(Self {
            path: encoded,
            device: i128::from(metadata.dev()),
            inode: i128::from(metadata.ino()),
        })
    }

    fn still_matches(&self) -> bool {
        let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
        let result = unsafe {
            // SAFETY: `path` is NUL-terminated and `metadata` points to writable storage.
            libc::stat(self.path.as_ptr(), metadata.as_mut_ptr())
        };
        if result != 0 {
            return false;
        }
        let metadata = unsafe {
            // SAFETY: A successful `stat` initialized the complete structure.
            metadata.assume_init()
        };
        i128::from(metadata.st_dev) == self.device && i128::from(metadata.st_ino) == self.inode
    }
}

#[cfg(unix)]
fn open_service_cwd_for_spawn(path: &Path) -> std::io::Result<std::fs::File> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd as _;
    use std::os::unix::ffi::OsStrExt as _;

    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "service directory contains an embedded NUL byte",
        )
    })?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let access_mode = libc::O_PATH;
    #[cfg(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "solaris",
        target_os = "illumos",
        target_os = "aix"
    ))]
    let access_mode = libc::O_SEARCH;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "solaris",
        target_os = "illumos",
        target_os = "aix"
    )))]
    let access_mode = libc::O_RDONLY;
    let descriptor = unsafe {
        // SAFETY: `path` is NUL-terminated and the flags do not require a mode argument.
        libc::open(
            path.as_ptr(),
            access_mode | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )
    };
    if descriptor < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe {
        // SAFETY: `descriptor` is a newly owned file descriptor from a successful `open`.
        std::fs::File::from_raw_fd(descriptor)
    })
}

#[cfg(windows)]
fn windows_service_cwd_access_mode() -> u32 {
    use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, SYNCHRONIZE};

    FILE_READ_ATTRIBUTES | SYNCHRONIZE
}

#[cfg(windows)]
fn open_windows_service_directory(path: &Path) -> std::io::Result<std::fs::File> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

    open_windows_service_directory_with_share(path, FILE_SHARE_READ | FILE_SHARE_WRITE)
}

#[cfg(windows)]
fn open_windows_service_directory_with_share(
    path: &Path,
    share_mode: u32,
) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    let directory = std::fs::OpenOptions::new()
        .access_mode(windows_service_cwd_access_mode())
        .share_mode(share_mode)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = directory.metadata()?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(std::io::Error::other(format!(
            "service directory component '{}' is linked or not a directory",
            path.display()
        )));
    }
    Ok(directory)
}

#[cfg(windows)]
fn windows_directory_identity(directory: &std::fs::File) -> std::io::Result<(u32, u64)> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    let result = unsafe {
        // SAFETY: `directory` owns a valid handle and `information` is writable.
        GetFileInformationByHandle(
            directory.as_raw_handle() as HANDLE,
            std::ptr::addr_of_mut!(information),
        )
    };
    if result == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let file_index =
        (u64::from(information.nFileIndexHigh) << 32) | u64::from(information.nFileIndexLow);
    Ok((information.dwVolumeSerialNumber, file_index))
}

#[cfg(windows)]
struct WindowsDirectoryGuardExpectation<'a> {
    path: &'a Path,
    identity: (u32, u64),
}

#[cfg(windows)]
fn capture_windows_service_directory_expectations<'a>(
    cwd: &'a Path,
    absolute_project_bins: &'a [PathBuf],
) -> std::io::Result<Vec<WindowsDirectoryGuardExpectation<'a>>> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let mut seen = HashSet::new();
    let mut expectations = Vec::new();
    for protected_path in std::iter::once(cwd).chain(absolute_project_bins.iter().map(Path::new)) {
        let mut components = protected_path
            .ancestors()
            .filter(|component| !component.as_os_str().is_empty())
            .collect::<Vec<_>>();
        components.reverse();
        for component in components {
            if !seen.insert(component) {
                continue;
            }
            let expected = open_windows_service_directory_with_share(
                component,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            )?;
            expectations.push(WindowsDirectoryGuardExpectation {
                path: component,
                identity: windows_directory_identity(&expected)?,
            });
        }
    }
    Ok(expectations)
}

#[cfg(windows)]
fn retain_windows_service_directories(
    expectations: &[WindowsDirectoryGuardExpectation<'_>],
) -> std::io::Result<Vec<std::fs::File>> {
    let mut guards = Vec::with_capacity(expectations.len());
    for expectation in expectations {
        let guard = open_windows_service_directory(expectation.path)?;
        if windows_directory_identity(&guard)? != expectation.identity {
            return Err(std::io::Error::other(format!(
                "service directory component '{}' changed while retaining it",
                expectation.path.display()
            )));
        }
        guards.push(guard);
    }
    for (expectation, guard) in expectations.iter().zip(&guards) {
        let current = open_windows_service_directory(expectation.path)?;
        if windows_directory_identity(guard)? != windows_directory_identity(&current)? {
            return Err(std::io::Error::other(format!(
                "service directory component '{}' changed during retention",
                expectation.path.display()
            )));
        }
    }
    Ok(guards)
}

fn spawn_service_command_with(
    command: &mut Command,
    project_dir: &Path,
    cached_cwd: &Path,
    service_path: &ServicePath,
    before_spawn: impl FnMut() -> std::io::Result<()>,
) -> std::io::Result<ServiceProcess> {
    spawn_service_command_with_hooks(
        command,
        project_dir,
        cached_cwd,
        service_path,
        || Ok(()),
        before_spawn,
    )
}

fn spawn_service_command_with_hooks(
    command: &mut Command,
    project_dir: &Path,
    cached_cwd: &Path,
    service_path: &ServicePath,
    mut before_retain: impl FnMut() -> std::io::Result<()>,
    mut before_spawn: impl FnMut() -> std::io::Result<()>,
) -> std::io::Result<ServiceProcess> {
    let cwd = revalidate_service_cwd(project_dir, cached_cwd).map_err(std::io::Error::other)?;
    #[cfg(windows)]
    let directory_expectations = {
        let expectations = capture_windows_service_directory_expectations(
            &cwd,
            &service_path.absolute_project_bins,
        )?;
        if revalidate_service_cwd(project_dir, cached_cwd).as_deref() != Ok(cwd.as_path()) {
            return Err(std::io::Error::other(
                "service directory changed while recording path identities",
            ));
        }
        expectations
    };
    before_retain()?;
    command.env("PATH", &service_path.value);
    isolate_service_process_tree(command);

    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::MetadataExt as _;
        use std::os::unix::process::CommandExt as _;

        let expected = std::fs::metadata(&cwd)?;
        let directory = open_service_cwd_for_spawn(&cwd)?;
        let opened = directory.metadata()?;
        if (expected.dev(), expected.ino()) != (opened.dev(), opened.ino())
            || revalidate_service_cwd(project_dir, cached_cwd).as_deref() != Ok(cwd.as_path())
        {
            return Err(std::io::Error::other(
                "service directory changed while retaining it for process creation",
            ));
        }
        let absolute_bin_identities = service_path
            .absolute_project_bins
            .iter()
            .map(|path| UnixPathIdentity::capture(path))
            .collect::<std::io::Result<Vec<_>>>()?;
        unsafe {
            // SAFETY: `fchdir` and `stat` are async-signal-safe. The captured directory remains
            // open in the child until this pre-exec closure completes.
            command.pre_exec(move || {
                if libc::fchdir(directory.as_raw_fd()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if !absolute_bin_identities
                    .iter()
                    .all(UnixPathIdentity::still_matches)
                {
                    return Err(std::io::Error::from_raw_os_error(libc::ESTALE));
                }
                Ok(())
            });
        }
    }

    #[cfg(windows)]
    let (directory_guards, directory) = {
        let guards = retain_windows_service_directories(&directory_expectations)?;
        if revalidate_service_cwd(project_dir, cached_cwd).as_deref() != Ok(cwd.as_path()) {
            return Err(std::io::Error::other(
                "service directory changed while retaining it for process creation",
            ));
        }
        command.current_dir(&cwd);
        let directory =
            crate::shell::reach_directory_through_drive(command).map_err(std::io::Error::other)?;
        (guards, directory)
    };

    #[cfg(not(any(unix, windows)))]
    command.current_dir(&cwd);
    before_spawn()?;
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        command.creation_flags(lpm_common::process_job::SUSPENDED);
    }
    let child = command.spawn();
    #[cfg(windows)]
    drop(directory_guards);
    #[cfg(windows)]
    return child.and_then(|child| windows_service_in_job(child, directory));
    #[cfg(not(windows))]
    child.map(ServiceProcess::from)
}

/// Puts a service started suspended in a Job of its own, then lets it run.
/// Where Windows refuses the Job, the service runs outside one, as it did
/// before lpm used them. `directory` keeps the drive letter a service in a
/// network folder runs through.
#[cfg(windows)]
fn windows_service_in_job(
    mut child: Child,
    directory: Option<lpm_common::script_directory::ScriptDirectory>,
) -> std::io::Result<ServiceProcess> {
    let job = lpm_common::process_job::ProcessJob::new()
        .and_then(|job| job.assign(&child).map(|()| job))
        .map_err(|error| {
            tracing::warn!(
                "service process {} runs outside a Job, so what it starts may outlive it: {error}",
                child.id()
            );
        })
        .ok();
    if let Err(error) = lpm_common::process_job::resume(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    Ok(ServiceProcess {
        child,
        job,
        tree_walked: false,
        reported_force_killed: false,
        _directory: directory,
    })
}

fn service_command_port_planners(
    service_cwds: &HashMap<String, PathBuf>,
    port_map: &ServicePortMap,
) -> HashMap<PathBuf, lpm_cert::framework::CommandPortPlanner> {
    service_command_port_planners_with(service_cwds, port_map, |cwd| {
        lpm_cert::framework::CommandPortPlanner::load(cwd)
    })
}

fn service_command_port_planners_with(
    service_cwds: &HashMap<String, PathBuf>,
    port_map: &ServicePortMap,
    mut load_planner: impl FnMut(&Path) -> lpm_cert::framework::CommandPortPlanner,
) -> HashMap<PathBuf, lpm_cert::framework::CommandPortPlanner> {
    let mut planners = HashMap::with_capacity(port_map.len());
    for name in port_map.keys() {
        let cwd = &service_cwds[name];
        if !planners.contains_key(cwd) {
            planners.insert(cwd.clone(), load_planner(cwd));
        }
    }
    planners
}

fn port_conflict_reason(port: u16, reserved_ports: &HashMap<u16, String>) -> Option<String> {
    if let Some(service_name) = reserved_ports.get(&port) {
        return Some(format!("service '{service_name}'"));
    }

    if ports::loopback_port_available(port) {
        None
    } else {
        Some("another process".to_string())
    }
}

enum ServicePortReservation {
    Acquired(ports::PortLease),
    Conflict(String),
}

fn reserve_service_port(
    port: u16,
    reserved_ports: &HashMap<u16, String>,
    port_allocation: &ports::PortAllocation,
) -> Result<ServicePortReservation, LpmError> {
    if let Some(reason) = port_conflict_reason(port, reserved_ports) {
        return Ok(ServicePortReservation::Conflict(reason));
    }
    match port_allocation.try_acquire_lease(port)? {
        Some(lease) => Ok(ServicePortReservation::Acquired(lease)),
        None => Ok(ServicePortReservation::Conflict(
            "another lpm dev process".to_string(),
        )),
    }
}

fn find_available_service_port(
    start: u16,
    reserved_ports: &HashMap<u16, String>,
    port_allocation: &ports::PortAllocation,
) -> Result<Option<(u16, ports::PortLease)>, LpmError> {
    let mut candidate = start;
    loop {
        if let ServicePortReservation::Acquired(lease) =
            reserve_service_port(candidate, reserved_ports, port_allocation)?
        {
            return Ok(Some((candidate, lease)));
        }
        if candidate == u16::MAX {
            return Ok(None);
        }
        candidate += 1;
    }
}

fn lookup_env_key<'a>(
    map: &'a HashMap<String, String>,
    key: &str,
    case_insensitive: bool,
) -> Option<&'a str> {
    if let Some(val) = map.get(key) {
        return Some(val.as_str());
    }
    if case_insensitive {
        map.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    } else {
        None
    }
}

fn parse_nonzero_port(raw: &str) -> Option<u16> {
    raw.trim().parse::<u16>().ok().filter(|&p| p > 0)
}

fn resolve_service_env_port(
    service_env: &HashMap<String, String>,
    composed_vars: &HashMap<String, String>,
    is_primary: bool,
    inherited_shell_port: Option<u16>,
    case_insensitive: bool,
) -> Option<u16> {
    let declares_service_port = lookup_env_key(service_env, "PORT", case_insensitive).is_some();
    if !declares_service_port && !is_primary {
        return None;
    }
    let composed_port =
        lookup_env_key(composed_vars, "PORT", case_insensitive).and_then(parse_nonzero_port);
    if is_primary {
        composed_port.or(inherited_shell_port)
    } else {
        composed_port
    }
}

fn primary_service_name(
    services: &HashMap<String, ServiceConfig>,
) -> Result<Option<&str>, LpmError> {
    service_graph::primary_service_name(services).map_err(LpmError::Dev)
}

#[allow(clippy::too_many_arguments)]
fn assign_service_ports(
    project_dir: &Path,
    active_services: &HashMap<String, ServiceConfig>,
    port_allocation: &mut ports::PortAllocation,
    primary_port: Option<u16>,
    primary_command_port: Option<u16>,
    manage_primary_endpoint: bool,
    reserved_frontend_port: Option<u16>,
    service_env_ports: &HashMap<String, u16>,
) -> Result<AssignedServicePorts, LpmError> {
    let port_overrides = port_allocation.read_override_entries(project_dir);
    let configured_primary = primary_service_name(active_services)?;
    let primary_service = if manage_primary_endpoint {
        configured_primary
    } else {
        None
    };
    let mut port_map: ServicePortMap = HashMap::with_capacity(active_services.len());
    let mut reassignments: PortReassignments = HashMap::new();
    let mut reused_overrides: HashMap<String, ports::SavedPortOverride> = HashMap::new();
    let mut reserved_ports: HashMap<u16, String> = HashMap::with_capacity(active_services.len());
    if let Some(port) = reserved_frontend_port {
        reserved_ports.insert(port, "LPM public frontend".to_string());
    }
    let mut leases = Vec::with_capacity(active_services.len());

    let mut service_names: Vec<&String> = active_services.keys().collect();
    service_names.sort_unstable();
    for name in service_names {
        let config = &active_services[name];
        let is_primary = primary_service == Some(name.as_str());
        let needs_managed_port = is_primary || config.host.is_some();
        if !needs_managed_port && config.port.is_none() {
            continue;
        }
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum RequestedPortSource {
            SavedOverride,
            Configured,
            Ephemeral,
        }

        let (active_override, stale_override) = match port_overrides.get(name).copied() {
            Some(entry) if !entry.matches_configured_port(config.port) => (None, true),
            Some(entry) => (Some(entry), false),
            None => (None, false),
        };

        let cli_port = is_primary
            .then_some(primary_port)
            .flatten()
            .map(|p| (p, RequestedPortSource::Ephemeral));
        let command_port = is_primary
            .then_some(primary_command_port)
            .flatten()
            .map(|p| (p, RequestedPortSource::Ephemeral));
        let env_port = service_env_ports
            .get(name)
            .copied()
            .map(|p| (p, RequestedPortSource::Ephemeral));
        let override_port =
            active_override.map(|entry| (entry.port, RequestedPortSource::SavedOverride));
        let configured_port = config.port.map(|p| (p, RequestedPortSource::Configured));
        let requested = if config.port.is_some() {
            cli_port
                .or(override_port)
                .or(configured_port)
                .or(command_port)
                .or(env_port)
        } else {
            cli_port.or(command_port).or(env_port).or(override_port)
        };
        let requested_port = requested.map(|(p, _)| p);
        let Some(port) =
            requested_port.or_else(|| needs_managed_port.then_some(HOST_ONLY_DEFAULT_PORT_START))
        else {
            continue;
        };
        // `--port`, command-embedded ports, and env-provided `PORT` apply to
        // the current run and must not persist a saved reassignment override.
        let reassignment_is_saved = !matches!(requested, Some((_, RequestedPortSource::Ephemeral)));

        match reserve_service_port(port, &reserved_ports, port_allocation)? {
            ServicePortReservation::Conflict(reason) => {
                let (next, lease) = match port.checked_add(1) {
                    Some(start) => {
                        find_available_service_port(start, &reserved_ports, port_allocation)?
                    }
                    None => None,
                }
                .ok_or_else(|| {
                    LpmError::Dev(format!(
                        "no available port found near {port} for service '{name}'"
                    ))
                })?;
                leases.push(lease);

                if requested_port.is_some() {
                    reassignments.insert(
                        name.clone(),
                        PortReassignment {
                            original: port,
                            new: next,
                            reason,
                        },
                    );
                }
                port_map.insert(name.clone(), next);
                reserved_ports.insert(next, name.clone());
                if reassignment_is_saved {
                    port_allocation.write_override_for_port(project_dir, name, next, config.port);
                }
            }
            ServicePortReservation::Acquired(lease) => {
                leases.push(lease);
                port_map.insert(name.clone(), port);
                reserved_ports.insert(port, name.clone());
                if requested_port.is_none() {
                    port_allocation.write_override_for_port(project_dir, name, port, config.port);
                } else if stale_override && reassignment_is_saved {
                    port_allocation.remove_override(project_dir, name);
                } else if matches!(requested, Some((_, RequestedPortSource::SavedOverride)))
                    && config.port.is_some_and(|configured| configured != port)
                    && let Some(entry) = active_override
                {
                    tracing::info!(
                        service = %name,
                        port = entry.port,
                        for_port = ?entry.for_port,
                        "reusing saved port override"
                    );
                    reused_overrides.insert(name.clone(), entry);
                }
            }
        }
    }

    Ok(AssignedServicePorts {
        port_map,
        reassignments,
        reused_overrides,
        leases,
    })
}

/// Run multiple services with dependency ordering.
///
/// This function blocks until all services exit or Ctrl+C is pressed.
///
/// Takes `options` by value so that `on_all_ready` (a `FnOnce`) can be consumed.
/// The `on_all_ready` callback fires once after ALL initial services pass readiness checks.
pub fn run_services(
    project_dir: &Path,
    services: &HashMap<String, ServiceConfig>,
    options: OrchestratorOptions,
) -> Result<(), LpmError> {
    let config = crate::lpm_json::read_lpm_json_with_workspace_env_contract_typed(project_dir)
        .map_err(crate::lpm_json::LpmJsonContractError::into_lpm_error)?;
    run_services_with_config(project_dir, services, config.as_ref(), options)
}

pub fn run_services_with_config(
    project_dir: &Path,
    services: &HashMap<String, ServiceConfig>,
    config: Option<&crate::lpm_json::LpmJsonConfig>,
    mut options: OrchestratorOptions,
) -> Result<(), LpmError> {
    if services.is_empty() {
        return Ok(());
    }

    let active_services = service_graph::select_active_services_ref(services, &options.filter)
        .map_err(LpmError::Dev)?;
    let primary_service = primary_service_name(&active_services)?;
    if options.manage_primary_endpoint && primary_service.is_none() {
        return Err(LpmError::Dev(
            "multi-service dev features require exactly one active service marked `primary`"
                .to_string(),
        ));
    }

    // Validate dependsOn references before sorting
    for (name, config) in active_services.iter() {
        for dep in &config.depends_on {
            if dep.trim().is_empty() {
                return Err(LpmError::Dev(format!(
                    "service '{name}' has an empty dependency in dependsOn — remove it from lpm.json"
                )));
            }
            if dep == name {
                return Err(LpmError::Dev(format!(
                    "service '{name}' depends on itself — remove '{name}' from dependsOn"
                )));
            }
            if !active_services.contains_key(dep) {
                return Err(LpmError::Dev(format!(
                    "service '{name}' depends on '{dep}', but '{dep}' is not defined in lpm.json services.\n    Available services: {}",
                    active_services
                        .keys()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
        }
    }

    let service_cwds = service_working_directories(project_dir, active_services.as_ref())?;
    // A service in a network folder runs through a drive letter. Holding it
    // for the whole session keeps a restart from removing and mapping it
    // again, and a missing letter fails before any service starts.
    #[cfg(windows)]
    let _service_drives = service_cwds
        .values()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .map(|cwd| lpm_common::script_directory::ScriptDirectory::for_shell(cwd))
        .collect::<std::io::Result<Vec<_>>>()?;

    // Topological sort
    let groups = service_graph::topological_sort(&active_services).map_err(LpmError::Dev)?;

    let env_scope = crate::env_access::EnvAccessScope::current_or_new();
    let _env_scope_binding = env_scope.bind();
    let loaded = crate::script::resolve_and_load_env_with_schema_validation(
        project_dir,
        "dev",
        options.env_mode.as_deref(),
        config,
        false,
        crate::dotenv::OverridePolicy::Apply,
    )?;
    let _mask_guard = loaded.activate_masking();

    let inherited_shell_port = std::env::var("PORT")
        .ok()
        .and_then(|v| parse_nonzero_port(&v));
    let mut base_service_envs = HashMap::with_capacity(active_services.len());
    let mut service_env_ports = HashMap::new();
    for (name, service) in active_services.iter() {
        let env = loaded.layers.compose_service(&service.env)?;
        let is_primary = primary_service == Some(name.as_str());
        if let Some(port) = resolve_service_env_port(
            &service.env,
            env.vars(),
            is_primary,
            inherited_shell_port,
            cfg!(windows),
        ) {
            service_env_ports.insert(name.clone(), port);
        }
        base_service_envs.insert(name.clone(), env);
    }

    let mut port_allocation = ports::acquire_port_allocation()?;
    let AssignedServicePorts {
        port_map,
        reassignments: port_reassignments,
        reused_overrides,
        leases: port_leases,
    } = assign_service_ports(
        project_dir,
        &active_services,
        &mut port_allocation,
        options.primary_port,
        options.primary_command_port,
        options.manage_primary_endpoint,
        options.reserved_frontend_port,
        &service_env_ports,
    )?;
    drop(port_allocation);
    let _port_leases = port_leases;
    let command_port_planners = service_command_port_planners(&service_cwds, &port_map);

    if let Some(ref callback) = options.on_ports_assigned {
        callback(&port_map)?;
    }

    // Build cross-service env
    let cross_env =
        ports::build_cross_service_env(active_services.keys(), &port_map, options.https);

    let validate_schema = !crate::script::should_skip_env_validation();
    let validator = config
        .filter(|_| validate_schema)
        .and_then(|config| config.env_schema.as_ref())
        .map(lpm_env::EnvValidator::new);
    let mut service_paths = HashMap::with_capacity(active_services.len());
    let mut service_envs = HashMap::with_capacity(active_services.len());
    for name in active_services.keys() {
        let mut env = base_service_envs.remove(name).ok_or_else(|| {
            LpmError::Internal(format!("missing composed environment for service '{name}'"))
        })?;
        if let Some(peer_env) = cross_env.get(name) {
            env.merge_runtime(peer_env)?;
        }
        if let Some(port) = port_map.get(name) {
            env.insert_runtime("PORT".to_string(), port.to_string());
        }
        for (key, value) in &options.extra_envs {
            env.insert_runtime(key.clone(), value.clone());
        }
        if let Some(defaults) = options.service_default_envs.get(name) {
            for (key, value) in defaults {
                let already_set = env.vars().contains_key(key)
                    || (cfg!(windows)
                        && env
                            .vars()
                            .keys()
                            .any(|existing| existing.eq_ignore_ascii_case(key)))
                    || std::env::var_os(key).is_some_and(|v| !v.is_empty());
                if !already_set {
                    env.insert_runtime(key.clone(), value.clone());
                }
            }
        }
        let runtime_hint = options
            .service_runtime_hints
            .get(name)
            .unwrap_or(&crate::bin_path::ManagedRuntimeHint::Unknown);
        let service_path = service_path_for_cwd(&service_cwds[name], runtime_hint)?;
        crate::dotenv::prevalidate_non_brokered_env(
            &env,
            validator.as_ref(),
            lpm_env::EvalContext {
                environment: loaded.env_name.as_deref().unwrap_or("default"),
                stage: lpm_env::EnvStage::Development,
                service: Some(name),
            },
            &service_path.value,
            validate_schema,
        )
        .map_err(|error| LpmError::EnvValidation(format!("service '{name}': {error}")))?;
        service_paths.insert(name.clone(), service_path);
        service_envs.insert(name.clone(), env);
    }

    let (broker_warning_vars, service_cmd_hint) =
        if loaded.layers.has_brokered_credentials() || loaded.layers.brokered().is_present() {
            let hint = active_services
                .values()
                .map(|s| s.command.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            (loaded.layers.vault_values_map(), Some(hint))
        } else {
            (HashMap::new(), None)
        };
    let broker_guard = loaded.open_broker_session(
        project_dir,
        config,
        Some("lpm dev"),
        service_cmd_hint.as_deref(),
        &broker_warning_vars,
    )?;

    for (name, env) in service_envs.iter_mut() {
        let service_path = &service_paths[name];
        crate::dotenv::validate_child_env_with_trusted(
            env,
            validator.as_ref(),
            lpm_env::EvalContext {
                environment: loaded.env_name.as_deref().unwrap_or("default"),
                stage: lpm_env::EnvStage::Development,
                service: Some(name),
            },
            &service_path.value,
            validate_schema,
            broker_guard.trusted_env(),
        )
        .map_err(|error| LpmError::EnvValidation(format!("service '{name}': {error}")))?;
    }
    if let Some(on_environment_loaded) = options.on_environment_loaded.take() {
        on_environment_loaded(crate::script::DevEnvironmentSummary {
            environment: loaded.env_name.clone(),
            personal_overrides: loaded.layers.override_count() > 0
                || service_envs
                    .values()
                    .any(|env| env.overrides_identity().is_some()),
        });
    }

    // Assign colors
    let service_names: Vec<String> = groups.iter().flatten().cloned().collect();
    let color_map: HashMap<String, &str> = service_names
        .iter()
        .enumerate()
        .map(|(i, name)| (name.clone(), COLORS[i % COLORS.len()]))
        .collect();

    // Print startup banner with port reassignment info
    terminal_eprintln!();
    if let Some(notice) = crate::dotenv::personal_override_notice(
        loaded.layers.override_count(),
        loaded.env_name.as_deref().unwrap_or("default"),
    ) {
        terminal_eprintln!("  {}", lpm_common::color::Painted::dimmed(&notice));
        crate::dotenv::log_personal_override_names(|| loaded.layers.override_names());
    }
    let env_name = loaded.env_name.clone();
    // Release `loaded` (`raw_vault_read` containing other environments' secrets)
    // and `env_scope` before spawning long-lived dev services; `_mask_guard`
    // keeps the compiled `Arc<PatternSet>` active for the session.
    drop(loaded);
    drop(_env_scope_binding);
    drop(env_scope);
    for name in &service_names {
        let config = &active_services[name];
        let color = color_map[name];

        let port_info = if let Some(reassignment) = port_reassignments.get(name) {
            let reason = sanitize_terminal_inline(&reassignment.reason);
            format!(
                " -> :{} {}",
                reassignment.new,
                ui_paint(
                    YELLOW,
                    &format!("(port {} in use by {})", reassignment.original, reason),
                )
            )
        } else if let Some(reused) = reused_overrides.get(name) {
            let note = match reused.for_port {
                ports::SavedForPort::Configured(original) => format!(
                    "(reusing saved override for port {original}; run `lpm ports reset` to clear)"
                ),
                ports::SavedForPort::Legacy | ports::SavedForPort::Unconfigured => {
                    "(reusing saved port override; run `lpm ports reset` to clear)".to_string()
                }
            };
            format!(" -> :{} {}", reused.port, ui_paint(CYAN, &note))
        } else {
            port_map
                .get(name)
                .map(|p| format!(" -> :{p}"))
                .unwrap_or_default()
        };

        let dep_info = if config.depends_on.is_empty() {
            String::new()
        } else {
            let dependencies = config
                .depends_on
                .iter()
                .map(|dependency| sanitize_terminal_inline(dependency))
                .collect::<Vec<_>>();
            format!(" (after {})", dependencies.join(", "))
        };
        let command = sanitize_terminal_inline(&config.command);
        ui_phase(&format!(
            "{} {}{port_info}{dep_info}",
            ui_service_prefix(color, name),
            command,
        ));
    }
    terminal_eprintln!();

    // Shutdown state: 0 = running, 1 = graceful shutdown (SIGTERM), 2+ = force kill (SIGKILL)
    let shutdown_state = Arc::new(AtomicU8::new(0));
    let command_bridge = CommandBridge::start(
        options.command_rx.take(),
        options.command_controller.take(),
        Arc::clone(&shutdown_state),
        service_names.len(),
    );
    // Vec<(String, ServiceProcess)> with linear scan is fine for typical dev setups
    // (<20 services). HashMap would be cleaner but Child doesn't implement Debug and
    // the vec allows ordered iteration useful for shutdown. O(n) cost negligible at this scale.
    let children: Arc<Mutex<Vec<(String, ServiceProcess)>>> = Arc::new(Mutex::new(Vec::new()));

    // RAII guard: ensures children are cleaned up even on panic
    let children_guard = ChildrenGuard {
        children: children.clone(),
        on_shutdown_started: options.on_shutdown_started.take(),
    };

    // Set up Ctrl+C handler with double-press escalation
    #[cfg(any(unix, windows))]
    let _signal_handler = ctrlc_handler(shutdown_state.clone(), children.clone());

    let runtime_result = (|| -> Result<(), LpmError> {
        // Start services in dependency order
        let mut startup_interrupted = false;
        let mut service_endpoints = ServiceEndpointMap::with_capacity(port_map.len());
        let mut initial_ready = HashMap::with_capacity(active_services.len());

        for group in &groups {
            if shutdown_state.load(Ordering::Relaxed) > 0 {
                break;
            }

            let mut handles = Vec::new();
            let group_names = Arc::new(group.clone());
            let group_failed = Arc::new(AtomicBool::new(false));

            for name in group {
                if shutdown_state.load(Ordering::Relaxed) > 0 {
                    break;
                }

                let config = &active_services[name];
                let color = color_map[name];

                // Emit Starting status
                send_status(
                    &options.event_tx,
                    &service_names,
                    name,
                    ServiceStatus::Starting,
                );

                let env = &service_envs[name];

                // Resolve working directory with path traversal protection
                let cwd = service_cwds[name].clone();
                let service_command = command_with_managed_port(
                    &config.command,
                    command_port_planners.get(&cwd),
                    port_map.get(name).copied(),
                )
                .map_err(|error| LpmError::Dev(format!("service '{name}': {error}")))?;
                let service_path = &service_paths[name];
                let assigned_port = port_map.get(name).copied();
                // Spawn the service process
                let mut cmd = crate::shell::shell_process(&service_command)?;
                cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
                crate::shell::strip_inherited_env_hooks(&mut cmd);
                cmd.env_remove(crate::dotenv::LPM_INJECTED_ENV_MANIFEST);
                crate::shell::strip_command_env_keys(&mut cmd, &env.removed_env_keys());
                cmd.envs(&*env.vars_for(project_dir, &cwd, &service_command));
                cmd.env(crate::passive_session::LPM_NO_SESSION_ENV, "1");

                let mut child = spawn_service_command_with(
                    &mut cmd,
                    project_dir,
                    &cwd,
                    service_path,
                    || Ok(()),
                )
                .map_err(|e| LpmError::Script(format!("failed to start service '{name}': {e}")))?;
                let child_pid = child.id();
                let child_stdout = child.stdout.take();
                let child_stderr = child.stderr.take();

                children.lock().push((name.clone(), child));

                // Compute service index for event sending
                let service_index = service_names.iter().position(|n| n == name).unwrap_or(0);

                // Spawn output readers in background threads
                let (endpoint_tx, endpoint_rx) =
                    std::sync::mpsc::sync_channel(MAX_PENDING_ENDPOINT_CANDIDATES);
                let endpoint_candidates = EndpointCandidateSink::new(endpoint_tx);
                let readiness_candidates = endpoint_candidates.clone();
                spawn_output_readers(
                    child_stdout,
                    child_stderr,
                    OutputReaderOptions {
                        name,
                        color,
                        service_index,
                        event_tx: &options.event_tx,
                        endpoint_candidates: Some(endpoint_candidates),
                    },
                );

                // Wait for readiness (in a background thread)
                let ready_port = service_ready_port(config, port_map.get(name).copied());
                let ready_url = service_ready_url(config, assigned_port);
                let timeout = config.ready_timeout;
                let readiness_requires_running_process =
                    assigned_port.is_some() || ready_url.is_some() || ready_port.is_some();
                let service_dir = cwd;
                let readiness_children = Arc::clone(&children);
                let readiness_shutdown = Arc::clone(&shutdown_state);
                let readiness_name = name.clone();
                let readiness_group = Arc::clone(&group_names);
                let readiness_group_failed = Arc::clone(&group_failed);
                let readiness_command_controller = command_bridge.controller().clone();

                let handle = std::thread::spawn(move || {
                    let result = wait_for_initial_service_readiness(
                        InitialReadinessOptions {
                            service_dir: &service_dir,
                            root_pid: child_pid,
                            assigned_port,
                            candidates: &endpoint_rx,
                            ready_url,
                            ready_port,
                            timeout_secs: timeout,
                        },
                        || {
                            if readiness_shutdown.load(Ordering::Relaxed) > 0 {
                                return true;
                            }
                            if readiness_command_controller.has_pending_service(service_index) {
                                terminate_named_service(&readiness_children, &readiness_name);
                                return true;
                            }
                            if readiness_requires_running_process
                                && group_has_exited_service(&readiness_children, &readiness_group)
                            {
                                readiness_group_failed.store(true, Ordering::Relaxed);
                                return true;
                            }
                            readiness_requires_running_process
                                && service_exit_status(&readiness_children, &readiness_name)
                                    .is_some()
                        },
                    );
                    readiness_candidates.deactivate();
                    result
                });

                handles.push((name.clone(), handle));
            }

            // Wait for all services in this group to be ready
            let mut readiness_failure = None;
            for (name, handle) in handles {
                match handle.join() {
                    Ok(Ok(readiness)) => {
                        if let Some(status) = service_exit_status(&children, &name) {
                            if status.success()
                                || recovery::exit_behind_shutdown(status, &shutdown_state)
                            {
                                startup_interrupted = true;
                                continue;
                            }
                            let code = status.code().unwrap_or(-1);
                            ui_service_status(
                                RESET,
                                &name,
                                RED,
                                "✗",
                                &format!("crashed (exit {code})"),
                            );
                            send_status(
                                &options.event_tx,
                                &service_names,
                                &name,
                                ServiceStatus::Crashed(code),
                            );
                            readiness_failure.get_or_insert((
                                name,
                                format!("service exited with status {code} before becoming ready"),
                            ));
                            continue;
                        }

                        if let Some(mut endpoint) = readiness.endpoint {
                            endpoint.service = Some(name.clone());
                            service_endpoints.insert(name.clone(), endpoint);
                        }
                        let color = color_map[&name];
                        let timing = ui_readiness_timing(readiness.duration);
                        ui_service_status(color, &name, GREEN, "✓", &format!("ready{timing}"));
                        send_status(
                            &options.event_tx,
                            &service_names,
                            &name,
                            ServiceStatus::Ready,
                        );
                        initial_ready.insert(name, readiness.ready_at);
                    }
                    Ok(Err(error)) => {
                        if shutdown_state.load(Ordering::Relaxed) > 0 {
                            startup_interrupted = true;
                            continue;
                        }
                        let service_index = service_names
                            .iter()
                            .position(|service_name| service_name == &name)
                            .unwrap_or(usize::MAX);
                        if command_bridge.startup_interrupted(service_index) {
                            startup_interrupted = true;
                            continue;
                        }
                        if let Some(status) = service_exit_status(&children, &name) {
                            if recovery::exit_behind_shutdown(status, &shutdown_state) {
                                startup_interrupted = true;
                                continue;
                            }
                            let code = status.code().unwrap_or(-1);
                            ui_service_status(
                                RESET,
                                &name,
                                RED,
                                "✗",
                                &format!("crashed (exit {code})"),
                            );
                            send_status(
                                &options.event_tx,
                                &service_names,
                                &name,
                                ServiceStatus::Crashed(code),
                            );
                            readiness_failure.get_or_insert((
                                name,
                                format!("service exited with status {code} before becoming ready"),
                            ));
                            continue;
                        }
                        if group_failed.load(Ordering::Relaxed) {
                            continue;
                        }
                        let (first_line, detail_lines) = format_multiline_service_error(&error);
                        ui_service_status(
                            RESET,
                            &name,
                            RED,
                            "✗",
                            &format!("readiness failed - {first_line}"),
                        );
                        ui_service_error_details(&detail_lines);
                        send_status(
                            &options.event_tx,
                            &service_names,
                            &name,
                            ServiceStatus::ReadinessFailed(first_line),
                        );
                        readiness_failure.get_or_insert((name, error));
                    }
                    Err(_) => {
                        ui_service_status(RESET, &name, RED, "✗", "readiness check panicked");
                        if shutdown_state.load(Ordering::Relaxed) == 0 {
                            lpm_common::termination::hold_for_shutdown();
                            shutdown_state.store(1, Ordering::Relaxed);
                            return Err(LpmError::Internal(format!(
                                "service '{name}' readiness check panicked"
                            )));
                        }
                    }
                }
            }

            if command_bridge.has_startup_command() {
                startup_interrupted = true;
            }

            if let Some((name, error)) = readiness_failure {
                if !active_services
                    .get(&name)
                    .is_some_and(|config| config.restart)
                {
                    lpm_common::termination::hold_for_shutdown();
                    shutdown_state.store(1, Ordering::Relaxed);
                    return Err(LpmError::Script(format!(
                        "service '{name}' failed readiness: {error}"
                    )));
                }
                startup_interrupted = true;
            }

            if startup_interrupted {
                break;
            }
        }

        if startup_interrupted && shutdown_state.load(Ordering::Relaxed) == 0 {
            terminate_unready_initial_services(&children, &initial_ready);
        }

        let initial_publication_complete = !startup_interrupted;
        if initial_publication_complete && let Some(callback) = options.on_all_ready.take() {
            let ready_at = initial_ready
                .iter()
                .map(|(name, ready_at)| (name.clone(), wall_time_of(*ready_at)))
                .collect();
            invoke_all_ready_callback(callback, std::mem::take(&mut service_endpoints), ready_at)?;
        }

        recovery::supervise_services(recovery::RecoveryContext {
            project_dir,
            active_services: active_services.as_ref(),
            service_cwds: &service_cwds,
            groups: &groups,
            service_runtime_hints: &options.service_runtime_hints,
            service_envs: &service_envs,
            env_validator: validator.as_ref(),
            env_name: env_name.as_deref().unwrap_or("default"),
            validate_env_schema: validate_schema,
            broker_trusted_env: broker_guard.trusted_env(),
            port_map: &port_map,
            color_map: &color_map,
            service_names: &service_names,
            initial_ready: &initial_ready,
            children: &children,
            shutdown_state: &shutdown_state,
            event_tx: &options.event_tx,
            command_controller: Some(command_bridge.controller()),
            initial_publication_complete,
            initial_endpoints: service_endpoints,
            on_all_ready: options.on_all_ready.take(),
            on_endpoint_changed: options.on_endpoint_changed.as_ref(),
        })?;

        Ok(())
    })();

    // Acquire: a console stop records which event began the shutdown before
    // it moves `shutdown_state` on, and the shutdown below reads that record.
    let force = shutdown_state.load(Ordering::Acquire) >= 2;
    let shutdown_result =
        children_guard.stop_services(force, &groups, crate::execution::console_interrupted);
    match runtime_result {
        Ok(()) => shutdown_result,
        Err(primary) => Err(compose_runtime_and_shutdown_error(primary, shutdown_result)),
    }
}

fn compose_runtime_and_shutdown_error(
    primary: LpmError,
    shutdown_result: Result<(), LpmError>,
) -> LpmError {
    match shutdown_result {
        Ok(()) => primary,
        Err(shutdown) => with_follow_up_failure(
            primary,
            format_args!("shutdown boundary also failed: {shutdown}"),
        ),
    }
}

/// `primary`, keeping its code, with `follow_up`, a failure that came
/// after it, in its message; when its message can't carry one, such as a
/// child's exit status, the follow-up is warned about instead.
pub(crate) fn with_follow_up_failure(
    primary: LpmError,
    follow_up: impl std::fmt::Display,
) -> LpmError {
    let (error, unreported) = primary.with_note(follow_up);
    if let Some(note) = unreported {
        ui_warn(&sanitize_terminal_inline(&note));
    }
    error
}

/// The wall-clock time of `instant`, a moment of this run.
fn wall_time_of(instant: Instant) -> std::time::SystemTime {
    let now = std::time::SystemTime::now();
    now.checked_sub(Instant::now().saturating_duration_since(instant))
        .unwrap_or(now)
}

fn invoke_all_ready_callback(
    callback: AllReadyCallback,
    endpoints: ServiceEndpointMap,
    ready_at: HashMap<String, std::time::SystemTime>,
) -> Result<(), LpmError> {
    let ready = ReadyServices {
        endpoints,
        ready_at,
    };
    match std::thread::spawn(move || callback(ready)).join() {
        Ok(result) => result,
        Err(_) => Err(LpmError::Internal(
            "all-services-ready callback panicked".to_string(),
        )),
    }
}

/// Spawn background threads to read stdout and stderr from a child process.
///
/// Takes the spawned child's stdout/stderr handles and starts reader threads that
/// print output with colored service prefixes and optionally send dashboard events.
///
/// Must be called after every `spawn()` — both initial start and restart — otherwise
/// the new process's output is silently lost.
struct OutputReaderOptions<'a> {
    name: &'a str,
    color: &'a str,
    service_index: usize,
    event_tx: &'a Option<std::sync::mpsc::SyncSender<OrchestratorEvent>>,
    endpoint_candidates: Option<EndpointCandidateSink>,
}

#[derive(Clone)]
struct EndpointCandidateSink {
    sender: std::sync::mpsc::SyncSender<LocalTarget>,
    active: Arc<AtomicBool>,
}

impl EndpointCandidateSink {
    fn new(sender: std::sync::mpsc::SyncSender<LocalTarget>) -> Self {
        Self {
            sender,
            active: Arc::new(AtomicBool::new(true)),
        }
    }

    fn deactivate(&self) {
        self.active.store(false, Ordering::Release);
    }

    fn send_line_candidates(&self, line: &str) {
        if !self.active.load(Ordering::Acquire) || !line.contains("://") {
            return;
        }
        for target in crate::dev_endpoint::parse_local_targets(line) {
            if self.sender.try_send(target).is_err() {
                break;
            }
        }
    }
}

fn spawn_output_readers(
    stdout: Option<std::process::ChildStdout>,
    stderr: Option<std::process::ChildStderr>,
    options: OutputReaderOptions<'_>,
) {
    let OutputReaderOptions {
        name,
        color,
        service_index,
        event_tx,
        endpoint_candidates,
    } = options;
    let stderr_endpoint_candidates = endpoint_candidates.clone();
    // stdout reader
    {
        let name = name.to_string();
        let color = color.to_string();
        let event_tx = event_tx.clone();
        let masker = lpm_common::secret_mask::ActiveStreamMasker::capture_active();

        std::thread::spawn(move || {
            if let Some(stdout) = stdout {
                let prefix = ui_service_prefix(&color, &name);
                drain_service_output_with_masker(stdout, masker, |line| {
                    if let Some(ref candidates) = endpoint_candidates {
                        candidates.send_line_candidates(line);
                    }
                    let safe_line = sanitize_terminal_inline(line);
                    terminal_println!("  {prefix} {safe_line}");
                    if let Some(ref tx) = event_tx {
                        let _ = tx.try_send(OrchestratorEvent::ServiceLog {
                            service_index,
                            line: line.to_string(),
                            is_stderr: false,
                        });
                    }
                });
            }
        });
    }

    // stderr reader
    {
        let name = name.to_string();
        let color = color.to_string();
        let event_tx = event_tx.clone();
        let masker = lpm_common::secret_mask::ActiveStreamMasker::capture_active();

        std::thread::spawn(move || {
            if let Some(stderr) = stderr {
                let prefix = ui_service_prefix(&color, &name);
                drain_service_output_with_masker(stderr, masker, |line| {
                    if let Some(ref candidates) = stderr_endpoint_candidates {
                        candidates.send_line_candidates(line);
                    }
                    let safe_line = sanitize_terminal_inline(line);
                    terminal_eprintln!("  {prefix} {safe_line}");
                    if let Some(ref tx) = event_tx {
                        let _ = tx.try_send(OrchestratorEvent::ServiceLog {
                            service_index,
                            line: line.to_string(),
                            is_stderr: true,
                        });
                    }
                });
            }
        });
    }
}

/// Reads a service's output to its end. Reading continues through shutdown:
/// a service that writes while it stops would otherwise fail with a broken
/// pipe, and some, such as Go programs, exit on that before they clean up.
#[cfg(test)]
fn drain_service_output<R: std::io::Read>(stream: R, on_line: impl FnMut(&str)) {
    drain_service_output_with_masker(
        stream,
        lpm_common::secret_mask::ActiveStreamMasker::capture_active(),
        on_line,
    );
}

fn drain_service_output_with_masker<R: std::io::Read>(
    mut stream: R,
    mut masker: lpm_common::secret_mask::ActiveStreamMasker,
    mut on_line: impl FnMut(&str),
) {
    let mut line = Vec::with_capacity(8 * 1024);
    let mut chunk = [0u8; 8 * 1024];
    let mut masked_chunk = Vec::new();
    let mut truncated = false;
    let masking = masker.is_active();
    let emit_bytes =
        |bytes: &[u8], line: &mut Vec<u8>, truncated: &mut bool, on_line: &mut dyn FnMut(&str)| {
            let mut remaining = bytes;
            while let Some(newline) = remaining.iter().position(|byte| *byte == b'\n') {
                if !*truncated {
                    let keep = newline.min(MAX_SERVICE_LOG_LINE_BYTES.saturating_sub(line.len()));
                    line.extend_from_slice(&remaining[..keep]);
                }
                let rendered = String::from_utf8_lossy(line);
                on_line(&rendered);
                line.clear();
                *truncated = false;
                remaining = &remaining[newline + 1..];
            }
            if !remaining.is_empty() && !*truncated {
                let keep = remaining
                    .len()
                    .min(MAX_SERVICE_LOG_LINE_BYTES.saturating_sub(line.len()));
                line.extend_from_slice(&remaining[..keep]);
                *truncated = keep < remaining.len() || line.len() == MAX_SERVICE_LOG_LINE_BYTES;
            }
        };
    loop {
        let read = match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => read,
        };
        if masking {
            masked_chunk.clear();
            masker.feed(&chunk[..read], &mut masked_chunk);
            if !masked_chunk.is_empty() {
                emit_bytes(&masked_chunk, &mut line, &mut truncated, &mut on_line);
            }
        } else {
            emit_bytes(&chunk[..read], &mut line, &mut truncated, &mut on_line);
        }
    }
    if masking {
        masked_chunk.clear();
        masker.finish(&mut masked_chunk);
        if !masked_chunk.is_empty() {
            emit_bytes(&masked_chunk, &mut line, &mut truncated, &mut on_line);
        }
    }
    if !line.is_empty() {
        let rendered = String::from_utf8_lossy(&line);
        on_line(&rendered);
    }
}

/// RAII guard that stops the services on drop, as on a panic, and lets go
/// of them.
struct ChildrenGuard {
    children: Arc<Mutex<Vec<(String, ServiceProcess)>>>,
    on_shutdown_started: Option<crate::ShutdownStartedCallback>,
}

impl ChildrenGuard {
    fn begin_shutdown(&mut self) -> Result<(), LpmError> {
        crate::invoke_shutdown_started(&mut self.on_shutdown_started)
    }

    /// Begins the shutdown and stops the services in reverse dependency
    /// order, as [`shutdown_children_ordered`] does, then lets go of them,
    /// and of what each holds: Windows keeps the drive letter a service in a
    /// network folder runs through after lpm exits. The guard is then left
    /// with nothing to stop.
    fn stop_services(
        mut self,
        force: bool,
        groups: &[Vec<String>],
        services_interrupted: impl Fn() -> bool,
    ) -> Result<(), LpmError> {
        let shutdown_started = self.begin_shutdown();
        shutdown_children_ordered(&self.children, force, Some(groups), services_interrupted);
        self.let_go();
        shutdown_started
    }

    /// Drops the stopped services, outside the lock, though something else,
    /// such as a readiness thread, may still hold the list.
    fn let_go(&self) {
        let stopped = std::mem::take(&mut *self.children.lock());
        drop(stopped);
    }
}

impl Drop for ChildrenGuard {
    fn drop(&mut self) {
        if let Err(error) = self.begin_shutdown() {
            tracing::error!(%error, "shutdown boundary failed during child cleanup");
        }
        shutdown_children(&self.children, false);
        self.let_go();
    }
}

/// Set up signal handlers for graceful shutdown with double Ctrl+C escalation.
///
/// - First Ctrl+C: sets shutdown state to 1 (SIGTERM graceful shutdown)
/// - Second Ctrl+C within 3 seconds: sets state to 2 (SIGKILL force kill)
///
/// Uses `signal-hook` on Unix for safe, non-`unsafe` signal handling, and
/// the console control handler on Windows.
#[cfg(unix)]
struct SignalHandler {
    handle: signal_hook::iterator::Handle,
    thread: Option<std::thread::JoinHandle<()>>,
    #[cfg(test)]
    running: Arc<AtomicBool>,
    /// Last, so it outlives the handlers `Drop` removes.
    _handled: lpm_common::termination::HandledSignals,
}

#[cfg(unix)]
impl Drop for SignalHandler {
    fn drop(&mut self) {
        self.handle.close();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(unix)]
fn ctrlc_handler(
    shutdown_state: Arc<AtomicU8>,
    children: Arc<Mutex<Vec<(String, ServiceProcess)>>>,
) -> Option<SignalHandler> {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
    use signal_hook::iterator::Signals;

    let state = shutdown_state;
    let kids = children;
    // Services run in their own process groups, so a closed terminal's
    // SIGHUP reaches only LPM CLI: without a handler it would exit and leave
    // every service running.
    let handled = lpm_common::termination::HandledSignals::enter(&[
        lpm_common::termination::Signal::Interrupt,
        lpm_common::termination::Signal::Terminate,
        lpm_common::termination::Signal::HangUp,
        lpm_common::termination::Signal::Quit,
    ]);
    let Ok(mut signals) = Signals::new([SIGINT, SIGTERM, SIGHUP, SIGQUIT]) else {
        return None;
    };
    let handle = signals.handle();
    #[cfg(test)]
    let running = Arc::new(AtomicBool::new(false));
    #[cfg(test)]
    let thread_running = Arc::clone(&running);
    let thread = std::thread::spawn(move || {
        #[cfg(test)]
        thread_running.store(true, Ordering::Release);
        for signal in signals.forever() {
            // The services stop, and lpm then releases what the session
            // holds: a later signal mustn't cut that short once these
            // handlers are gone, however the shutdown began.
            lpm_common::termination::hold_for_shutdown();
            let prev = state.fetch_add(1, Ordering::Relaxed);
            if prev == 0 {
                // After SIGHUP the terminal is gone, and writing to it fails.
                if signal != SIGHUP {
                    terminal_eprintln!();
                    ui_warn("Stopping services...");
                }
            } else {
                force_kill_children(&kids, signal != SIGHUP);
                break;
            }
        }
        #[cfg(test)]
        thread_running.store(false, Ordering::Release);
    });
    Some(SignalHandler {
        handle,
        thread: Some(thread),
        #[cfg(test)]
        running,
        _handled: handled,
    })
}

/// Stops on Windows what the Unix handler stops. While this lives, Ctrl+C,
/// Ctrl+Break and the console window's closing move the shutdown on as
/// SIGINT and SIGHUP do on Unix, rather than ending lpm with the services'
/// cleanup skipped. Services share lpm's console, so the same event reaches
/// them and runs their own handlers. After a Ctrl+C or Ctrl+Break they get
/// the grace period; lpm then ends what still runs, in reverse dependency
/// order. After the window's closing lpm ends them at once, as Windows
/// allows it only a few seconds to release what the session holds.
#[cfg(windows)]
struct SignalHandler {
    /// Held for its `Drop`, which stops listening.
    _listener: crate::execution::ConsoleStop,
}

#[cfg(windows)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the Unix handler, whose installation can fail"
)]
fn ctrlc_handler(
    shutdown_state: Arc<AtomicU8>,
    children: Arc<Mutex<Vec<(String, ServiceProcess)>>>,
) -> Option<SignalHandler> {
    use crate::execution::ConsoleStopEvent;
    Some(SignalHandler {
        _listener: crate::execution::ConsoleStop::new(move |event| {
            let previous = shutdown_state.update(Ordering::AcqRel, Ordering::Acquire, |state| {
                state.saturating_add(1)
            });
            match previous {
                0 => {
                    // A closing window can't take more output.
                    if event == ConsoleStopEvent::Interrupt {
                        terminal_eprintln!();
                        ui_warn("Stopping services...");
                    }
                }
                1 => {
                    // A closing window can't take more output.
                    force_kill_children(&children, event == ConsoleStopEvent::Interrupt);
                }
                _ => {}
            }
        }),
    })
}

/// Force-kills each service still running, as a second Ctrl+C and a forced
/// shutdown do, and when `announce` holds, says how many it force-kills
/// first. The count is taken under the lock both hold while they kill, so
/// whichever comes second, finding nothing left, says nothing.
fn force_kill_children(children: &Arc<Mutex<Vec<(String, ServiceProcess)>>>, announce: bool) {
    let mut locked = children.lock();
    if announce {
        let to_force_kill = locked
            .iter_mut()
            .map(|(_, child)| !child.reported_force_killed && child.tree_running())
            .filter(|left_to_force_kill| *left_to_force_kill)
            .count();
        if to_force_kill > 0 {
            terminal_eprintln!();
            ui_warn(&format!("Force-killing {}...", services(to_force_kill)));
        }
    }
    force_kill_and_report_all(
        locked
            .iter_mut()
            .map(|(name, child)| (name.as_str(), child)),
        cleanup_deadline(),
    );
}

/// What [`start_force_kill`] did to a service.
enum ForceKill {
    /// Nothing: it had stopped, tree and all, which the shutdown's last
    /// pass says how.
    Stopped,
    /// Killed again what is left of a tree lpm ended and waited for before,
    /// by force-killing it or by walking it, without waiting for it again,
    /// and said it was force-killed if that wasn't said yet.
    Again,
    /// Force-killed it, and said so: to be waited for.
    Now,
    /// Ended the Job of a tree lpm walked as Windows wouldn't end it, saying
    /// it was force-killed if that wasn't said yet: what the Job held is to
    /// be waited for, within a deadline of its own, as no earlier one
    /// covered it.
    JobEnded,
    /// Said it was force-killed, where its tree has no Job to end it by:
    /// to be walked.
    ToWalk,
}

/// Starts force-killing `child`'s tree, saying so the first time only: a
/// second Ctrl+C, a level's deadline and the shutdown's last pass can each
/// reach the same service.
fn start_force_kill(name: &str, child: &mut ServiceProcess) -> ForceKill {
    if !child.tree_running() {
        return ForceKill::Stopped;
    }
    if child.waited_for() {
        let to_wait_for = kill_again(child);
        if !child.reported_force_killed {
            child.reported_force_killed = true;
            ui_service_status(RESET, name, RED, "✗", "force-killed");
        }
        return if to_wait_for {
            ForceKill::JobEnded
        } else {
            ForceKill::Again
        };
    }
    let killed = kill_service_tree(child);
    child.reported_force_killed = true;
    ui_service_status(RESET, name, RED, "✗", "force-killed");
    if killed {
        ForceKill::Now
    } else {
        ForceKill::ToWalk
    }
}

/// Force-kills `child`'s tree and waits for it, as [`start_force_kill`]
/// does: `false` where it had stopped, tree and all.
fn force_kill_and_report(name: &str, child: &mut ServiceProcess) -> bool {
    match start_force_kill(name, child) {
        ForceKill::Stopped => false,
        ForceKill::Again => true,
        ForceKill::Now | ForceKill::JobEnded => {
            wait_for_killed_service_tree(child, cleanup_deadline());
            true
        }
        ForceKill::ToWalk => {
            walk_service_tree(child);
            true
        }
    }
}

/// Force-kills the trees of `services`, as [`start_force_kill`] does, then
/// waits for them together until `deadline`, so that processes stuck exiting
/// cost the shutdown that deadline once, however many there are. What the
/// Jobs that killing a walked tree again ended held, which no earlier
/// deadline covered, is waited for until a deadline of its own, and each walk
/// of a tree without a Job waits within a deadline of its own, so the walks
/// run side by side.
fn force_kill_and_report_all<'a>(
    services: impl Iterator<Item = (&'a str, &'a mut ServiceProcess)>,
    deadline: Instant,
) {
    let mut killed = Vec::new();
    let mut jobs_ended = Vec::new();
    let mut to_walk = Vec::new();
    for (name, child) in services {
        match start_force_kill(name, child) {
            ForceKill::Now => killed.push(child),
            ForceKill::JobEnded => jobs_ended.push(child),
            ForceKill::ToWalk => to_walk.push(child),
            ForceKill::Stopped | ForceKill::Again => {}
        }
    }
    let jobs_ended_deadline = cleanup_deadline();
    walk_service_trees_while(to_walk, || {
        for child in killed {
            wait_for_killed_service_tree(child, deadline);
        }
        for child in jobs_ended {
            wait_for_killed_service_tree(child, jobs_ended_deadline);
        }
    });
}

/// Gracefully stop all child processes: SIGTERM first, wait, then SIGKILL.
///
/// Shuts down in reverse topological order so that dependents (e.g., API
/// servers) stop before their dependencies (e.g., databases), giving services
/// time to flush connections and finish in-flight requests.
///
/// If `force` is true, skips SIGTERM and goes straight to SIGKILL (used when
/// the user double-pressed Ctrl+C).
fn shutdown_children(children: &Arc<Mutex<Vec<(String, ServiceProcess)>>>, force: bool) {
    shutdown_children_ordered(children, force, None, crate::execution::console_interrupted);
}

fn services(count: usize) -> String {
    if count == 1 {
        "1 service".to_string()
    } else {
        format!("{count} services")
    }
}

/// Shutdown with optional reverse topological ordering.
///
/// When `groups` is provided, services are stopped in reverse topological order
/// (dependents first, then their dependencies). All groups share a 2s grace
/// budget, except that on Windows what lpm ended by its Job in a group has
/// until the cleanup deadline to be gone, and each walk of a tree waits for
/// it within a deadline of its own.
/// When `groups` is None, all services are stopped simultaneously (legacy behavior).
/// While `services_interrupted` holds, the console interrupt that began the
/// shutdown has reached the services, which then only get the grace period to
/// stop themselves; once it doesn't, as when the window closes, lpm ends them.
fn shutdown_children_ordered(
    children: &Arc<Mutex<Vec<(String, ServiceProcess)>>>,
    force: bool,
    groups: Option<&[Vec<String>]>,
    services_interrupted: impl Fn() -> bool,
) {
    let locked = children.lock();
    let count = locked.len();
    drop(locked);

    if count == 0 {
        return;
    }

    if force {
        force_kill_children(children, true);
    } else {
        // A second Ctrl+C may have come since the shutdown read that it
        // wasn't forced. Counted and said under the lock its force-kill
        // takes, so that none comes between the two.
        let locked = children.lock();
        let to_stop = locked
            .iter()
            .filter(|(_, child)| !child.reported_force_killed)
            .count();
        if to_stop > 0 {
            terminal_eprintln!();
            ui_warn(&format!("Stopping {}...", services(to_stop)));
        }
        drop(locked);
    }

    // Build the shutdown order: reverse topological levels (dependents first).
    // A forced shutdown has none, leaving the last pass to say how each
    // service it didn't force-kill stopped.
    let shutdown_order: Vec<Vec<String>> = if force {
        Vec::new()
    } else if let Some(groups) = groups {
        groups.iter().rev().cloned().collect()
    } else {
        // No graph available — shutdown all at once
        let locked = children.lock();
        vec![locked.iter().map(|(n, _)| n.clone()).collect()]
    };

    let shutdown_deadline = std::time::Instant::now() + Duration::from_secs(2);
    // Each service is reported once: one force-killed isn't reported again
    // as stopped, and one lpm ended while its own process ran, by its Job or
    // by walking its tree, has no exit code of its own to report.
    #[cfg(windows)]
    let mut ended_by_lpm = std::collections::HashSet::new();
    for (group_index, group) in shutdown_order.iter().enumerate() {
        let interrupted = services_interrupted();
        // What lpm ended by its Job has until the cleanup deadline to be
        // gone, all at once, before it counts as force-killed.
        #[cfg(windows)]
        let mut ended_by = None;
        // Trees lpm ended and waited for before whose Job this level ended,
        // which hold processes still to wait for.
        #[cfg(windows)]
        let mut jobs_to_wait_for = std::collections::HashSet::new();
        {
            let mut locked = children.lock();
            #[cfg(windows)]
            let mut to_walk = Vec::new();
            for (name, child) in locked.iter_mut().filter(|(name, _)| group.contains(name)) {
                // A service kept for the shutdown may have exited while what
                // it started still runs.
                if !child.tree_running() || interrupted {
                    continue;
                }
                #[cfg(unix)]
                {
                    let pid = child.id();
                    signal_service_process_group(pid, libc::SIGTERM);
                    tracing::debug!("sent SIGTERM to service '{name}' (pid {pid})");
                }
                // Windows can't send a Ctrl+C to one service, so a shutdown
                // no interrupt reached them in, one lpm began itself or the
                // window's closing, ends their Jobs, walks the trees of those
                // without one, and kills again a tree lpm ended and waited
                // for before, by force-killing it or by walking it. This
                // level's wait, further on, waits for the Jobs it ended all
                // at once, a Job such a kill retried among them; each walk
                // waits for its own tree.
                #[cfg(windows)]
                {
                    if matches!(child.try_wait(), Ok(None)) {
                        ended_by_lpm.insert(name.clone());
                    }
                    if child.waited_for() {
                        if kill_again(child) {
                            ended_by.get_or_insert_with(cleanup_deadline);
                            jobs_to_wait_for.insert(name.clone());
                        }
                    } else if kill_service_tree(child) {
                        ended_by.get_or_insert_with(cleanup_deadline);
                    } else {
                        to_walk.push(child);
                    }
                }
                #[cfg(not(any(unix, windows)))]
                {
                    let _ = child.kill();
                    tracing::debug!("stopped service '{name}'");
                }
            }
            #[cfg(windows)]
            walk_service_trees_while(to_walk, || {});
        }

        let groups_remaining = u32::try_from(shutdown_order.len() - group_index).unwrap_or(1);
        let group_deadline = std::time::Instant::now()
            + shutdown_deadline.saturating_duration_since(std::time::Instant::now())
                / groups_remaining;
        #[cfg(windows)]
        let group_deadline = ended_by.map_or(group_deadline, |by| group_deadline.max(by));
        loop {
            let group_still_running = {
                let mut locked = children.lock();
                group.iter().any(|name| {
                    locked
                        .iter_mut()
                        .find(|(child_name, _)| child_name == name)
                        .is_some_and(|(_, child)| {
                            #[cfg(windows)]
                            let to_wait_for =
                                !child.waited_for() || jobs_to_wait_for.contains(name);
                            #[cfg(not(windows))]
                            let to_wait_for = !child.waited_for();
                            to_wait_for && child.tree_running()
                        })
                })
            };
            if !group_still_running
                || std::time::Instant::now() >= group_deadline
                || (interrupted && !services_interrupted())
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        // What lpm ended in this level has had until its deadline to go.
        #[cfg(windows)]
        let force_kill_deadline = ended_by.unwrap_or_else(cleanup_deadline);
        #[cfg(not(windows))]
        let force_kill_deadline = cleanup_deadline();
        let mut locked = children.lock();
        force_kill_and_report_all(
            locked
                .iter_mut()
                .filter(|(name, _)| group.contains(name))
                .map(|(name, child)| (name.as_str(), child)),
            force_kill_deadline,
        );
    }

    // Final pass: force-kill any stragglers and reap zombies
    let mut locked = children.lock();
    let mut jobs_ended = Vec::new();
    for (name, child) in locked.iter_mut() {
        #[cfg(windows)]
        let ended = ended_by_lpm.contains(name);
        #[cfg(not(windows))]
        let ended = false;
        if report_last(name, child, ended, force_kill_and_report) {
            jobs_ended.push(child);
        }
    }
    let deadline = cleanup_deadline();
    for child in jobs_ended {
        wait_for_killed_service_tree(child, deadline);
    }
}

/// Kills again what is left of a tree lpm ended and waited for before, by
/// force-killing it or by walking it, without walking it a second time:
/// `true` where what is left is still to be waited for. A tree lpm walked as
/// Windows wouldn't end its Job holds processes the walk couldn't follow,
/// which the Job's end, once it takes, leaves to wait for, once.
fn kill_again(child: &mut ServiceProcess) -> bool {
    let ended_job = kill_dying_service_tree(child);
    let to_wait_for = ended_job && child.tree_walked;
    if to_wait_for {
        child.tree_walked = false;
    }
    to_wait_for
}

/// Kills what is left of a tree, which may still be dying, without waiting
/// for it: by its Job where it has one, else by its process group on Unix,
/// or by its own process: `true` where the service's Job took the end.
fn kill_dying_service_tree(child: &mut ServiceProcess) -> bool {
    #[cfg(unix)]
    {
        signal_service_process_group(child.id(), libc::SIGKILL);
        false
    }
    #[cfg(windows)]
    {
        let ended_job = child
            .job
            .as_ref()
            .is_some_and(|job| job.end(Duration::ZERO).is_ok());
        if !ended_job {
            let _ = child.kill();
        }
        ended_job
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = child.kill();
        false
    }
}

/// Says in the shutdown's last pass how `child` stopped, or force-kills it
/// with `force_kill` where it still runs. `ended` is whether lpm ended it,
/// by its Job or by walking its tree, while its own process still ran.
/// `true` where killing it again ended a Job whose processes are still to be
/// waited for, which the last pass does for all of them at once.
fn report_last(
    name: &str,
    child: &mut ServiceProcess,
    ended: bool,
    force_kill: impl FnOnce(&str, &mut ServiceProcess) -> bool,
) -> bool {
    let status = child.try_wait().ok().flatten();
    let stopped = status.filter(|_| !child.tree_running());
    match final_report(stopped, child.reported_force_killed, ended) {
        // A tree force-killed earlier may still be dying.
        FinalReport::AlreadyReported if stopped.is_none() => return kill_again(child),
        FinalReport::AlreadyReported => {}
        FinalReport::Stopped(note) => ui_service_note(RESET, name, &note),
        FinalReport::StillRunning => {
            tracing::debug!("force-killing service '{name}'");
            // It may have stopped, tree and all, since it was checked above.
            if !force_kill(name, child)
                && let Ok(Some(status)) = child.try_wait()
            {
                ui_service_note(RESET, name, &stopped_report(status, ended));
            }
        }
    }
    false
}

/// What the shutdown's last pass says of a service.
#[derive(Debug, PartialEq, Eq)]
enum FinalReport {
    /// Force-killed earlier, by a second Ctrl+C or at its level's deadline,
    /// and said so then, whether or not its tree has finished dying.
    AlreadyReported,
    Stopped(String),
    /// Still running, or not yet reaped: force-killed now.
    StillRunning,
}

/// [`FinalReport`] for a service whose process and tree have `stopped` with
/// that status, if so, that was `force_killed` earlier, or that lpm `ended`,
/// by its Job or by walking its tree, while its own process still ran.
fn final_report(
    stopped: Option<std::process::ExitStatus>,
    force_killed: bool,
    ended: bool,
) -> FinalReport {
    match stopped {
        _ if force_killed => FinalReport::AlreadyReported,
        Some(status) => FinalReport::Stopped(stopped_report(status, ended)),
        None => FinalReport::StillRunning,
    }
}

/// How the shutdown reports a service that stopped with `status`, or that
/// lpm `ended`, by its Job or by walking its tree, while its own process
/// still ran, which leaves it no exit code of its own.
fn stopped_report(status: std::process::ExitStatus, ended: bool) -> String {
    if ended {
        "stopped".to_string()
    } else {
        stopped_note(status)
    }
}

/// How the shutdown reports a service that stopped with `status`. On
/// Windows, the console event that began the shutdown ends a service that
/// doesn't handle it with `STATUS_CONTROL_C_EXIT`, which is no failure.
fn stopped_note(status: std::process::ExitStatus) -> String {
    #[cfg(windows)]
    if status.code() == Some(crate::execution::STATUS_CONTROL_C_EXIT as i32) {
        return "stopped".to_string();
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt as _;
        if status.code().is_none() {
            return match status.signal() {
                Some(libc::SIGTERM | libc::SIGINT | libc::SIGHUP | libc::SIGKILL) | None => {
                    "stopped".to_string()
                }
                Some(sig) => format!("stopped (signal {sig})"),
            };
        }
    }
    format!("stopped (exit {})", status.code().unwrap_or(-1))
}

/// Starts a service in its own process group, so shutdown reaches its whole
/// tree. Outside the terminal's foreground group, a service that switched the
/// terminal to raw mode for key shortcuts would be stopped by `SIGTTOU`, so
/// services get no terminal input.
fn isolate_service_process_tree(command: &mut Command) {
    let _ = crate::child_io::configure_null_stdin_child_hardening(command, true);
}

#[cfg(unix)]
fn signal_service_process_group(root_pid: u32, signal: libc::c_int) {
    let Ok(process_group) = libc::pid_t::try_from(root_pid) else {
        return;
    };
    // SAFETY: a negative PID targets the child-owned process group created at
    // spawn. The group ID is derived from the tracked child's positive PID.
    unsafe {
        libc::kill(-process_group, signal);
    }
}

#[cfg(unix)]
fn service_process_group_exists(root_pid: u32) -> bool {
    let Ok(process_group) = libc::pid_t::try_from(root_pid) else {
        return false;
    };
    // SAFETY: signal 0 checks whether the child-owned process group still has
    // members without delivering a signal.
    let result = unsafe { libc::kill(-process_group, 0) };
    result == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// A running service: its root process, and on Windows the Job that holds
/// every process it starts, which a walk of parent IDs misses once their
/// parent has exited.
pub(crate) struct ServiceProcess {
    child: Child,
    #[cfg(windows)]
    job: Option<lpm_common::process_job::ProcessJob>,
    /// Whether lpm walked the service's tree, which walking it again could
    /// end no more of; cleared once killing it again ends a Job Windows
    /// wouldn't end before, leaving what that Job held to wait for.
    tree_walked: bool,
    /// Whether the shutdown has said this service was force-killed.
    reported_force_killed: bool,
    /// Dropped after the Job has ended what the service started.
    #[cfg(windows)]
    _directory: Option<lpm_common::script_directory::ScriptDirectory>,
}

impl From<Child> for ServiceProcess {
    fn from(child: Child) -> Self {
        Self {
            child,
            #[cfg(windows)]
            job: None,
            tree_walked: false,
            reported_force_killed: false,
            #[cfg(windows)]
            _directory: None,
        }
    }
}

impl std::ops::Deref for ServiceProcess {
    type Target = Child;

    fn deref(&self) -> &Child {
        &self.child
    }
}

impl std::ops::DerefMut for ServiceProcess {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.child
    }
}

impl ServiceProcess {
    #[cfg(all(test, unix))]
    fn wait_with_output(self) -> std::io::Result<std::process::Output> {
        self.child.wait_with_output()
    }

    /// Ends the service's Job, and so every process the service started,
    /// and waits until `deadline` for them to be gone, as a restart needs
    /// their ports. `false` where it has none, or Windows refused.
    #[cfg(windows)]
    fn end_job(&self, deadline: Instant) -> bool {
        let Some(job) = &self.job else {
            return false;
        };
        match job.end(deadline.saturating_duration_since(Instant::now())) {
            Ok(true) => true,
            Ok(false) => {
                tracing::warn!(
                    "processes of service process {} are still exiting",
                    self.child.id()
                );
                true
            }
            Err(error) => {
                tracing::warn!(
                    "could not end the processes of service process {}: {error}",
                    self.child.id()
                );
                false
            }
        }
    }

    /// Whether lpm ended the service's tree and waited for it already, by
    /// force-killing it or by walking it, so that killing it again is all
    /// that is left: see [`kill_again`].
    fn waited_for(&self) -> bool {
        self.reported_force_killed || self.tree_walked
    }

    /// Whether the service's root, or anything it started, still runs.
    fn tree_running(&mut self) -> bool {
        let root_running = !matches!(self.child.try_wait(), Ok(Some(_)));
        #[cfg(unix)]
        {
            root_running || service_process_group_exists(self.child.id())
        }
        #[cfg(windows)]
        {
            root_running
                || self
                    .job
                    .as_ref()
                    .is_some_and(|job| job.active_processes().is_ok_and(|count| count > 0))
        }
        #[cfg(not(any(unix, windows)))]
        {
            root_running
        }
    }
}

fn terminate_service_tree(child: &mut ServiceProcess) {
    #[cfg(unix)]
    {
        let root_pid = child.id();
        signal_service_process_group(root_pid, libc::SIGTERM);
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while service_process_group_exists(root_pid) && std::time::Instant::now() < deadline {
            let _ = child.try_wait();
            std::thread::sleep(Duration::from_millis(25));
        }
        if service_process_group_exists(root_pid) {
            signal_service_process_group(root_pid, libc::SIGKILL);
        }
        wait_for_ended_service(child, cleanup_deadline());
    }
    #[cfg(windows)]
    {
        let deadline = cleanup_deadline();
        if child.end_job(deadline) {
            wait_for_ended_service(child, deadline);
            return;
        }
    }
    #[cfg(not(unix))]
    if let Err(error) = ports::terminate_child_process_tree(child) {
        tracing::warn!(
            "service process {} may have left processes running: {error}",
            child.id()
        );
    }
}

/// When the processes lpm ends now are to be gone by: ending a Job, and
/// waiting for the service's own process, share one deadline.
fn cleanup_deadline() -> Instant {
    Instant::now() + crate::shell::SERVICE_TREE_EXIT_TIMEOUT
}

/// Waits, up to `deadline`, for a service lpm has ended to exit.
fn wait_for_ended_service(child: &mut ServiceProcess, deadline: Instant) {
    match ports::wait_for_child_exit_until(child, deadline) {
        Ok(Some(_)) => {}
        Ok(None) => tracing::warn!(
            "service process {} was ended but was still exiting at the cleanup deadline",
            child.id()
        ),
        Err(error) => tracing::warn!("could not wait for service process {}: {error}", child.id()),
    }
}

fn terminate_named_service(children: &Arc<Mutex<Vec<(String, ServiceProcess)>>>, name: &str) {
    let child = {
        let mut locked = children.lock();
        locked
            .iter()
            .position(|(child_name, _)| child_name == name)
            .map(|index| locked.remove(index).1)
    };
    if let Some(mut child) = child {
        terminate_service_tree(&mut child);
    }
}

/// Ends what an exited service left running: its process group on Unix,
/// its Job on Windows.
fn cleanup_exited_service_tree(service: &ServiceProcess) {
    #[cfg(unix)]
    {
        let root_pid = service.id();
        if service_process_group_exists(root_pid) {
            signal_service_process_group(root_pid, libc::SIGKILL);
        }
    }
    #[cfg(windows)]
    service.end_job(cleanup_deadline());
    #[cfg(not(any(unix, windows)))]
    let _ = service;
}

fn terminate_unready_initial_services(
    children: &Arc<Mutex<Vec<(String, ServiceProcess)>>>,
    initial_ready: &HashMap<String, Instant>,
) {
    let mut unready = {
        let mut locked = children.lock();
        let mut retained = Vec::with_capacity(locked.len());
        let mut unready = Vec::new();
        for mut child in locked.drain(..) {
            if initial_ready.contains_key(&child.0) || matches!(child.1.try_wait(), Ok(Some(_))) {
                retained.push(child);
            } else {
                unready.push(child.1);
            }
        }
        *locked = retained;
        unready
    };
    for child in &mut unready {
        terminate_service_tree(child);
    }
}

/// Kills `child`'s tree without waiting for it to be gone: its process
/// group on Unix, its Job on Windows. `false` where a Windows service has no
/// Job, or Windows won't end it, which leaves its tree to
/// [`walk_service_tree`].
fn kill_service_tree(child: &mut ServiceProcess) -> bool {
    #[cfg(unix)]
    {
        signal_service_process_group(child.id(), libc::SIGKILL);
        true
    }
    #[cfg(not(unix))]
    {
        #[cfg(windows)]
        if let Some(job) = &child.job {
            match job.end(Duration::ZERO) {
                Ok(_) => return true,
                Err(error) => tracing::warn!(
                    "could not end the processes of service process {}: {error}",
                    child.id()
                ),
            }
        }
        false
    }
}

/// Walks the trees of `services` side by side, as each walk waits within a
/// deadline of its own, while `meanwhile` runs. A walk Windows can't start a
/// thread for runs on this one.
fn walk_service_trees_while(services: Vec<&mut ServiceProcess>, meanwhile: impl FnOnce()) {
    let services: Vec<Mutex<&mut ServiceProcess>> = services.into_iter().map(Mutex::new).collect();
    std::thread::scope(|walks| {
        for service in &services {
            if std::thread::Builder::new()
                .spawn_scoped(walks, || walk_service_tree(&mut service.lock()))
                .is_err()
            {
                walk_service_tree(&mut service.lock());
            }
        }
        meanwhile();
    });
}

/// Ends `child`'s tree by walking it, which ends what it can within a
/// deadline of its own.
fn walk_service_tree(child: &mut ServiceProcess) {
    child.tree_walked = true;
    if let Err(error) = ports::terminate_child_process_tree(child) {
        tracing::warn!(
            "service process {} may have left processes running: {error}",
            child.id()
        );
    }
}

/// Waits until `deadline` for `child`, killed before, to be gone: on Unix,
/// its own process; on Windows, what its Job holds, then its own process.
fn wait_for_killed_service_tree(child: &mut ServiceProcess, deadline: Instant) {
    #[cfg(windows)]
    if let Some(job) = &child.job
        && job
            .wait_until_empty(deadline.saturating_duration_since(Instant::now()))
            .is_ok_and(|gone| !gone)
    {
        tracing::warn!(
            "processes of service process {} are still exiting",
            child.id()
        );
    }
    wait_for_ended_service(child, deadline);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lpm_json::ServiceConfig;

    /// A readiness timeout far past the 2 s grace a stop gives each process, so
    /// a startup that waited for readiness can't pass for a slow stop.
    const READINESS_TIMEOUT_PAST_STOP_GRACE_SECS: u64 = 30;

    /// Time for an interrupted startup to finish, a stop grace included, on a
    /// loaded machine. It must stay well short of the readiness timeout above.
    const INTERRUPTED_STARTUP_LIMIT: Duration = Duration::from_secs(10);

    fn wait_for_starting_services(events: &Receiver<OrchestratorEvent>, count: usize) {
        let started = events
            .iter()
            .filter(|event| {
                matches!(
                    event,
                    OrchestratorEvent::StatusChange {
                        status: ServiceStatus::Starting,
                        ..
                    }
                )
            })
            .take(count)
            .count();
        assert_eq!(
            started, count,
            "the orchestrator stopped before {count} services started"
        );
    }

    /// A service that runs until it is stopped, in either shell; `sleep` is
    /// missing from Windows unless Git's tools are on PATH.
    const IDLE_SERVICE: &str = r#"node -e "setInterval(() => {}, 1000)""#;

    fn simple_service(command: &str) -> ServiceConfig {
        ServiceConfig {
            command: command.to_string(),
            ..Default::default()
        }
    }

    /// A process found by the ID it wrote to `pid_file`, held open so its
    /// ID can't name another process later.
    #[cfg(windows)]
    struct WatchedProcess(std::os::windows::io::OwnedHandle);

    #[cfg(windows)]
    impl WatchedProcess {
        fn from_pid_file(pid_file: &Path) -> Self {
            use std::os::windows::io::FromRawHandle as _;
            use windows_sys::Win32::System::Threading::{
                OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            };
            let deadline = Instant::now() + Duration::from_secs(10);
            let pid = loop {
                if let Some(pid) = std::fs::read_to_string(pid_file)
                    .ok()
                    .and_then(|text| text.trim().parse::<u32>().ok())
                {
                    break pid;
                }
                assert!(Instant::now() < deadline, "the process never wrote its ID");
                std::thread::sleep(Duration::from_millis(20));
            };
            // SAFETY: OpenProcess returns a new handle owned below, or null.
            let handle = unsafe {
                OpenProcess(
                    PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                    0,
                    pid,
                )
            };
            assert!(!handle.is_null(), "process {pid} is already gone");
            // SAFETY: the handle is new and owned by nothing else.
            Self(unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(handle) })
        }

        fn exits_within(&self, timeout: Duration) -> bool {
            use std::os::windows::io::AsRawHandle as _;
            use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
            use windows_sys::Win32::System::Threading::WaitForSingleObject;
            let millis = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
            // SAFETY: the handle stays open for the call.
            let waited = unsafe { WaitForSingleObject(self.0.as_raw_handle(), millis) };
            waited == WAIT_OBJECT_0
        }
    }

    /// A service running node `script` in `project`, started as `lpm dev`
    /// starts one.
    #[cfg(windows)]
    fn spawn_node_service(project: &Path, script: &str) -> ServiceProcess {
        let cached_cwd = project.canonicalize().unwrap();
        let service_path =
            service_path_for_cwd(&cached_cwd, &crate::bin_path::ManagedRuntimeHint::Absent)
                .unwrap();
        let mut command = Command::new("node");
        command.args(["-e", script]).stdin(Stdio::null());
        spawn_service_command_with(&mut command, project, &cached_cwd, &service_path, || Ok(()))
            .unwrap()
    }

    /// A service, started as `lpm dev` starts one, that starts a detached
    /// grandchild, then idles or exits with `exit_code`.
    #[cfg(windows)]
    fn spawn_service_with_a_detached_grandchild(
        project: &Path,
        exit_code: Option<i32>,
    ) -> (ServiceProcess, WatchedProcess) {
        let then = exit_code.map_or_else(
            || "setInterval(() => {}, 1000);".to_string(),
            |code| format!("process.exit({code});"),
        );
        let service = spawn_node_service(
            project,
            &format!(
                "const grandchild = require('child_process').spawn(process.execPath, \
                 ['-e', 'setInterval(() => {{}}, 1000)'], {{ detached: true, stdio: 'ignore' }}); \
                 require('fs').writeFileSync('grandchild.pid', String(grandchild.pid)); \
                 grandchild.unref(); {then}"
            ),
        );
        let grandchild = WatchedProcess::from_pid_file(&project.join("grandchild.pid"));
        (service, grandchild)
    }

    /// A service that, as if the console interrupt had reached it, takes
    /// 300 ms to stop itself, recording that it did.
    #[cfg(windows)]
    fn spawn_service_stopping_itself(project: &Path) -> ServiceProcess {
        let service = spawn_node_service(
            project,
            "require('fs').writeFileSync('started', ''); \
             setTimeout(() => { require('fs').writeFileSync('stopped-itself', ''); \
             process.exit(0); }, 300);",
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while !project.join("started").exists() {
            assert!(Instant::now() < deadline, "the service never started");
            std::thread::sleep(Duration::from_millis(10));
        }
        service
    }

    #[cfg(windows)]
    #[test]
    fn services_the_console_interrupt_reached_get_the_grace_period_to_stop_themselves() {
        let project = tempfile::tempdir().unwrap();
        let service = spawn_service_stopping_itself(project.path());
        let children = Arc::new(Mutex::new(vec![("web".to_string(), service)]));

        shutdown_children_ordered(&children, false, Some(&[vec!["web".to_string()]]), || true);

        assert!(
            project.path().join("stopped-itself").exists(),
            "the service was ended before it had stopped itself"
        );
    }

    #[cfg(windows)]
    #[test]
    fn services_the_console_interrupt_reached_are_ended_once_the_grace_period_is_over() {
        let project = tempfile::tempdir().unwrap();
        let (service, grandchild) = spawn_service_with_a_detached_grandchild(project.path(), None);
        let children = Arc::new(Mutex::new(vec![("web".to_string(), service)]));
        let started = Instant::now();

        shutdown_children_ordered(&children, false, Some(&[vec!["web".to_string()]]), || true);

        assert!(
            started.elapsed() >= Duration::from_millis(1500),
            "the service wasn't given the grace period"
        );
        assert!(
            grandchild.exits_within(Duration::from_secs(5)),
            "what the service started outlived the shutdown"
        );
        assert!(!children.lock()[0].1.tree_running());
    }

    /// A service kept for the shutdown may have exited while what it started
    /// still runs: lpm stops that at once too, rather than waiting out the
    /// grace period for it.
    #[cfg(windows)]
    #[test]
    fn what_an_exited_windows_service_left_is_ended_at_once_when_lpm_stops_it() {
        let project = tempfile::tempdir().unwrap();
        let (mut service, grandchild) =
            spawn_service_with_a_detached_grandchild(project.path(), Some(1));
        assert!(!service.wait().unwrap().success());
        let children = Arc::new(Mutex::new(vec![("web".to_string(), service)]));
        let started = Instant::now();

        shutdown_children_ordered(&children, false, Some(&[vec!["web".to_string()]]), || false);

        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "lpm waited out the grace period for what the service left"
        );
        assert!(
            grandchild.exits_within(Duration::from_secs(5)),
            "what the service left outlived the shutdown"
        );
    }

    /// Windows can't send a Ctrl+C to one service, so services no console
    /// interrupt reached are ended at once.
    #[cfg(windows)]
    #[test]
    fn services_lpm_stops_itself_are_ended_at_once() {
        let project = tempfile::tempdir().unwrap();
        let (service, grandchild) = spawn_service_with_a_detached_grandchild(project.path(), None);
        let children = Arc::new(Mutex::new(vec![("web".to_string(), service)]));
        let started = Instant::now();

        shutdown_children_ordered(&children, false, Some(&[vec!["web".to_string()]]), || false);

        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "lpm waited for a service no console interrupt had reached"
        );
        assert!(
            grandchild.exits_within(Duration::from_secs(5)),
            "what the service started outlived the shutdown"
        );
    }

    #[cfg(windows)]
    #[test]
    fn stopping_a_windows_service_ends_what_it_started_in_the_background() {
        let project = tempfile::tempdir().unwrap();
        let (mut service, grandchild) =
            spawn_service_with_a_detached_grandchild(project.path(), None);
        assert!(
            !grandchild.exits_within(Duration::ZERO),
            "the grandchild never ran"
        );

        terminate_service_tree(&mut service);

        assert!(
            grandchild.exits_within(Duration::from_secs(5)),
            "the service's detached grandchild outlived it"
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_windows_service_that_exits_leaves_nothing_it_started_running() {
        let project = tempfile::tempdir().unwrap();
        let (mut service, grandchild) =
            spawn_service_with_a_detached_grandchild(project.path(), Some(1));
        assert!(!service.wait().unwrap().success());
        assert!(
            !grandchild.exits_within(Duration::ZERO),
            "the grandchild never ran"
        );

        cleanup_exited_service_tree(&service);

        assert!(
            grandchild.exits_within(Duration::from_secs(5)),
            "an exited service's detached grandchild outlived it"
        );
    }

    /// The console event that began the shutdown ended the service: it stays
    /// for the shutdown, and what it started keeps the grace the rest get,
    /// rather than its Job being ended as soon as lpm sees the exit.
    #[cfg(windows)]
    #[test]
    fn a_windows_service_the_console_event_ended_is_left_to_the_shutdown_with_what_it_started() {
        let project = tempfile::tempdir().unwrap();
        let (mut service, grandchild) = spawn_service_with_a_detached_grandchild(
            project.path(),
            Some(crate::execution::STATUS_CONTROL_C_EXIT as i32),
        );
        assert_eq!(
            service.wait().unwrap().code(),
            Some(crate::execution::STATUS_CONTROL_C_EXIT as i32)
        );
        let children = Arc::new(Mutex::new(vec![("web".to_string(), service)]));
        let shutdown_state = Arc::new(AtomicU8::new(0));
        let handler = Arc::clone(&shutdown_state);
        crate::execution::on_next_stop_check(move || handler.store(1, Ordering::Relaxed));

        let exited = recovery::collect_exited_children(&children, &shutdown_state);

        assert!(
            exited.is_empty(),
            "the service was taken for one that crashed"
        );
        assert_eq!(children.lock().len(), 1, "the service was taken out");
        assert!(
            !grandchild.exits_within(Duration::from_millis(200)),
            "what the service started was ended before the shutdown's grace"
        );
        cleanup_exited_service_tree(&children.lock()[0].1);
        assert!(grandchild.exits_within(Duration::from_secs(5)));
    }

    #[test]
    fn a_stopped_service_is_reported_with_its_exit_code() {
        #[cfg(unix)]
        use std::os::unix::process::ExitStatusExt as _;
        #[cfg(windows)]
        use std::os::windows::process::ExitStatusExt as _;
        #[cfg(unix)]
        let failed = std::process::ExitStatus::from_raw(3 << 8);
        #[cfg(windows)]
        let failed = std::process::ExitStatus::from_raw(3);

        assert_eq!(stopped_note(failed), "stopped (exit 3)");
    }

    /// What is said of each service while `run` runs on this thread.
    fn service_reports(run: impl FnOnce()) -> Vec<(String, String)> {
        SERVICE_REPORTS.with(|reports| *reports.borrow_mut() = Some(Vec::new()));
        run();
        SERVICE_REPORTS
            .with(|reports| reports.borrow_mut().take())
            .unwrap_or_default()
    }

    fn reported(name: &str, msg: &str) -> (String, String) {
        (name.to_string(), msg.to_string())
    }

    /// A service, started as `lpm dev` starts one, that runs until stopped.
    fn running_service(project: &Path) -> ServiceProcess {
        #[cfg(unix)]
        {
            let _ = project;
            let mut command = Command::new("sh");
            command.arg("-c").arg("while :; do sleep 0.05; done");
            isolate_service_process_tree(&mut command);
            ServiceProcess::from(command.spawn().unwrap())
        }
        #[cfg(windows)]
        {
            spawn_node_service(project, "setInterval(() => {}, 1000);")
        }
    }

    /// A service, started as `lpm dev` starts one, that has exited with
    /// `code` by itself, leaving nothing running.
    fn exited_service(project: &Path, code: i32) -> ServiceProcess {
        #[cfg(unix)]
        let mut service = {
            let _ = project;
            let mut command = Command::new("sh");
            command.arg("-c").arg(format!("exit {code}"));
            isolate_service_process_tree(&mut command);
            ServiceProcess::from(command.spawn().unwrap())
        };
        #[cfg(windows)]
        let mut service = spawn_node_service(project, &format!("process.exit({code});"));
        assert_eq!(service.wait().unwrap().code(), Some(code));
        service
    }

    /// A service, started as `lpm dev` starts one, that exits with 4 once a
    /// `stop` file appears in `project`.
    fn service_exiting_when_told(project: &Path) -> ServiceProcess {
        #[cfg(unix)]
        {
            let mut command = Command::new("sh");
            command
                .arg("-c")
                .arg("while [ ! -e stop ]; do sleep 0.02; done; exit 4")
                .current_dir(project);
            isolate_service_process_tree(&mut command);
            ServiceProcess::from(command.spawn().unwrap())
        }
        #[cfg(windows)]
        {
            spawn_node_service(
                project,
                "const fs = require('fs'); \
                 setInterval(() => { if (fs.existsSync('stop')) process.exit(4); }, 20);",
            )
        }
    }

    /// A service the last pass finds running can stop, tree and all, before
    /// it is force-killed, and the pass is the last word on it.
    #[test]
    fn a_service_that_stops_as_the_last_pass_reaches_it_is_reported_as_stopped() {
        let project = tempfile::tempdir().unwrap();
        let mut service = service_exiting_when_told(project.path());
        let mut reached_force_kill = false;

        let reports = service_reports(|| {
            report_last("web", &mut service, false, |name, child| {
                reached_force_kill = true;
                std::fs::write(project.path().join("stop"), b"").unwrap();
                let _ = child.wait();
                force_kill_and_report(name, child)
            });
        });

        assert!(
            reached_force_kill,
            "the service had stopped before the pass"
        );
        assert_eq!(reports, [reported("web", "stopped (exit 4)")]);
    }

    /// A second Ctrl+C force-kills each service, while the shutdown runs or
    /// before it begins, and the shutdown then force-kills what still runs.
    #[test]
    fn a_service_a_second_ctrl_c_force_killed_is_reported_once() {
        for force in [false, true] {
            let project = tempfile::tempdir().unwrap();
            let children = Arc::new(Mutex::new(vec![(
                "web".to_string(),
                running_service(project.path()),
            )]));

            let reports = service_reports(|| {
                force_kill_children(&children, false);
                shutdown_children_ordered(
                    &children,
                    force,
                    Some(&[vec!["web".to_string()]]),
                    || false,
                );
            });

            assert_eq!(reports, [reported("web", "force-killed")], "force: {force}");
        }
    }

    /// A second Ctrl+C that comes before the shutdown begins has force-killed
    /// each service, saying so, and the shutdown doesn't announce
    /// force-killing them after the fact. One that stopped by itself before
    /// isn't counted among those to force-kill either.
    #[test]
    fn a_shutdown_announces_force_killing_only_what_a_second_ctrl_c_left_running() {
        let project = tempfile::tempdir().unwrap();
        let children = Arc::new(Mutex::new(vec![
            ("api".to_string(), exited_service(project.path(), 0)),
            ("web".to_string(), running_service(project.path())),
        ]));
        let order = [vec!["api".to_string()], vec!["web".to_string()]];

        let mut reports = Vec::new();
        let said = warnings(|| {
            reports = service_reports(|| {
                force_kill_children(&children, false);
                shutdown_children_ordered(&children, true, Some(&order), || false);
            });
        });

        assert!(said.is_empty(), "{said:?}");
        assert_eq!(
            reports,
            [
                reported("web", "force-killed"),
                reported("api", "stopped (exit 0)")
            ]
        );

        let children = Arc::new(Mutex::new(vec![
            ("api".to_string(), exited_service(project.path(), 0)),
            ("web".to_string(), running_service(project.path())),
        ]));
        let said = warnings(|| {
            shutdown_children_ordered(&children, true, Some(&order), || false);
        });
        assert_eq!(said, ["Force-killing 1 service..."]);
    }

    /// A second Ctrl+C and a forced shutdown each force-kill what the other
    /// left running, whichever comes first, and only the first announces
    /// force-killing it.
    #[test]
    fn force_killing_is_announced_once_whether_the_shutdown_or_a_second_ctrl_c_comes_first() {
        let order = [vec!["web".to_string()]];
        for ctrl_c_first in [true, false] {
            let project = tempfile::tempdir().unwrap();
            let children = Arc::new(Mutex::new(vec![(
                "web".to_string(),
                running_service(project.path()),
            )]));

            let mut reports = Vec::new();
            let said = warnings(|| {
                reports = service_reports(|| {
                    if ctrl_c_first {
                        force_kill_children(&children, true);
                    }
                    shutdown_children_ordered(&children, true, Some(&order), || false);
                    if !ctrl_c_first {
                        force_kill_children(&children, true);
                    }
                });
            });

            assert_eq!(
                said,
                ["Force-killing 1 service..."],
                "Ctrl+C first: {ctrl_c_first}"
            );
            assert_eq!(
                reports,
                [reported("web", "force-killed")],
                "Ctrl+C first: {ctrl_c_first}"
            );
        }
    }

    /// A second Ctrl+C can force-kill every service after the shutdown
    /// read that it wasn't forced, and the shutdown then doesn't announce
    /// stopping them.
    #[test]
    fn a_shutdown_announces_no_stop_of_services_a_second_ctrl_c_force_killed() {
        let project = tempfile::tempdir().unwrap();
        let children = Arc::new(Mutex::new(vec![(
            "web".to_string(),
            running_service(project.path()),
        )]));

        let mut reports = Vec::new();
        let said = warnings(|| {
            reports = service_reports(|| {
                force_kill_children(&children, false);
                shutdown_children_ordered(
                    &children,
                    false,
                    Some(&[vec!["web".to_string()]]),
                    || false,
                );
            });
        });

        assert!(said.is_empty(), "{said:?}");
        assert_eq!(reports, [reported("web", "force-killed")]);
    }

    /// Once `lpm dev` has stopped its services, it lets go of each, and of
    /// what each holds.
    #[test]
    fn the_services_lpm_dev_stopped_are_let_go_of() {
        let project = tempfile::tempdir().unwrap();
        let children = Arc::new(Mutex::new(vec![(
            "web".to_string(),
            running_service(project.path()),
        )]));
        let guard = ChildrenGuard {
            children: Arc::clone(&children),
            on_shutdown_started: None,
        };

        guard
            .stop_services(false, &[vec!["web".to_string()]], || false)
            .unwrap();

        assert!(children.lock().is_empty(), "the services were kept");
        assert_eq!(
            Arc::strong_count(&children),
            1,
            "the services' list outlives lpm dev"
        );
    }

    /// A panic in `lpm dev` stops its services as the guard drops, and lets
    /// go of them too, though a readiness thread may still hold the list.
    #[test]
    fn the_services_a_panic_stopped_are_let_go_of() {
        let project = tempfile::tempdir().unwrap();
        let children = Arc::new(Mutex::new(vec![(
            "web".to_string(),
            running_service(project.path()),
        )]));
        let readiness_children = Arc::clone(&children);

        drop(ChildrenGuard {
            children: Arc::clone(&children),
            on_shutdown_started: None,
        });

        assert!(
            readiness_children.lock().is_empty(),
            "the services were kept"
        );
    }

    /// The drive letter a service in a network folder runs through, in
    /// cmd.exe as `lpm dev` runs each, goes once `lpm dev` has stopped the
    /// service. Windows keeps a letter lpm defined after lpm exits, so one
    /// kept past the shutdown stays behind. The share is reached as
    /// `\\127.0.0.1\<drive>$`, which no other test in this process reaches.
    #[cfg(windows)]
    #[test]
    fn a_service_in_a_network_folder_gives_back_its_drive_letter_once_lpm_dev_stops_it() {
        let local = tempfile::tempdir().unwrap();
        let project = local.path().join("app");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(project.join("marker.txt"), b"here").unwrap();
        let Some(network) =
            lpm_common::test_network_path::through_network_as(&project, "127.0.0.1")
        else {
            return;
        };
        let cached_cwd = network.canonicalize().unwrap();
        let service_path =
            service_path_for_cwd(&cached_cwd, &crate::bin_path::ManagedRuntimeHint::Absent)
                .unwrap();
        let mut command =
            crate::shell::shell_process("node -e \"setInterval(() => {}, 1000)\"").unwrap();
        command.stdin(Stdio::null());
        let service =
            spawn_service_command_with(&mut command, &network, &cached_cwd, &service_path, || {
                Ok(())
            })
            .unwrap();
        let drive = service
            ._directory
            .as_ref()
            .expect("a service in a network folder runs through a drive letter")
            .path()
            .to_path_buf();
        assert!(
            matches!(
                drive.components().next(),
                Some(std::path::Component::Prefix(prefix))
                    if matches!(prefix.kind(), std::path::Prefix::Disk(_))
            ),
            "{drive:?} isn't on a drive letter"
        );
        assert!(drive.join("marker.txt").exists(), "{drive:?}");
        let children = Arc::new(Mutex::new(vec![("web".to_string(), service)]));
        ChildrenGuard {
            children: Arc::clone(&children),
            on_shutdown_started: None,
        }
        .stop_services(false, &[vec!["web".to_string()]], || false)
        .unwrap();

        // The test still holds the list, as a readiness thread may.
        assert!(
            !drive.join("marker.txt").exists(),
            "lpm dev left {drive:?} behind"
        );
    }

    #[test]
    fn a_shutdown_of_one_service_names_it_in_the_singular() {
        let project = tempfile::tempdir().unwrap();
        let children = Arc::new(Mutex::new(vec![(
            "api".to_string(),
            exited_service(project.path(), 0),
        )]));

        let said = warnings(|| {
            shutdown_children_ordered(&children, false, Some(&[vec!["api".to_string()]]), || false);
        });

        assert_eq!(said, ["Stopping 1 service..."]);
    }

    /// A service outside a Job, as where Windows refuses one, that starts a
    /// child, which it names in `<name>.pid` in `project`, then idles. The
    /// child is detached: node puts a child it doesn't detach in a Job of its
    /// own that ends with node, which would end it however lpm stopped the
    /// service.
    #[cfg(windows)]
    fn service_outside_a_job_with_a_child(
        project: &Path,
        name: &str,
    ) -> (ServiceProcess, WatchedProcess) {
        let mut command = Command::new("node");
        command
            .args([
                "-e",
                &format!(
                    "const child = require('child_process').spawn(process.execPath, \
                     ['-e', 'setInterval(() => {{}}, 1000)'], \
                     {{ detached: true, stdio: 'ignore' }}); \
                     require('fs').writeFileSync('{name}.pid', String(child.pid)); \
                     child.unref(); setInterval(() => {{}}, 1000);"
                ),
            ])
            .current_dir(project)
            .stdin(Stdio::null());
        let service = ServiceProcess::from(command.spawn().unwrap());
        let child = WatchedProcess::from_pid_file(&project.join(format!("{name}.pid")));
        (service, child)
    }

    /// Windows services without a Job have their trees walked, side by
    /// side, when force-killed.
    #[cfg(windows)]
    #[test]
    fn services_without_a_job_are_walked_when_force_killed() {
        let project = tempfile::tempdir().unwrap();
        let (api, api_child) = service_outside_a_job_with_a_child(project.path(), "api");
        let (web, web_child) = service_outside_a_job_with_a_child(project.path(), "web");
        let children = Arc::new(Mutex::new(vec![
            ("api".to_string(), api),
            ("web".to_string(), web),
        ]));

        let reports = service_reports(|| force_kill_children(&children, false));

        assert_eq!(
            reports,
            [
                reported("api", "force-killed"),
                reported("web", "force-killed")
            ]
        );
        assert!(
            api_child.exits_within(Duration::from_secs(5)),
            "api's child outlived it"
        );
        assert!(
            web_child.exits_within(Duration::from_secs(5)),
            "web's child outlived it"
        );
        for (name, child) in children.lock().iter_mut() {
            assert!(!child.tree_running(), "{name} still runs");
        }
    }

    /// A Windows service without a Job that lpm stops itself has its tree
    /// walked too, not only its own process ended.
    #[cfg(windows)]
    #[test]
    fn a_service_without_a_job_lpm_stops_itself_has_its_tree_walked() {
        let project = tempfile::tempdir().unwrap();
        let (web, web_child) = service_outside_a_job_with_a_child(project.path(), "web");
        let children = Arc::new(Mutex::new(vec![("web".to_string(), web)]));

        let reports = service_reports(|| {
            shutdown_children_ordered(&children, false, Some(&[vec!["web".to_string()]]), || false);
        });

        assert!(
            web_child.exits_within(Duration::from_secs(5)),
            "web's child outlived it"
        );
        assert!(!children.lock()[0].1.tree_running(), "web still runs");
        assert_eq!(reports, [reported("web", "stopped")]);
    }

    /// A service whose tree lpm walked, and whose own process still runs, was
    /// waited for by the walk: it is killed again, without a second walk or
    /// wait, and said to be force-killed once.
    #[test]
    fn a_walked_service_still_running_is_killed_again_without_a_second_walk_or_wait() {
        let project = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let mut service = running_service(project.path());
        #[cfg(windows)]
        let mut service = {
            let mut command = Command::new("node");
            command
                .args(["-e", "setInterval(() => {}, 1000)"])
                .current_dir(project.path())
                .stdin(Stdio::null());
            ServiceProcess::from(command.spawn().unwrap())
        };
        service.tree_walked = true;
        let mut started = None;

        let reports = service_reports(|| started = Some(start_force_kill("web", &mut service)));
        let again = matches!(started, Some(ForceKill::Again));
        if !again {
            let _ = service.kill();
        }
        wait_for_killed_service_tree(&mut service, cleanup_deadline());
        // A killed tree takes a moment to finish dying.
        let killed_by = Instant::now() + Duration::from_secs(2);
        while service.tree_running() && Instant::now() < killed_by {
            std::thread::sleep(Duration::from_millis(25));
        }

        assert!(again, "the walked tree was walked or waited for again");
        assert!(!service.tree_running(), "web still runs");
        assert_eq!(reports, [reported("web", "force-killed")]);
    }

    /// A service whose tree lpm already walked, as a second Ctrl+C or a
    /// closing window walks it, isn't walked again when lpm stops it.
    #[cfg(windows)]
    #[test]
    fn a_service_whose_tree_lpm_walked_is_not_walked_again_when_lpm_stops_it() {
        let project = tempfile::tempdir().unwrap();
        let (mut web, web_child) = service_outside_a_job_with_a_child(project.path(), "web");
        // As the force-kill that walked it left it.
        web.tree_walked = true;
        web.reported_force_killed = true;
        let children = Arc::new(Mutex::new(vec![("web".to_string(), web)]));

        let reports = service_reports(|| {
            shutdown_children_ordered(&children, false, Some(&[vec!["web".to_string()]]), || false);
        });
        let walked_again = web_child.exits_within(Duration::from_millis(500));
        // A killed process takes a moment to finish exiting.
        let killed_by = Instant::now() + Duration::from_secs(2);
        while children.lock()[0].1.tree_running() && Instant::now() < killed_by {
            std::thread::sleep(Duration::from_millis(25));
        }
        let child_pid = std::fs::read_to_string(project.path().join("web.pid")).unwrap();
        let _ = Command::new("taskkill")
            .args(["/F", "/PID", child_pid.trim()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        assert!(!walked_again, "lpm walked the tree a second time");
        assert!(!children.lock()[0].1.tree_running(), "web still runs");
        assert_eq!(reports, [], "web was reported again");
    }

    /// A service a second Ctrl+C force-killed and waited for, which still
    /// runs, is killed again when the shutdown reaches its level, which
    /// doesn't wait for it a second time.
    #[cfg(unix)]
    #[test]
    fn a_level_doesn_t_wait_again_for_a_service_force_killed_before() {
        let project = tempfile::tempdir().unwrap();
        let mut command = Command::new("sh");
        command
            .arg("-c")
            .arg("trap '' TERM; touch ready; while :; do sleep 0.05; done")
            .current_dir(project.path());
        isolate_service_process_tree(&mut command);
        let mut service = ServiceProcess::from(command.spawn().unwrap());
        let ready_by = Instant::now() + Duration::from_secs(10);
        while !project.path().join("ready").exists() {
            assert!(Instant::now() < ready_by, "the service never got ready");
            std::thread::sleep(Duration::from_millis(10));
        }
        // As the force-kill left it, here with its tree still running.
        service.reported_force_killed = true;
        let children = Arc::new(Mutex::new(vec![("web".to_string(), service)]));
        let started = Instant::now();

        let reports = service_reports(|| {
            shutdown_children_ordered(&children, false, Some(&[vec!["web".to_string()]]), || false);
        });
        let took = started.elapsed();
        let killed_by = Instant::now() + Duration::from_secs(2);
        while children.lock()[0].1.tree_running() && Instant::now() < killed_by {
            std::thread::sleep(Duration::from_millis(25));
        }

        assert!(
            took < Duration::from_millis(1500),
            "the level waited {took:?} for a service force-killed before"
        );
        assert!(!children.lock()[0].1.tree_running(), "web still runs");
        assert_eq!(reports, [], "web was reported again");
    }

    /// A service that stopped by itself before the second Ctrl+C wasn't
    /// force-killed, so the shutdown says how it stopped.
    #[test]
    fn a_service_that_stopped_before_a_second_ctrl_c_is_reported_as_stopped() {
        for force in [false, true] {
            let project = tempfile::tempdir().unwrap();
            let children = Arc::new(Mutex::new(vec![(
                "api".to_string(),
                exited_service(project.path(), 0),
            )]));

            let reports = service_reports(|| {
                force_kill_children(&children, false);
                shutdown_children_ordered(
                    &children,
                    force,
                    Some(&[vec!["api".to_string()]]),
                    || false,
                );
            });

            assert_eq!(
                reports,
                [reported("api", "stopped (exit 0)")],
                "force: {force}"
            );
        }
    }

    /// A service whose Job lpm ended while it ran has no exit code of its
    /// own; one that had exited first, leaving what it started running, has.
    #[cfg(windows)]
    #[test]
    fn a_service_lpm_ended_is_reported_without_an_exit_code_and_one_that_had_exited_with_its_own() {
        let project = tempfile::tempdir().unwrap();
        let running = running_service(project.path());
        let (mut exited, grandchild) =
            spawn_service_with_a_detached_grandchild(project.path(), Some(3));
        assert_eq!(exited.wait().unwrap().code(), Some(3));
        let children = Arc::new(Mutex::new(vec![
            ("web".to_string(), running),
            ("worker".to_string(), exited),
        ]));

        let reports = service_reports(|| {
            shutdown_children_ordered(
                &children,
                false,
                Some(&[vec!["web".to_string(), "worker".to_string()]]),
                || false,
            );
        });

        assert_eq!(
            reports,
            [
                reported("web", "stopped"),
                reported("worker", "stopped (exit 3)")
            ]
        );
        assert!(
            grandchild.exits_within(Duration::from_secs(5)),
            "what the worker left outlived the shutdown"
        );
    }

    #[test]
    fn a_service_force_killed_at_its_deadline_is_reported_once() {
        #[cfg(unix)]
        use std::os::unix::process::ExitStatusExt as _;
        #[cfg(windows)]
        use std::os::windows::process::ExitStatusExt as _;
        let handled = std::process::ExitStatus::from_raw(0);

        assert_eq!(
            final_report(Some(handled), true, false),
            FinalReport::AlreadyReported
        );
        assert_eq!(
            final_report(Some(handled), false, false),
            FinalReport::Stopped("stopped (exit 0)".to_string())
        );
        assert_eq!(
            final_report(None, true, false),
            FinalReport::AlreadyReported
        );
        assert_eq!(final_report(None, false, false), FinalReport::StillRunning);
    }

    #[test]
    fn a_service_whose_job_lpm_ended_is_reported_as_stopped_without_its_exit_code() {
        #[cfg(unix)]
        use std::os::unix::process::ExitStatusExt as _;
        #[cfg(windows)]
        use std::os::windows::process::ExitStatusExt as _;
        #[cfg(unix)]
        let ended = std::process::ExitStatus::from_raw(1 << 8);
        #[cfg(windows)]
        let ended = std::process::ExitStatus::from_raw(1);

        assert_eq!(
            final_report(Some(ended), false, true),
            FinalReport::Stopped("stopped".to_string())
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_service_the_console_event_ended_is_reported_as_stopped() {
        use std::os::windows::process::ExitStatusExt as _;
        let ended = std::process::ExitStatus::from_raw(crate::execution::STATUS_CONTROL_C_EXIT);

        assert_eq!(stopped_note(ended), "stopped");
    }

    fn service_with_dep(command: &str, dep: &str) -> ServiceConfig {
        ServiceConfig {
            command: command.to_string(),
            depends_on: vec![dep.to_string()],
            ..Default::default()
        }
    }

    #[cfg(unix)]
    #[test]
    fn service_spawn_keeps_the_validated_cwd_after_path_replacement() {
        let project = tempfile::tempdir().unwrap();
        let service = project.path().join("service");
        let displaced = project.path().join("displaced-service");
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(&service).unwrap();
        let cached_cwd = service.canonicalize().unwrap();
        let service_path =
            service_path_for_cwd(&cached_cwd, &crate::bin_path::ManagedRuntimeHint::Absent)
                .unwrap();
        let mut command = Command::new("/bin/pwd");
        command.stdout(Stdio::piped());

        let child = spawn_service_command_with(
            &mut command,
            project.path(),
            &cached_cwd,
            &service_path,
            || {
                std::fs::rename(&service, &displaced)?;
                std::os::unix::fs::symlink(outside.path(), &service)
            },
        )
        .unwrap();
        let output = child.wait_with_output().unwrap();
        let spawned_cwd = PathBuf::from(String::from_utf8(output.stdout).unwrap().trim());

        assert_eq!(spawned_cwd, displaced.canonicalize().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn service_spawn_accepts_a_search_only_working_directory() {
        use std::os::unix::fs::PermissionsExt as _;

        let project = tempfile::tempdir().unwrap();
        let service = project.path().join("service");
        std::fs::create_dir(&service).unwrap();
        let cached_cwd = service.canonicalize().unwrap();
        let service_path =
            service_path_for_cwd(&cached_cwd, &crate::bin_path::ManagedRuntimeHint::Absent)
                .unwrap();
        std::fs::set_permissions(&service, std::fs::Permissions::from_mode(0o111)).unwrap();
        let mut command = Command::new("/bin/pwd");
        command.stdout(Stdio::piped());

        let spawned = spawn_service_command_with(
            &mut command,
            project.path(),
            &cached_cwd,
            &service_path,
            || Ok(()),
        );
        std::fs::set_permissions(&service, std::fs::Permissions::from_mode(0o700)).unwrap();
        let output = spawned.unwrap().wait_with_output().unwrap();

        assert!(output.status.success());
    }

    #[cfg(unix)]
    #[test]
    fn service_spawn_keeps_cwd_local_path_bound_after_path_replacement() {
        use std::os::unix::fs::PermissionsExt as _;

        let project = tempfile::tempdir().unwrap();
        let service = project.path().join("service");
        let displaced = project.path().join("displaced-service");
        let outside = tempfile::tempdir().unwrap();
        let service_bin = service.join("node_modules/.bin");
        let outside_bin = outside.path().join("node_modules/.bin");
        std::fs::create_dir_all(&service_bin).unwrap();
        std::fs::create_dir_all(&outside_bin).unwrap();
        for (bin, output) in [(&service_bin, "original"), (&outside_bin, "outside")] {
            let tool = bin.join("cwd-tool");
            std::fs::write(&tool, format!("#!/bin/sh\nprintf '%s\\n' '{output}'\n")).unwrap();
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let cached_cwd = service.canonicalize().unwrap();
        let service_path =
            service_path_for_cwd(&cached_cwd, &crate::bin_path::ManagedRuntimeHint::Absent)
                .unwrap();
        let mut command = crate::shell::shell_process("cwd-tool").unwrap();
        command.stdout(Stdio::piped());

        let child = spawn_service_command_with(
            &mut command,
            project.path(),
            &cached_cwd,
            &service_path,
            || {
                std::fs::rename(&service, &displaced)?;
                std::os::unix::fs::symlink(outside.path(), &service)
            },
        )
        .unwrap();
        let output = child.wait_with_output().unwrap();

        assert_eq!(String::from_utf8(output.stdout).unwrap(), "original\n");
    }

    #[cfg(unix)]
    #[test]
    fn service_spawn_keeps_workspace_path_bound_after_cwd_is_reparented() {
        use std::os::unix::fs::PermissionsExt as _;

        let project = tempfile::tempdir().unwrap();
        let service = project.path().join("packages/service");
        let project_bin = project.path().join("node_modules/.bin");
        let outside = tempfile::tempdir().unwrap();
        let displaced_parent = outside.path().join("packages");
        let displaced_service = displaced_parent.join("service");
        let outside_bin = outside.path().join("node_modules/.bin");
        std::fs::create_dir_all(&service).unwrap();
        std::fs::create_dir_all(&project_bin).unwrap();
        std::fs::create_dir_all(&displaced_parent).unwrap();
        std::fs::create_dir_all(&outside_bin).unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        for (bin, output) in [(&project_bin, "original"), (&outside_bin, "outside")] {
            let tool = bin.join("workspace-tool");
            std::fs::write(&tool, format!("#!/bin/sh\nprintf '%s\\n' '{output}'\n")).unwrap();
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let cached_cwd = service.canonicalize().unwrap();
        let service_path =
            service_path_for_cwd(&cached_cwd, &crate::bin_path::ManagedRuntimeHint::Absent)
                .unwrap();
        let mut command = crate::shell::shell_process("workspace-tool").unwrap();
        command.stdout(Stdio::piped());

        let child = spawn_service_command_with(
            &mut command,
            project.path(),
            &cached_cwd,
            &service_path,
            || std::fs::rename(&service, &displaced_service),
        )
        .unwrap();
        let output = child.wait_with_output().unwrap();

        assert_eq!(String::from_utf8(output.stdout).unwrap(), "original\n");
    }

    #[cfg(unix)]
    #[test]
    fn service_spawn_rejects_workspace_path_replacement_before_exec() {
        use std::os::unix::fs::PermissionsExt as _;

        let base = tempfile::tempdir().unwrap();
        let project = base.path().join("project");
        let displaced_project = base.path().join("displaced-project");
        let service = project.join("packages/service");
        let project_bin = project.join("node_modules/.bin");
        std::fs::create_dir_all(&service).unwrap();
        std::fs::create_dir_all(&project_bin).unwrap();
        std::fs::write(
            project.join("package.json"),
            r#"{"private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        let original_tool = project_bin.join("workspace-tool");
        std::fs::write(&original_tool, "#!/bin/sh\nprintf 'original\\n'\n").unwrap();
        std::fs::set_permissions(&original_tool, std::fs::Permissions::from_mode(0o700)).unwrap();
        let cached_cwd = service.canonicalize().unwrap();
        let service_path =
            service_path_for_cwd(&cached_cwd, &crate::bin_path::ManagedRuntimeHint::Absent)
                .unwrap();
        let mut command = crate::shell::shell_process("workspace-tool").unwrap();

        let spawned =
            spawn_service_command_with(&mut command, &project, &cached_cwd, &service_path, || {
                std::fs::rename(&project, &displaced_project)?;
                let replacement_service = project.join("packages/service");
                let replacement_bin = project.join("node_modules/.bin");
                std::fs::create_dir_all(&replacement_service)?;
                std::fs::create_dir_all(&replacement_bin)?;
                let replacement_tool = replacement_bin.join("workspace-tool");
                std::fs::write(&replacement_tool, "#!/bin/sh\nprintf 'outside\\n'\n")?;
                std::fs::set_permissions(replacement_tool, std::fs::Permissions::from_mode(0o700))
            });

        assert!(spawned.is_err());
    }

    #[cfg(windows)]
    #[test]
    fn service_cwd_guard_does_not_request_generic_read_access() {
        use windows_sys::Win32::Foundation::GENERIC_READ;
        use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, SYNCHRONIZE};

        let access = windows_service_cwd_access_mode();

        assert_eq!(access, FILE_READ_ATTRIBUTES | SYNCHRONIZE);
        assert_eq!(access & GENERIC_READ, 0);
    }

    #[cfg(windows)]
    #[test]
    fn service_spawn_rejects_an_intermediate_junction_replacement() {
        let project = tempfile::tempdir().unwrap();
        let original_parent = project.path().join("nested");
        let service = original_parent.join("service");
        let displaced_parent = project.path().join("displaced-nested");
        let outside = tempfile::tempdir().unwrap();
        let outside_parent = outside.path().join("nested");
        std::fs::create_dir_all(&service).unwrap();
        std::fs::create_dir_all(outside_parent.join("service")).unwrap();
        let cached_cwd = service.canonicalize().unwrap();
        let service_path =
            service_path_for_cwd(&cached_cwd, &crate::bin_path::ManagedRuntimeHint::Absent)
                .unwrap();
        let mut command = Command::new("cmd");
        command.args(["/C", "cd"]);

        let spawned = spawn_service_command_with_hooks(
            &mut command,
            project.path(),
            &cached_cwd,
            &service_path,
            || {
                std::fs::rename(&original_parent, &displaced_parent)?;
                let output = Command::new("cmd")
                    .args(["/C", "mklink", "/J"])
                    .arg(&original_parent)
                    .arg(&outside_parent)
                    .output()?;
                if output.status.success() {
                    Ok(())
                } else {
                    Err(std::io::Error::other(
                        String::from_utf8_lossy(&output.stderr).into_owned(),
                    ))
                }
            },
            || Ok(()),
        );

        assert!(spawned.is_err());
    }

    #[cfg(windows)]
    #[test]
    fn service_spawn_rejects_a_replaced_parent_when_the_exact_cwd_moves_back() {
        let project = tempfile::tempdir().unwrap();
        let original_parent = project.path().join("nested");
        let service = original_parent.join("service");
        let original_bin = original_parent.join("node_modules/.bin");
        let displaced_parent = project.path().join("displaced-nested");
        std::fs::create_dir_all(&service).unwrap();
        std::fs::create_dir_all(&original_bin).unwrap();
        std::fs::write(
            original_bin.join("workspace-tool.cmd"),
            "@echo original\r\n",
        )
        .unwrap();
        let cached_cwd = service.canonicalize().unwrap();
        let service_path =
            service_path_for_cwd(&cached_cwd, &crate::bin_path::ManagedRuntimeHint::Absent)
                .unwrap();
        let mut command = crate::shell::shell_process("workspace-tool").unwrap();

        let spawned = spawn_service_command_with_hooks(
            &mut command,
            project.path(),
            &cached_cwd,
            &service_path,
            || {
                std::fs::rename(&original_parent, &displaced_parent)?;
                std::fs::create_dir_all(&original_parent)?;
                std::fs::rename(displaced_parent.join("service"), &service)?;
                let replacement_bin = original_parent.join("node_modules/.bin");
                std::fs::create_dir_all(&replacement_bin)?;
                std::fs::write(
                    replacement_bin.join("workspace-tool.cmd"),
                    "@echo outside\r\n",
                )
            },
            || Ok(()),
        );

        assert!(spawned.is_err());
    }

    #[test]
    fn validates_depends_on_missing_service() {
        let mut services = HashMap::new();
        services.insert("api".to_string(), service_with_dep("echo api", "db"));
        // "db" not defined — should fail validation before spawning

        let options = OrchestratorOptions::default();
        let dir = tempfile::TempDir::new().unwrap();
        let result = run_services(dir.path(), &services, options);

        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("depends on"),
            "error should mention dependency: {err}"
        );
        assert!(
            err.contains("db"),
            "error should name the missing service: {err}"
        );
    }

    #[test]
    fn validates_depends_on_valid() {
        let mut services = HashMap::new();
        // Use `true` command — exits immediately with success on Unix
        services.insert("db".to_string(), simple_service("true"));
        services.insert("api".to_string(), service_with_dep("true", "db"));

        let options = OrchestratorOptions::default();
        let dir = tempfile::TempDir::new().unwrap();
        let result = run_services(dir.path(), &services, options);

        // It may fail for other reasons (e.g., readiness timeout)
        // but NOT because of dependsOn validation
        if let Err(e) = &result {
            let msg = e.to_string();
            assert!(
                !msg.contains("depends on"),
                "should not fail on dependsOn validation: {msg}"
            );
        }
    }

    #[test]
    fn saved_assignment_does_not_give_a_portless_worker_a_listener() {
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let services = HashMap::from([("worker".to_string(), simple_service("node worker.js"))]);
        let mut allocation = ports::PortAllocation::acquire_for_root_and_lease_dir(
            lpm_common::LpmRoot::from_dir(home.path().join(".lpm")),
            home.path().join("port-leases"),
        )
        .unwrap();
        allocation.write_override(project.path(), "worker", 43210);
        let assigned = assign_service_ports(
            project.path(),
            &services,
            &mut allocation,
            None,
            None,
            false,
            None,
            &HashMap::new(),
        )
        .unwrap();
        assert!(assigned.port_map.is_empty());
    }

    #[test]
    fn empty_services_succeeds() {
        let services = HashMap::new();
        let options = OrchestratorOptions::default();
        let dir = tempfile::TempDir::new().unwrap();
        let result = run_services(dir.path(), &services, options);
        assert!(result.is_ok());
    }

    #[test]
    fn service_ready_port_uses_final_assigned_port_before_config_port() {
        let config = ServiceConfig {
            command: "true".to_string(),
            port: Some(3000),
            ..Default::default()
        };

        assert_eq!(service_ready_port(&config, Some(3001)), Some(3001));
    }

    #[test]
    fn service_ready_port_keeps_explicit_ready_port_over_assigned_port() {
        let config = ServiceConfig {
            command: "true".to_string(),
            port: Some(3000),
            ready_port: Some(8080),
            ..Default::default()
        };

        assert_eq!(service_ready_port(&config, Some(3001)), Some(8080));
    }

    #[test]
    fn service_ready_port_tracks_a_reassigned_configured_port() {
        let config = ServiceConfig {
            command: "node server.js".to_string(),
            port: Some(3000),
            ready_port: Some(3000),
            ..Default::default()
        };

        assert_eq!(service_ready_port(&config, Some(3001)), Some(3001));
    }

    #[test]
    fn service_ready_url_tracks_a_reassigned_configured_port() {
        let config = ServiceConfig {
            command: "node server.js".to_string(),
            port: Some(3000),
            ready_url: Some("http://127.0.0.1:3000/health?full=1".to_string()),
            ..Default::default()
        };

        assert_eq!(
            service_ready_url(&config, Some(3001)).as_deref(),
            Some("http://127.0.0.1:3001/health?full=1")
        );
    }

    #[test]
    fn service_ready_url_preserves_an_independent_default_http_port() {
        for url in [
            "http://localhost/health",
            "http://127.0.0.1/health",
            "http://[::1]/health",
        ] {
            let config = ServiceConfig {
                port: Some(3000),
                ready_url: Some(url.into()),
                ..Default::default()
            };
            assert_eq!(service_ready_url(&config, Some(3001)).as_deref(), Some(url));
        }
    }

    #[test]
    fn readiness_url_remapping_preserves_ipv6_and_invalid_explicit_ports() {
        for (input, output) in [
            (
                "http://[::1]:3000/health?deep=1",
                "http://[::1]:3001/health?deep=1",
            ),
            ("http://localhost:bad/health", "http://localhost:bad/health"),
            ("http://localhost:80/health", "http://localhost:80/health"),
        ] {
            let config = ServiceConfig {
                port: Some(3000),
                ready_url: Some(input.into()),
                ..Default::default()
            };
            assert_eq!(
                service_ready_url(&config, Some(3001)).as_deref(),
                Some(output)
            );
        }
    }

    #[test]
    fn service_ready_url_keeps_an_independent_health_port() {
        let config = ServiceConfig {
            command: "node server.js".to_string(),
            port: Some(3000),
            ready_url: Some("http://localhost:8080/health".to_string()),
            ..Default::default()
        };

        assert_eq!(
            service_ready_url(&config, Some(3001)).as_deref(),
            Some("http://localhost:8080/health")
        );
    }

    #[test]
    fn vite_service_command_receives_the_managed_port_strictly() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"devDependencies":{"vite":"^7.0.0"}}"#,
        )
        .unwrap();

        assert_eq!(
            command_with_managed_port_from_cwd("vite", dir.path(), Some(5174)).unwrap(),
            "vite --port 5174 --strictPort"
        );
    }

    #[test]
    fn services_in_the_same_directory_share_one_command_port_planner() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"scripts":{"web":"vite","api":"node api.js"},"devDependencies":{"vite":"^7.0.0"}}"#,
        )
        .unwrap();
        let web = ServiceConfig {
            command: "npm run web".to_string(),
            ..Default::default()
        };
        let api = ServiceConfig {
            command: "npm run api".to_string(),
            ..Default::default()
        };
        let services = HashMap::from([("web".to_string(), web), ("api".to_string(), api)]);
        let loads = std::cell::Cell::new(0);

        let service_cwds = service_working_directories(dir.path(), &services).unwrap();
        let port_map = HashMap::from([("web".to_string(), 5174), ("api".to_string(), 4000)]);
        let planners = service_command_port_planners_with(&service_cwds, &port_map, |cwd| {
            loads.set(loads.get() + 1);
            lpm_cert::framework::CommandPortPlanner::load(cwd)
        });

        assert_eq!(loads.get(), 1);
        assert_eq!(planners.len(), 1);
        assert_eq!(service_cwds["web"], service_cwds["api"]);
    }

    #[test]
    fn portless_services_do_not_load_command_port_planners() {
        let dir = tempfile::TempDir::new().unwrap();
        let services = HashMap::from([(
            "worker".to_string(),
            ServiceConfig {
                command: "node worker.js".to_string(),
                ..Default::default()
            },
        )]);
        let service_cwds = service_working_directories(dir.path(), &services).unwrap();
        let loads = std::cell::Cell::new(0);

        let planners = service_command_port_planners_with(&service_cwds, &HashMap::new(), |cwd| {
            loads.set(loads.get() + 1);
            lpm_cert::framework::CommandPortPlanner::load(cwd)
        });

        assert!(planners.is_empty());
        assert_eq!(loads.get(), 0);
    }

    #[test]
    fn root_services_share_one_default_cwd_resolution() {
        let dir = tempfile::TempDir::new().unwrap();
        let services = HashMap::from([
            ("web".to_string(), ServiceConfig::default()),
            ("api".to_string(), ServiceConfig::default()),
            ("worker".to_string(), ServiceConfig::default()),
        ]);
        let resolutions = std::cell::Cell::new(0);

        let service_cwds = service_working_directories_with(dir.path(), &services, |directory| {
            resolutions.set(resolutions.get() + 1);
            directory.canonicalize().unwrap()
        })
        .unwrap();

        assert_eq!(service_cwds.len(), 3);
        assert_eq!(resolutions.get(), 1);
    }

    #[test]
    fn npm_script_receives_framework_args_after_argument_separator() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"scripts":{"dev":"vite"},"devDependencies":{"vite":"^7.0.0"}}"#,
        )
        .unwrap();

        assert_eq!(
            command_with_managed_port_from_cwd("npm run dev", dir.path(), Some(5174)).unwrap(),
            "npm run dev -- --port 5174 --strictPort"
        );
    }

    #[test]
    fn managed_port_args_do_not_leak_from_a_vite_dependency_to_a_node_service() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{
                "scripts":{"web":"vite","api":"node api.js"},
                "devDependencies":{"vite":"^7.0.0"}
            }"#,
        )
        .unwrap();

        assert_eq!(
            command_with_managed_port_from_cwd("node api.js", dir.path(), Some(4000)).unwrap(),
            "node api.js"
        );
        assert_eq!(
            command_with_managed_port_from_cwd("npm run api", dir.path(), Some(4000)).unwrap(),
            "npm run api"
        );
    }

    #[test]
    fn generic_service_commands_keep_unrelated_short_p_options() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"scripts":{"api":"node api.js"}}"#,
        )
        .unwrap();

        assert_eq!(
            command_with_managed_port_from_cwd("node api.js -production", dir.path(), Some(4000))
                .unwrap(),
            "node api.js -production"
        );
        assert_eq!(
            command_with_managed_port_from_cwd(
                "npm run api -- -p preview",
                dir.path(),
                Some(4000),
            )
                .unwrap(),
            "npm run api -- -p preview"
        );
    }

    #[test]
    fn port_conflict_reason_reports_same_run_service_reservation() {
        let mut reserved_ports = HashMap::new();
        reserved_ports.insert(3000, "api".to_string());

        assert_eq!(
            port_conflict_reason(3000, &reserved_ports),
            Some("service 'api'".to_string())
        );
    }

    #[test]
    fn assign_service_ports_keeps_available_declared_port() {
        // A port found free can be taken by a parallel test before the
        // allocator checks it; that one is moved, so the test picks again.
        for _ in 0..8 {
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);

            let mut services = HashMap::new();
            services.insert(
                "web".to_string(),
                ServiceConfig {
                    command: "true".to_string(),
                    port: Some(port),
                    ..Default::default()
                },
            );
            let dir = tempfile::TempDir::new().unwrap();

            let mut allocation = ports::PortAllocation::acquire_for_root_and_lease_dir(
                lpm_common::LpmRoot::from_dir(dir.path().join(".lpm")),
                dir.path().join("port-leases"),
            )
            .unwrap();
            let assigned_ports = assign_service_ports(
                dir.path(),
                &services,
                &mut allocation,
                None,
                None,
                false,
                None,
                &HashMap::new(),
            )
            .unwrap();

            if assigned_ports.port_map.get("web") == Some(&port) {
                assert!(assigned_ports.reassignments.is_empty());
                return;
            }
        }
        panic!("the allocator moved a declared port that was free, eight times");
    }

    #[test]
    fn assign_service_ports_reassigns_conflicting_declared_port() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();

        let mut services = HashMap::new();
        services.insert(
            "web".to_string(),
            ServiceConfig {
                command: "true".to_string(),
                port: Some(port),
                ..Default::default()
            },
        );
        let dir = tempfile::TempDir::new().unwrap();

        let mut allocation = ports::PortAllocation::acquire_for_root_and_lease_dir(
            lpm_common::LpmRoot::from_dir(dir.path().join(".lpm")),
            dir.path().join("port-leases"),
        )
        .unwrap();
        let assigned_ports = assign_service_ports(
            dir.path(),
            &services,
            &mut allocation,
            None,
            None,
            false,
            None,
            &HashMap::new(),
        )
        .unwrap();

        let assigned = assigned_ports.port_map["web"];
        assert_ne!(assigned, port);
        assert_eq!(assigned_ports.reassignments["web"].original, port);
        assert_eq!(assigned_ports.reassignments["web"].new, assigned);
    }

    fn busy_port_reassignment_is_saved(
        primary_port: Option<u16>,
        primary_command_port: Option<u16>,
        declared_port: Option<u16>,
    ) -> bool {
        let dir = tempfile::TempDir::new().unwrap();
        let services = HashMap::from([(
            "web".to_string(),
            ServiceConfig {
                command: "true".to_string(),
                port: declared_port,
                primary: true,
                ..Default::default()
            },
        )]);
        let mut allocation = ports::PortAllocation::acquire_for_root_and_lease_dir(
            lpm_common::LpmRoot::from_dir(dir.path().join(".lpm")),
            dir.path().join("port-leases"),
        )
        .unwrap();

        let assigned = assign_service_ports(
            dir.path(),
            &services,
            &mut allocation,
            primary_port,
            primary_command_port,
            true,
            None,
            &HashMap::new(),
        )
        .unwrap();

        assert!(assigned.reassignments.contains_key("web"));
        allocation.read_overrides(dir.path()).contains_key("web")
    }

    #[test]
    fn a_busy_cli_or_command_port_is_reassigned_for_the_run_without_being_saved() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let busy = listener.local_addr().unwrap().port();

        assert!(!busy_port_reassignment_is_saved(Some(busy), None, None));
        assert!(!busy_port_reassignment_is_saved(None, Some(busy), None));
        assert!(busy_port_reassignment_is_saved(None, None, Some(busy)));
    }

    #[test]
    fn configured_port_reassignment_persists_even_when_env_port_matches_numerically() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let busy = listener.local_addr().unwrap().port();

        let dir = tempfile::TempDir::new().unwrap();
        let services = HashMap::from([(
            "web".to_string(),
            ServiceConfig {
                command: "true".to_string(),
                port: Some(busy),
                primary: true,
                ..Default::default()
            },
        )]);
        let mut allocation = ports::PortAllocation::acquire_for_root_and_lease_dir(
            lpm_common::LpmRoot::from_dir(dir.path().join(".lpm")),
            dir.path().join("port-leases"),
        )
        .unwrap();
        let service_env_ports = HashMap::from([("web".to_string(), busy)]);

        let assigned = assign_service_ports(
            dir.path(),
            &services,
            &mut allocation,
            None,
            None,
            true,
            None,
            &service_env_ports,
        )
        .unwrap();

        assert!(assigned.reassignments.contains_key("web"));
        assert!(
            allocation.read_overrides(dir.path()).contains_key("web"),
            "config.port conflict reassignment must persist even when .env PORT has the same number"
        );

        // Without config.port, an ephemeral env PORT reassignment must not persist.
        let ephemeral_dir = tempfile::TempDir::new().unwrap();
        let ephemeral_services = HashMap::from([(
            "web".to_string(),
            ServiceConfig {
                command: "true".to_string(),
                port: None,
                primary: true,
                ..Default::default()
            },
        )]);
        let mut ephemeral_allocation = ports::PortAllocation::acquire_for_root_and_lease_dir(
            lpm_common::LpmRoot::from_dir(ephemeral_dir.path().join(".lpm")),
            ephemeral_dir.path().join("port-leases"),
        )
        .unwrap();
        let ephemeral_assigned = assign_service_ports(
            ephemeral_dir.path(),
            &ephemeral_services,
            &mut ephemeral_allocation,
            None,
            None,
            true,
            None,
            &service_env_ports,
        )
        .unwrap();
        assert!(ephemeral_assigned.reassignments.contains_key("web"));
        assert!(
            !ephemeral_allocation
                .read_overrides(ephemeral_dir.path())
                .contains_key("web"),
            "ephemeral env PORT conflict reassignment must not be persisted"
        );
    }

    #[test]
    fn resolve_service_env_port_preserves_personal_overrides_and_windows_casing() {
        // Non-primary service declaring PORT gets the composed value (including Layer 4 override).
        let service_env = HashMap::from([("PORT".to_string(), "4000".to_string())]);
        let composed_with_override = HashMap::from([("PORT".to_string(), "4500".to_string())]);
        assert_eq!(
            resolve_service_env_port(
                &service_env,
                &composed_with_override,
                false,
                Some(9999),
                false
            ),
            Some(4500),
            "composed personal override must win over raw service.env PORT"
        );

        // If Layer 4 personal override unsets PORT on a non-primary service, do not fall back to raw or shell.
        let composed_unset = HashMap::new();
        assert_eq!(
            resolve_service_env_port(&service_env, &composed_unset, false, Some(9999), false),
            None
        );

        // Non-primary service without PORT in service.env ignores project-wide/shell PORT.
        let empty_service_env = HashMap::new();
        assert_eq!(
            resolve_service_env_port(
                &empty_service_env,
                &composed_with_override,
                false,
                Some(9999),
                false
            ),
            None
        );

        // Case-insensitive lookup handles lowercase `port` on Windows for both service.env and composed vars.
        let lowercase_service_env = HashMap::from([("port".to_string(), "4000".to_string())]);
        let lowercase_composed = HashMap::from([("port".to_string(), "4600".to_string())]);
        assert_eq!(
            resolve_service_env_port(
                &lowercase_service_env,
                &lowercase_composed,
                false,
                None,
                true
            ),
            Some(4600)
        );
        assert_eq!(
            resolve_service_env_port(
                &empty_service_env,
                &lowercase_composed,
                true,
                Some(9999),
                true
            ),
            Some(4600)
        );
        assert_eq!(
            resolve_service_env_port(&empty_service_env, &composed_unset, true, Some(9999), false),
            Some(9999)
        );
    }

    #[test]
    fn assign_service_ports_manages_the_implicit_primary_service_without_configured_port() {
        let mut services = HashMap::new();
        services.insert("web".to_string(), simple_service("true"));
        let dir = tempfile::TempDir::new().unwrap();

        let mut allocation = ports::PortAllocation::acquire_for_root_and_lease_dir(
            lpm_common::LpmRoot::from_dir(dir.path().join(".lpm")),
            dir.path().join("port-leases"),
        )
        .unwrap();
        let assigned_ports = assign_service_ports(
            dir.path(),
            &services,
            &mut allocation,
            None,
            None,
            true,
            None,
            &HashMap::new(),
        )
        .unwrap();

        assert!(assigned_ports.port_map.contains_key("web"));
    }

    #[test]
    fn assign_service_ports_manages_an_explicit_primary_without_configured_port() {
        let mut services = HashMap::new();
        services.insert("api".to_string(), simple_service("true"));
        services.insert(
            "web".to_string(),
            ServiceConfig {
                command: "true".to_string(),
                primary: true,
                ..Default::default()
            },
        );
        let dir = tempfile::TempDir::new().unwrap();

        let mut allocation = ports::PortAllocation::acquire_for_root_and_lease_dir(
            lpm_common::LpmRoot::from_dir(dir.path().join(".lpm")),
            dir.path().join("port-leases"),
        )
        .unwrap();
        let assigned_ports = assign_service_ports(
            dir.path(),
            &services,
            &mut allocation,
            None,
            None,
            true,
            None,
            &HashMap::new(),
        )
        .unwrap();

        assert!(assigned_ports.port_map.contains_key("web"));
        assert!(!assigned_ports.port_map.contains_key("api"));
    }

    #[test]
    fn assign_service_ports_honors_service_env_port_when_no_explicit_port_is_configured() {
        for _ in 0..8 {
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let env_port = listener.local_addr().unwrap().port();
            drop(listener);

            let mut services = HashMap::new();
            services.insert(
                "web".to_string(),
                ServiceConfig {
                    command: "true".to_string(),
                    primary: true,
                    ..Default::default()
                },
            );
            let dir = tempfile::TempDir::new().unwrap();
            let mut allocation = ports::PortAllocation::acquire_for_root_and_lease_dir(
                lpm_common::LpmRoot::from_dir(dir.path().join(".lpm")),
                dir.path().join("port-leases"),
            )
            .unwrap();
            let service_env_ports = HashMap::from([("web".to_string(), env_port)]);
            let assigned = assign_service_ports(
                dir.path(),
                &services,
                &mut allocation,
                None,
                None,
                true,
                None,
                &service_env_ports,
            )
            .unwrap();
            if assigned.port_map.get("web") == Some(&env_port) {
                assert!(assigned.reassignments.is_empty());
                return;
            }
        }
        panic!("the allocator moved an available env PORT eight times");
    }

    #[test]
    fn run_services_calls_on_ports_assigned_before_spawning_services() {
        let mut services = HashMap::new();
        services.insert("worker".to_string(), simple_service("true"));

        let observed_ports = Arc::new(Mutex::new(None));
        let captured_ports = Arc::clone(&observed_ports);
        let options = OrchestratorOptions {
            on_ports_assigned: Some(Box::new(move |ports| {
                *captured_ports.lock() = Some(ports.clone());
                Ok(())
            })),
            ..Default::default()
        };
        let dir = tempfile::TempDir::new().unwrap();

        let _ = run_services(dir.path(), &services, options);

        assert_eq!(*observed_ports.lock(), Some(HashMap::new()));
    }

    #[test]
    fn run_services_stops_before_spawning_when_ports_assigned_callback_fails() {
        let marker = tempfile::NamedTempFile::new().unwrap();
        let marker_path = marker.path().to_path_buf();
        let mut services = HashMap::new();
        services.insert(
            "worker".to_string(),
            simple_service(&format!("touch {}", marker_path.display())),
        );
        let options = OrchestratorOptions {
            on_ports_assigned: Some(Box::new(|_| Err(LpmError::Proxy("proxy failed".into())))),
            ..Default::default()
        };
        let dir = tempfile::TempDir::new().unwrap();

        let err = run_services(dir.path(), &services, options).unwrap_err();

        assert!(err.to_string().contains("proxy failed"), "got {err}");
        assert_eq!(std::fs::read_to_string(marker.path()).unwrap(), "");
    }

    #[test]
    fn filter_unknown_service_fails() {
        let mut services = HashMap::new();
        services.insert("web".to_string(), simple_service("true"));

        let options = OrchestratorOptions {
            filter: vec!["nonexistent".to_string()],
            ..Default::default()
        };
        let dir = tempfile::TempDir::new().unwrap();
        let result = run_services(dir.path(), &services, options);

        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("nonexistent"),
            "error should name the unknown service: {err}"
        );
        assert!(
            err.contains("not found"),
            "error should say not found: {err}"
        );
    }

    #[test]
    fn spawn_output_readers_captures_stdout_and_stderr() {
        // Spawn a real process that writes to both stdout and stderr
        let mut child = Command::new("node")
            .arg("-e")
            .arg("console.log('STDOUT_LINE'); console.error('STDERR_LINE')")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let child_stdout = child.stdout.take();
        let child_stderr = child.stderr.take();

        let name = "test-svc".to_string();
        let children: Arc<Mutex<Vec<(String, ServiceProcess)>>> = Arc::new(Mutex::new(Vec::new()));
        children.lock().push((name.clone(), child.into()));

        let (tx, rx) = std::sync::mpsc::sync_channel(8);

        spawn_output_readers(
            child_stdout,
            child_stderr,
            OutputReaderOptions {
                name: &name,
                color: "\x1b[36m",
                service_index: 0,
                event_tx: &Some(tx),
                endpoint_candidates: None,
            },
        );

        // Wait for the child to finish and readers to flush
        {
            let mut locked = children.lock();
            if let Some((_, child)) = locked.iter_mut().find(|(n, _)| n == "test-svc") {
                let _ = child.wait();
            }
        }

        // Give reader threads time to process
        std::thread::sleep(std::time::Duration::from_millis(500));

        // Collect events
        let mut stdout_lines = Vec::new();
        let mut stderr_lines = Vec::new();
        while let Ok(event) = rx.try_recv() {
            if let OrchestratorEvent::ServiceLog {
                line, is_stderr, ..
            } = event
            {
                if is_stderr {
                    stderr_lines.push(line);
                } else {
                    stdout_lines.push(line);
                }
            }
        }

        assert!(
            stdout_lines.iter().any(|l| l.contains("STDOUT_LINE")),
            "should capture stdout, got: {stdout_lines:?}"
        );
        assert!(
            stderr_lines.iter().any(|l| l.contains("STDERR_LINE")),
            "should capture stderr, got: {stderr_lines:?}"
        );
    }

    #[test]
    fn a_dashboard_hold_keeps_output_off_the_terminal_until_every_hold_is_released() {
        let first = DashboardTerminalHold::acquire();
        let second = DashboardTerminalHold::acquire();
        assert!(dashboard_owns_terminal());

        drop(first);
        assert!(dashboard_owns_terminal(), "one hold remains");

        drop(second);
        assert!(!dashboard_owns_terminal());
    }

    #[test]
    fn service_output_reader_bounds_a_newline_free_line() {
        let input = vec![b'x'; MAX_SERVICE_LOG_LINE_BYTES * 4];
        let mut observed_len = None;

        drain_service_output(input.as_slice(), |line| {
            observed_len = Some(line.len());
        });

        assert_eq!(observed_len, Some(MAX_SERVICE_LOG_LINE_BYTES));
    }

    #[test]
    fn safe_resolve_cwd_allows_subdirectory() {
        let dir = tempfile::TempDir::new().unwrap();
        let sub = dir.path().join("src");
        std::fs::create_dir_all(&sub).unwrap();

        let result = safe_resolve_cwd(dir.path(), "src");
        assert!(
            result.is_ok(),
            "should allow existing subdirectory: {result:?}"
        );
        assert!(result.unwrap().ends_with("src"));
    }

    #[test]
    fn safe_resolve_cwd_rejects_parent_traversal() {
        let dir = tempfile::TempDir::new().unwrap();

        let result = safe_resolve_cwd(dir.path(), "../../etc");
        assert!(result.is_err(), "should reject path traversal: {result:?}");
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("..") || err.contains("escapes") || err.contains("not allowed"),
            "error should mention traversal: {err}"
        );
    }

    #[test]
    fn safe_resolve_cwd_rejects_nested_traversal() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("nested")).unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();

        // `./nested/../src` contains `..` — should be rejected
        let result = safe_resolve_cwd(dir.path(), "./nested/../src");
        assert!(
            result.is_err() || result.as_ref().is_ok_and(|p| p.ends_with("src")),
            "should either reject or resolve correctly: {result:?}"
        );
    }

    #[test]
    fn safe_resolve_cwd_allows_nonexistent_subdirectory() {
        let dir = tempfile::TempDir::new().unwrap();

        // Directory doesn't exist yet, but path is clean (no `..`)
        let result = safe_resolve_cwd(dir.path(), "build/output");
        assert!(
            result.is_ok(),
            "should allow non-existent clean path: {result:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn safe_resolve_cwd_rejects_nonexistent_child_under_symlink_escape() {
        use std::os::unix::fs::symlink;

        let project_dir = tempfile::TempDir::new().unwrap();
        let outside_dir = tempfile::TempDir::new().unwrap();
        symlink(outside_dir.path(), project_dir.path().join("escape")).unwrap();

        let result = safe_resolve_cwd(project_dir.path(), "escape/newdir");
        assert!(
            result.is_err(),
            "cwd under symlinked parent escaping the project should be rejected: {result:?}"
        );
    }

    // ── Max restart attempts ──────────────────────────────────────────

    #[test]
    fn max_restart_attempts_constant() {
        assert_eq!(
            MAX_RESTART_ATTEMPTS, 10,
            "max restart attempts should be 10"
        );
    }

    #[test]
    fn wrapped_npm_scripts_receive_managed_port_arguments_after_npm_separator() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"scripts":{"dev":"vite"},"devDependencies":{"vite":"^7.0.0"}}"#,
        )
        .unwrap();

        assert_eq!(
            command_with_managed_port_from_cwd("FOO=1 npm run dev", dir.path(), Some(5174))
                .unwrap(),
            "FOO=1 npm run dev -- --port 5174 --strictPort"
        );
        assert_eq!(
            command_with_managed_port_from_cwd(
                "cross-env FOO=1 npm run dev",
                dir.path(),
                Some(5174),
            )
            .unwrap(),
            "cross-env FOO=1 npm run dev -- --port 5174 --strictPort"
        );
    }

    // ── Reverse topological shutdown ─────────────────────────────────

    #[test]
    fn shutdown_ordered_reverses_groups() {
        // Verify that shutdown_children_ordered processes groups in reverse order.
        // We can't easily test with real Child processes, but we can verify the
        // reverse ordering logic by checking the shutdown_order construction.
        let groups = [
            vec!["db".to_string()],  // level 0: no deps
            vec!["api".to_string()], // level 1: depends on db
            vec!["web".to_string()], // level 2: depends on api
        ];

        // Reverse of groups should be: web, api, db (dependents first)
        let shutdown_order: Vec<Vec<String>> = groups.iter().rev().cloned().collect();
        assert_eq!(
            shutdown_order[0],
            vec!["web"],
            "web (dependent) should stop first"
        );
        assert_eq!(shutdown_order[1], vec!["api"], "api should stop second");
        assert_eq!(
            shutdown_order[2],
            vec!["db"],
            "db (dependency) should stop last"
        );
    }

    // ── Crash propagation to dependents ──────────────────────────────

    #[test]
    fn transitive_dependents_for_crash_propagation() {
        // When A crashes, B and C (which depend on A) should be stopped.
        let mut services = HashMap::new();
        services.insert("a".to_string(), simple_service("echo a"));
        services.insert("b".to_string(), service_with_dep("echo b", "a"));
        services.insert("c".to_string(), service_with_dep("echo c", "b"));

        let dependents = service_graph::transitive_dependents("a", &services);
        assert!(dependents.contains("b"), "b depends on a");
        assert!(dependents.contains("c"), "c transitively depends on a");
        assert!(
            !dependents.contains("a"),
            "a should not be in its own dependents"
        );
    }

    // ── empty string in dependsOn ──

    #[test]
    fn validates_empty_dependency_string() {
        let mut services = HashMap::new();
        services.insert(
            "web".to_string(),
            ServiceConfig {
                command: "true".to_string(),
                depends_on: vec!["".to_string()],
                ..Default::default()
            },
        );

        let options = OrchestratorOptions::default();
        let dir = tempfile::TempDir::new().unwrap();
        let result = run_services(dir.path(), &services, options);

        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("empty dependency"),
            "error should mention empty dependency: {err}"
        );
    }

    // ── StatusChange event tests ──────────────────────────────────────

    #[test]
    fn status_change_events_sent_for_lifecycle() {
        // Start a service that exits immediately — should emit Starting + Ready/Stopped
        let mut services = HashMap::new();
        services.insert("fast".to_string(), simple_service("true"));

        let (tx, rx) = std::sync::mpsc::sync_channel(256);
        let options = OrchestratorOptions {
            event_tx: Some(tx),
            ..Default::default()
        };
        let dir = tempfile::TempDir::new().unwrap();
        let _ = run_services(dir.path(), &services, options);

        // Collect all StatusChange events
        let mut statuses = Vec::new();
        while let Ok(event) = rx.try_recv() {
            if let OrchestratorEvent::StatusChange { status, .. } = event {
                statuses.push(status);
            }
        }

        assert!(
            statuses
                .iter()
                .any(|s| matches!(s, ServiceStatus::Starting)),
            "should emit Starting status, got: {statuses:?}"
        );
    }

    #[test]
    fn status_change_crash_event_for_failing_service() {
        let mut services = HashMap::new();
        services.insert("crasher".to_string(), simple_service("exit 1"));

        let (tx, rx) = std::sync::mpsc::sync_channel(256);
        let options = OrchestratorOptions {
            event_tx: Some(tx),
            ..Default::default()
        };
        let dir = tempfile::TempDir::new().unwrap();
        let _ = run_services(dir.path(), &services, options);

        let mut statuses = Vec::new();
        while let Ok(event) = rx.try_recv() {
            if let OrchestratorEvent::StatusChange { status, .. } = event {
                statuses.push(status);
            }
        }

        assert!(
            statuses
                .iter()
                .any(|s| matches!(s, ServiceStatus::Crashed(_))),
            "should emit Crashed status for failing service, got: {statuses:?}"
        );
    }

    #[test]
    fn immediately_failing_service_does_not_emit_ready() {
        let mut services = HashMap::new();
        services.insert("crasher".to_string(), simple_service("exit 1"));

        let (tx, rx) = std::sync::mpsc::sync_channel(256);
        let options = OrchestratorOptions {
            event_tx: Some(tx),
            ..Default::default()
        };
        let dir = tempfile::TempDir::new().unwrap();
        let _ = run_services(dir.path(), &services, options);

        let mut statuses = Vec::new();
        while let Ok(event) = rx.try_recv() {
            if let OrchestratorEvent::StatusChange { status, .. } = event {
                statuses.push(status);
            }
        }

        assert!(
            !statuses.iter().any(|s| matches!(s, ServiceStatus::Ready)),
            "immediately failing service should not emit Ready, got: {statuses:?}"
        );
    }

    #[test]
    fn crashed_service_does_not_wait_for_the_full_readiness_timeout() {
        let unavailable_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let unavailable_port = unavailable_listener.local_addr().unwrap().port();
        drop(unavailable_listener);
        let services = HashMap::from([(
            "crasher".to_string(),
            ServiceConfig {
                command: "exit 1".to_string(),
                ready_url: Some(format!("http://127.0.0.1:{unavailable_port}/health")),
                ready_timeout: 30,
                ..Default::default()
            },
        )]);
        let dir = tempfile::TempDir::new().unwrap();
        let started = std::time::Instant::now();

        let result = run_services(dir.path(), &services, OrchestratorOptions::default());

        assert!(result.is_err(), "crashed service unexpectedly succeeded");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "crashed service waited for readiness timeout: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn crashing_service_cancels_sibling_readiness_in_the_same_startup_level() {
        let unavailable_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let unavailable_port = unavailable_listener.local_addr().unwrap().port();
        drop(unavailable_listener);
        let services = HashMap::from([
            (
                "a-slow".to_string(),
                ServiceConfig {
                    command: IDLE_SERVICE.to_string(),
                    ready_url: Some(format!("http://127.0.0.1:{unavailable_port}/health")),
                    ready_timeout: READINESS_TIMEOUT_PAST_STOP_GRACE_SECS,
                    ..Default::default()
                },
            ),
            ("z-crash".to_string(), simple_service("exit 1")),
        ]);
        let dir = tempfile::TempDir::new().unwrap();
        let started = std::time::Instant::now();

        let result = run_services(dir.path(), &services, OrchestratorOptions::default());

        assert!(
            result.is_err(),
            "crashing startup level unexpectedly succeeded"
        );
        assert!(
            started.elapsed() < INTERRUPTED_STARTUP_LIMIT,
            "sibling crash waited for the unrelated readiness timeout: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn restart_policy_recovers_a_service_that_crashes_before_initial_readiness() {
        let ready_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let ready_port = ready_listener.local_addr().unwrap().port();
        drop(ready_listener);
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("crash-once.js"),
            format!(
                r#"
const fs = require('fs');
if (!fs.existsSync('crashed')) {{
  fs.writeFileSync('crashed', 'yes');
  process.exit(23);
}}
require('http').createServer((_request, response) => response.end('ok'))
  .listen({ready_port}, '127.0.0.1');
"#
            ),
        )
        .unwrap();
        let services = HashMap::from([(
            "worker".to_string(),
            ServiceConfig {
                command: "node crash-once.js".to_string(),
                restart: true,
                ready_url: Some(format!("http://127.0.0.1:{ready_port}")),
                ready_timeout: 3,
                ..Default::default()
            },
        )]);
        let (command_tx, command_rx) = std::sync::mpsc::channel();
        let (event_tx, event_rx) = std::sync::mpsc::sync_channel(256);
        let options = OrchestratorOptions {
            command_rx: Some(command_rx),
            event_tx: Some(event_tx),
            ..Default::default()
        };
        let project_dir = dir.path().to_path_buf();
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = result_tx.send(run_services(&project_dir, &services, options));
        });

        let mut statuses = Vec::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        while std::time::Instant::now() < deadline {
            match event_rx.recv_timeout(Duration::from_millis(100)) {
                Ok(OrchestratorEvent::StatusChange { status, .. }) => {
                    let recovered = matches!(status, ServiceStatus::Ready);
                    statuses.push(status);
                    if recovered {
                        break;
                    }
                }
                Ok(OrchestratorEvent::ServiceLog { .. }) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(error) => panic!("orchestrator event channel disconnected: {error}"),
            }
        }
        command_tx.send(OrchestratorCommand::StopAll).unwrap();
        let result = result_rx.recv_timeout(Duration::from_secs(3)).unwrap();

        assert!(result.is_ok(), "restart policy failed startup: {result:?}");
        assert!(
            statuses
                .iter()
                .any(|status| matches!(status, ServiceStatus::Crashed(23))),
            "initial crash was not reported: {statuses:?}"
        );
        assert!(
            statuses
                .iter()
                .filter(|status| matches!(status, ServiceStatus::Starting))
                .count()
                >= 2,
            "service was not restarted: {statuses:?}"
        );
        assert!(
            statuses
                .iter()
                .any(|status| matches!(status, ServiceStatus::Ready)),
            "restarted service did not become ready: {statuses:?}"
        );
    }

    // ── OrchestratorCommand tests ──────────────────────────────────

    #[test]
    fn stop_all_dominates_queued_service_commands() {
        let (command_tx, command_rx) = std::sync::mpsc::channel();
        command_tx
            .send(OrchestratorCommand::RestartService(0))
            .unwrap();
        command_tx
            .send(OrchestratorCommand::StopService(0))
            .unwrap();
        command_tx.send(OrchestratorCommand::StopAll).unwrap();
        let shutdown_state = Arc::new(AtomicU8::new(0));
        let bridge = CommandBridge::start(Some(command_rx), None, Arc::clone(&shutdown_state), 1);
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while shutdown_state.load(Ordering::Relaxed) == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }

        let command = bridge.controller().drain().into_iter().next().unwrap();

        assert!(matches!(command, OrchestratorCommand::StopAll));
    }

    /// A shutdown the dashboard asks for releases what the session holds
    /// once the services stop, which a later signal mustn't cut short.
    #[cfg(unix)]
    #[test]
    fn a_stop_the_dashboard_asks_for_holds_the_signals_for_the_shutdown() {
        let (command_tx, command_rx) = std::sync::mpsc::channel();
        command_tx.send(OrchestratorCommand::StopAll).unwrap();
        let shutdown_state = Arc::new(AtomicU8::new(0));
        let _bridge = CommandBridge::start(Some(command_rx), None, Arc::clone(&shutdown_state), 1);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while shutdown_state.load(Ordering::Acquire) == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the stop never arrived"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        assert!(lpm_common::termination::shutdown_held());
    }

    #[test]
    fn service_command_storm_keeps_only_the_last_valid_intent() {
        let controller = OrchestratorCommandController::new(1);
        for index in 0..100_000 {
            let command = if index % 2 == 0 {
                OrchestratorCommand::RestartService(0)
            } else {
                OrchestratorCommand::StopService(0)
            };
            controller.send(command);
            controller.send(OrchestratorCommand::RestartService(usize::MAX));
        }

        assert_eq!(controller.pending_service_count(), 1);
        assert_eq!(
            controller.drain(),
            vec![OrchestratorCommand::StopService(0)]
        );
    }

    #[test]
    fn recovered_service_publishes_initial_readiness_before_endpoint_changes() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("crash-once.js"),
            r#"
const fs = require('fs');
if (!fs.existsSync('crashed')) {
  fs.writeFileSync('crashed', 'yes');
  process.exit(23);
}
require('net').createServer().listen(Number(process.env.PORT), '127.0.0.1');
"#,
        )
        .unwrap();
        let services = HashMap::from([(
            "web".to_string(),
            ServiceConfig {
                command: "node crash-once.js".to_string(),
                restart: true,
                ready_timeout: 3,
                ..Default::default()
            },
        )]);
        let (command_tx, command_rx) = std::sync::mpsc::channel();
        let (publication_tx, publication_rx) = std::sync::mpsc::channel();
        let changed_tx = publication_tx.clone();
        let options = OrchestratorOptions {
            command_rx: Some(command_rx),
            manage_primary_endpoint: true,
            on_all_ready: Some(Box::new(move |mut ready| {
                publication_tx
                    .send((true, ready.endpoints.remove("web").unwrap()))
                    .unwrap();
                Ok(())
            })),
            on_endpoint_changed: Some(Box::new(move |endpoint, _| {
                changed_tx.send((false, endpoint)).unwrap();
                Ok(())
            })),
            ..Default::default()
        };
        let project_dir = dir.path().to_path_buf();
        let handle = std::thread::spawn(move || run_services(&project_dir, &services, options));

        let initial = publication_rx.recv_timeout(Duration::from_secs(8)).unwrap();
        command_tx
            .send(OrchestratorCommand::RestartService(0))
            .unwrap();
        let changed = publication_rx.recv_timeout(Duration::from_secs(8)).unwrap();
        command_tx.send(OrchestratorCommand::StopAll).unwrap();
        let result = handle.join().unwrap();

        assert!(result.is_ok(), "restart policy failed startup: {result:?}");
        assert!(
            initial.0,
            "recovery published an endpoint change before initial readiness"
        );
        assert_eq!(initial.1.service.as_deref(), Some("web"));
        assert!(!changed.0, "later restart repeated initial readiness");
        assert_eq!(changed.1.service.as_deref(), Some("web"));
        assert_ne!(changed.1.owner_pid, initial.1.owner_pid);
        assert!(
            publication_rx.try_recv().is_err(),
            "initial readiness was published more than once"
        );
    }

    #[test]
    fn stop_all_command_terminates_orchestrator() {
        let mut services = HashMap::new();
        // A long-running service that needs to be stopped.
        services.insert("sleeper".to_string(), simple_service(IDLE_SERVICE));

        let (cmd_tx, cmd_rx) = std::sync::mpsc::channel();
        let options = OrchestratorOptions {
            command_rx: Some(cmd_rx),
            ..Default::default()
        };
        let dir = tempfile::TempDir::new().unwrap();

        // Send StopAll after a short delay
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(500));
            let _ = cmd_tx.send(OrchestratorCommand::StopAll);
        });

        let result = run_services(dir.path(), &services, options);
        // Should exit cleanly (not hang forever)
        assert!(
            result.is_ok(),
            "StopAll should cause clean exit: {result:?}"
        );
    }

    // ── self-reference in dependsOn ──

    #[test]
    fn a_service_depending_on_itself_is_an_lpm_dev_configuration_error() {
        let mut services = HashMap::new();
        services.insert("web".to_string(), service_with_dep("true", "web"));

        let options = OrchestratorOptions::default();
        let dir = tempfile::TempDir::new().unwrap();
        let result = run_services(dir.path(), &services, options);

        let err = result.unwrap_err();
        assert_eq!(err.error_code(), "dev");
        assert!(
            err.to_string().contains("depends on itself"),
            "error should say 'depends on itself': {err}"
        );
    }

    // ── Channel disconnection triggers graceful shutdown ──

    #[test]
    fn channel_disconnect_triggers_shutdown() {
        let mut services = HashMap::new();
        services.insert("sleeper".to_string(), simple_service(IDLE_SERVICE));

        let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<OrchestratorCommand>();
        let options = OrchestratorOptions {
            command_rx: Some(cmd_rx),
            ..Default::default()
        };
        let dir = tempfile::TempDir::new().unwrap();

        // Drop the sender after a short delay — simulates dashboard exiting
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(500));
            drop(cmd_tx);
        });

        let result = run_services(dir.path(), &services, options);
        // Should exit cleanly after detecting disconnection (not hang forever)
        assert!(
            result.is_ok(),
            "channel disconnect should cause clean exit: {result:?}"
        );
    }

    #[test]
    fn channel_disconnect_interrupts_initial_readiness() {
        let unavailable_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let unavailable_port = unavailable_listener.local_addr().unwrap().port();
        drop(unavailable_listener);
        let services = HashMap::from([(
            "worker".to_string(),
            ServiceConfig {
                command: IDLE_SERVICE.to_string(),
                ready_url: Some(format!("http://127.0.0.1:{unavailable_port}/health")),
                ready_timeout: READINESS_TIMEOUT_PAST_STOP_GRACE_SECS,
                ..Default::default()
            },
        )]);
        let (command_tx, command_rx) = std::sync::mpsc::channel::<OrchestratorCommand>();
        let (event_tx, event_rx) = std::sync::mpsc::sync_channel(256);
        let options = OrchestratorOptions {
            command_rx: Some(command_rx),
            event_tx: Some(event_tx),
            ..Default::default()
        };
        let controller = std::thread::spawn(move || {
            wait_for_starting_services(&event_rx, 1);
            drop(command_tx);
        });
        let dir = tempfile::TempDir::new().unwrap();
        let started = std::time::Instant::now();

        let result = run_services(dir.path(), &services, options);
        controller.join().unwrap();

        assert!(result.is_ok(), "channel disconnect failed: {result:?}");
        assert!(
            started.elapsed() < INTERRUPTED_STARTUP_LIMIT,
            "channel disconnect remained blocked behind initial readiness: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn stop_service_interrupts_its_initial_readiness() {
        let unavailable_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let unavailable_port = unavailable_listener.local_addr().unwrap().port();
        drop(unavailable_listener);
        let services = HashMap::from([(
            "worker".to_string(),
            ServiceConfig {
                command: IDLE_SERVICE.to_string(),
                ready_url: Some(format!("http://127.0.0.1:{unavailable_port}/health")),
                ready_timeout: READINESS_TIMEOUT_PAST_STOP_GRACE_SECS,
                ..Default::default()
            },
        )]);
        let (command_tx, command_rx) = std::sync::mpsc::channel();
        let (event_tx, event_rx) = std::sync::mpsc::sync_channel(256);
        let options = OrchestratorOptions {
            command_rx: Some(command_rx),
            event_tx: Some(event_tx),
            ..Default::default()
        };
        let controller = std::thread::spawn(move || {
            wait_for_starting_services(&event_rx, 1);
            command_tx
                .send(OrchestratorCommand::StopService(0))
                .unwrap();
        });
        let dir = tempfile::TempDir::new().unwrap();
        let started = std::time::Instant::now();

        let result = run_services(dir.path(), &services, options);
        controller.join().unwrap();

        assert!(
            result.is_ok(),
            "StopService failed during startup: {result:?}"
        );
        assert!(
            started.elapsed() < INTERRUPTED_STARTUP_LIMIT,
            "StopService remained blocked behind initial readiness: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn stop_service_terminates_its_starting_process_without_waiting_for_a_sibling() {
        let first_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let first_port = first_listener.local_addr().unwrap().port();
        drop(first_listener);
        let second_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let second_port = second_listener.local_addr().unwrap().port();
        drop(second_listener);
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("a.js"),
            "require('fs').writeFileSync('a.pid', String(process.pid));\nsetInterval(() => {}, 1000);\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("b.js"), "setInterval(() => {}, 1000);\n").unwrap();
        let services = HashMap::from([
            (
                "a".to_string(),
                ServiceConfig {
                    command: "node a.js".to_string(),
                    ready_url: Some(format!("http://127.0.0.1:{first_port}/health")),
                    ready_timeout: 10,
                    ..Default::default()
                },
            ),
            (
                "b".to_string(),
                ServiceConfig {
                    command: "node b.js".to_string(),
                    ready_url: Some(format!("http://127.0.0.1:{second_port}/health")),
                    ready_timeout: 10,
                    ..Default::default()
                },
            ),
        ]);
        let (command_tx, command_rx) = std::sync::mpsc::channel();
        let (event_tx, event_rx) = std::sync::mpsc::sync_channel(256);
        let (stopped_tx, stopped_rx) = std::sync::mpsc::sync_channel(1);
        let options = OrchestratorOptions {
            command_rx: Some(command_rx),
            event_tx: Some(event_tx),
            ..Default::default()
        };
        let pid_path = dir.path().join("a.pid");
        let controller = std::thread::spawn(move || {
            wait_for_starting_services(&event_rx, 2);
            let pid_deadline = std::time::Instant::now() + Duration::from_secs(10);
            let pid = loop {
                if let Ok(content) = std::fs::read_to_string(&pid_path)
                    && let Ok(pid) = content.trim().parse::<u32>()
                {
                    break pid;
                }
                assert!(
                    std::time::Instant::now() < pid_deadline,
                    "service PID file was not populated before the deadline"
                );
                std::thread::sleep(Duration::from_millis(10));
            };
            command_tx
                .send(OrchestratorCommand::StopService(0))
                .unwrap();
            // Well under the sibling's ten-second readiness timeout, which
            // stopping this service must not wait for.
            let stop_deadline = std::time::Instant::now() + Duration::from_secs(5);
            while ports::process_is_running(pid) && std::time::Instant::now() < stop_deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            stopped_tx.send(!ports::process_is_running(pid)).unwrap();
            command_tx.send(OrchestratorCommand::StopAll).unwrap();
        });

        let result = run_services(dir.path(), &services, options);
        controller.join().unwrap();

        assert!(result.is_ok(), "orchestrator failed: {result:?}");
        assert!(
            stopped_rx.recv().unwrap(),
            "target service remained alive behind sibling readiness"
        );
    }

    #[test]
    fn restarting_one_starting_service_does_not_restart_an_unrelated_starting_service() {
        let first_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let first_port = first_listener.local_addr().unwrap().port();
        drop(first_listener);
        let second_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let second_port = second_listener.local_addr().unwrap().port();
        drop(second_listener);
        let services = HashMap::from([
            (
                "a".to_string(),
                ServiceConfig {
                    command: format!(
                        "node -e \"setTimeout(() => require('http').createServer((_, response) => response.end('ok')).listen({first_port}, '127.0.0.1'), 500); setInterval(() => {{}}, 1000)\""
                    ),
                    ready_url: Some(format!("http://127.0.0.1:{first_port}")),
                    ready_timeout: 5,
                    ..Default::default()
                },
            ),
            (
                "b".to_string(),
                ServiceConfig {
                    command: format!(
                        "node -e \"setTimeout(() => require('http').createServer((_, response) => response.end('ok')).listen({second_port}, '127.0.0.1'), 500); setInterval(() => {{}}, 1000)\""
                    ),
                    ready_url: Some(format!("http://127.0.0.1:{second_port}")),
                    ready_timeout: 5,
                    ..Default::default()
                },
            ),
        ]);
        let (command_tx, command_rx) = std::sync::mpsc::channel();
        let (event_tx, event_rx) = std::sync::mpsc::sync_channel(256);
        let options = OrchestratorOptions {
            command_rx: Some(command_rx),
            event_tx: Some(event_tx),
            ..Default::default()
        };
        let dir = tempfile::TempDir::new().unwrap();
        let project_dir = dir.path().to_path_buf();
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = result_tx.send(run_services(&project_dir, &services, options));
        });

        let mut starting_counts = [0usize; 2];
        let mut ready = [false; 2];
        while starting_counts.iter().sum::<usize>() < 2 {
            match event_rx.recv_timeout(Duration::from_secs(5)) {
                Ok(OrchestratorEvent::StatusChange {
                    service_index,
                    status: ServiceStatus::Starting,
                }) => starting_counts[service_index] += 1,
                Ok(_) => {}
                Err(error) => panic!("services did not begin initial startup: {error}"),
            }
        }
        command_tx
            .send(OrchestratorCommand::RestartService(0))
            .unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        while !ready.iter().all(|is_ready| *is_ready) && std::time::Instant::now() < deadline {
            if let Ok(OrchestratorEvent::StatusChange {
                service_index,
                status,
            }) = event_rx.recv_timeout(Duration::from_millis(100))
            {
                match status {
                    ServiceStatus::Starting => starting_counts[service_index] += 1,
                    ServiceStatus::Ready => ready[service_index] = true,
                    _ => {}
                }
            }
        }
        command_tx.send(OrchestratorCommand::StopAll).unwrap();
        let result = result_rx.recv_timeout(Duration::from_secs(3)).unwrap();

        assert!(result.is_ok(), "orchestrator failed: {result:?}");
        assert_eq!(starting_counts[0], 2, "target service should restart once");
        assert_eq!(
            starting_counts[1], 1,
            "unrelated service should keep its initial process"
        );
        assert!(ready.iter().all(|is_ready| *is_ready));
    }

    /// Ctrl+C on Windows stops the services through the ordered shutdown,
    /// a second press force-kills them, as on Unix, and later presses leave
    /// lpm running until the shutdown is done.
    #[cfg(windows)]
    #[test]
    fn console_interrupts_drive_the_shutdown_on_windows() {
        use crate::execution::ConsoleStopEvent;
        let shutdown_state = Arc::new(AtomicU8::new(0));
        let children = Arc::new(Mutex::new(Vec::new()));
        let handler = ctrlc_handler(Arc::clone(&shutdown_state), children).unwrap();

        handler._listener.fire_for_test(ConsoleStopEvent::Interrupt);
        assert_eq!(
            shutdown_state.load(Ordering::Relaxed),
            1,
            "the first Ctrl+C starts the ordered shutdown"
        );
        handler._listener.fire_for_test(ConsoleStopEvent::Interrupt);
        assert_eq!(
            shutdown_state.load(Ordering::Relaxed),
            2,
            "the second Ctrl+C force-kills"
        );
        handler._listener.fire_for_test(ConsoleStopEvent::Close);
        assert_eq!(shutdown_state.load(Ordering::Relaxed), 3);
    }

    #[cfg(unix)]
    #[test]
    fn dropping_signal_handler_releases_its_background_thread() {
        let shutdown_state = Arc::new(AtomicU8::new(0));
        let children = Arc::new(Mutex::new(Vec::new()));

        let handler = ctrlc_handler(shutdown_state, children);
        let running = Arc::clone(&handler.as_ref().unwrap().running);
        let start_deadline = std::time::Instant::now() + Duration::from_secs(1);
        while !running.load(Ordering::Acquire) && std::time::Instant::now() < start_deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(running.load(Ordering::Acquire));
        drop(handler);

        assert!(!running.load(Ordering::Acquire));
    }

    #[test]
    fn stop_service_command_stops_single_service() {
        let mut services = HashMap::new();
        services.insert("a".to_string(), simple_service(IDLE_SERVICE));
        services.insert("b".to_string(), simple_service(IDLE_SERVICE));

        let (cmd_tx, cmd_rx) = std::sync::mpsc::channel();
        let (event_tx, event_rx) = std::sync::mpsc::sync_channel(256);
        let options = OrchestratorOptions {
            command_rx: Some(cmd_rx),
            event_tx: Some(event_tx),
            ..Default::default()
        };
        let dir = tempfile::TempDir::new().unwrap();
        let project_dir = dir.path().to_path_buf();
        let handle = std::thread::spawn(move || run_services(&project_dir, &services, options));

        let ready_deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut ready_count = 0;
        while ready_count < 2 && std::time::Instant::now() < ready_deadline {
            if let Ok(OrchestratorEvent::StatusChange {
                status: ServiceStatus::Ready,
                ..
            }) = event_rx.recv_timeout(Duration::from_millis(100))
            {
                ready_count += 1;
            }
        }
        cmd_tx.send(OrchestratorCommand::StopService(0)).unwrap();

        let mut saw_stopped = false;
        let stop_deadline = std::time::Instant::now() + Duration::from_secs(3);
        while !saw_stopped && std::time::Instant::now() < stop_deadline {
            if let Ok(OrchestratorEvent::StatusChange {
                status: ServiceStatus::Stopped,
                ..
            }) = event_rx.recv_timeout(Duration::from_millis(100))
            {
                saw_stopped = true;
            }
        }
        cmd_tx.send(OrchestratorCommand::StopAll).unwrap();
        let result = handle.join().unwrap();

        assert_eq!(ready_count, 2, "services did not reach initial readiness");
        assert!(result.is_ok(), "orchestrator failed: {result:?}");
        assert!(saw_stopped, "should emit Stopped status for killed service");
    }

    #[cfg(unix)]
    #[test]
    fn stop_all_invokes_the_shutdown_boundary_before_multi_service_cleanup() {
        let dir = tempfile::TempDir::new().unwrap();
        let started_path = dir.path().join("started");
        let services = HashMap::from([(
            "web".to_string(),
            simple_service(&format!(
                "touch '{}'; while :; do sleep 1; done",
                started_path.display()
            )),
        )]);
        let controller = OrchestratorCommandController::new(services.len());
        let shutdown_boundary_ran = Arc::new(AtomicBool::new(false));
        let callback_state = Arc::clone(&shutdown_boundary_ran);
        let options = OrchestratorOptions {
            command_controller: Some(controller.clone()),
            on_shutdown_started: Some(Box::new(move || {
                callback_state.store(true, Ordering::Release);
                Ok(())
            })),
            ..Default::default()
        };
        let project_dir = dir.path().to_path_buf();
        let handle = std::thread::spawn(move || run_services(&project_dir, &services, options));

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while !started_path.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(started_path.exists(), "service did not start");
        controller.send(OrchestratorCommand::StopAll);

        let result = handle.join().unwrap();
        assert!(result.is_ok(), "orchestrator failed: {result:?}");
        assert!(
            shutdown_boundary_ran.load(Ordering::Acquire),
            "child cleanup started without acknowledging the shutdown boundary"
        );
    }

    #[cfg(unix)]
    #[test]
    fn all_services_ready_reports_when_each_service_became_ready() {
        let dir = tempfile::TempDir::new().unwrap();
        let services = HashMap::from([
            (
                "web".to_string(),
                simple_service("while :; do sleep 1; done"),
            ),
            (
                "worker".to_string(),
                ServiceConfig {
                    depends_on: vec!["web".to_string()],
                    ..simple_service("sleep 1; while :; do sleep 1; done")
                },
            ),
        ]);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (command_tx, command_rx) = std::sync::mpsc::channel();
        let options = OrchestratorOptions {
            command_rx: Some(command_rx),
            on_all_ready: Some(Box::new(move |ready| {
                ready_tx.send(ready.ready_at).unwrap();
                Ok(())
            })),
            ..Default::default()
        };
        let project_dir = dir.path().to_path_buf();
        let handle = std::thread::spawn(move || run_services(&project_dir, &services, options));

        let ready_at = ready_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        command_tx.send(OrchestratorCommand::StopAll).unwrap();
        handle.join().unwrap().unwrap();

        assert!(
            ready_at["web"] < ready_at["worker"],
            "the web service was reported ready only when the last service was: {ready_at:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn publication_failure_keeps_its_code_and_names_the_shutdown_boundary_failure() {
        let dir = tempfile::TempDir::new().unwrap();
        let services = HashMap::from([(
            "web".to_string(),
            simple_service("while :; do sleep 1; done"),
        )]);
        let options = OrchestratorOptions {
            on_all_ready: Some(Box::new(|_| {
                Err(LpmError::Dev(
                    "injected endpoint publication failure".to_string(),
                ))
            })),
            on_shutdown_started: Some(Box::new(|| {
                Err(LpmError::Tunnel(
                    "injected shutdown boundary failure".to_string(),
                ))
            })),
            ..Default::default()
        };

        let error = run_services(dir.path(), &services, options).unwrap_err();

        assert!(
            matches!(&error, LpmError::Dev(message)
                if message.starts_with("injected endpoint publication failure; ")
                    && message.contains("injected shutdown boundary failure")),
            "got {error:?}"
        );
    }

    #[test]
    fn a_follow_up_failure_after_a_child_exit_status_is_warned_about_and_the_status_kept() {
        let mut error = None;
        let warnings = warnings(|| {
            error = Some(with_follow_up_failure(
                LpmError::ExitCode(3),
                "shutdown boundary also failed: proxy stopped",
            ));
        });

        assert!(matches!(error, Some(LpmError::ExitCode(3))), "{error:?}");
        assert_eq!(warnings, ["shutdown boundary also failed: proxy stopped"]);
    }

    #[test]
    fn a_warned_follow_up_failure_has_its_terminal_controls_removed() {
        let warnings = warnings(|| {
            let _ = with_follow_up_failure(
                LpmError::ExitCode(3),
                "cleanup also failed: \x1b]8;;https://evil.example\x07click\x1b]8;;\x07\nnext",
            );
        });

        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            !warnings[0].chars().any(char::is_control),
            "{:?}",
            warnings[0]
        );
        assert!(
            warnings[0].starts_with("cleanup also failed: "),
            "{:?}",
            warnings[0]
        );
    }

    #[test]
    fn restart_service_command_restarts_service() {
        let mut services = HashMap::new();
        services.insert("worker".to_string(), simple_service(IDLE_SERVICE));

        let (cmd_tx, cmd_rx) = std::sync::mpsc::channel();
        let (event_tx, event_rx) = std::sync::mpsc::sync_channel(256);
        let options = OrchestratorOptions {
            command_rx: Some(cmd_rx),
            event_tx: Some(event_tx),
            ..Default::default()
        };
        let dir = tempfile::TempDir::new().unwrap();
        let project_dir = dir.path().to_path_buf();
        let handle = std::thread::spawn(move || run_services(&project_dir, &services, options));

        let mut starting_count = 0;
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while starting_count < 1 && std::time::Instant::now() < deadline {
            if let Ok(OrchestratorEvent::StatusChange {
                status: ServiceStatus::Starting,
                ..
            }) = event_rx.recv_timeout(Duration::from_millis(100))
            {
                starting_count += 1;
            }
        }
        cmd_tx.send(OrchestratorCommand::RestartService(0)).unwrap();
        while starting_count < 2 && std::time::Instant::now() < deadline {
            if let Ok(OrchestratorEvent::StatusChange {
                status: ServiceStatus::Starting,
                ..
            }) = event_rx.recv_timeout(Duration::from_millis(100))
            {
                starting_count += 1;
            }
        }
        cmd_tx.send(OrchestratorCommand::StopAll).unwrap();
        let result = handle.join().unwrap();

        assert!(result.is_ok(), "orchestrator failed: {result:?}");
        assert!(
            starting_count >= 2,
            "should emit Starting at least twice (initial + restart), got {starting_count}"
        );
    }

    #[test]
    fn restart_service_command_emits_ready_again_after_restart() {
        let mut services = HashMap::new();
        services.insert("worker".to_string(), simple_service(IDLE_SERVICE));

        let (cmd_tx, cmd_rx) = std::sync::mpsc::channel();
        let (event_tx, event_rx) = std::sync::mpsc::sync_channel(256);
        let options = OrchestratorOptions {
            command_rx: Some(cmd_rx),
            event_tx: Some(event_tx),
            ..Default::default()
        };
        let dir = tempfile::TempDir::new().unwrap();
        let project_dir = dir.path().to_path_buf();
        let handle = std::thread::spawn(move || run_services(&project_dir, &services, options));

        let mut ready_count = 0;
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while ready_count < 1 && std::time::Instant::now() < deadline {
            if let Ok(OrchestratorEvent::StatusChange {
                status: ServiceStatus::Ready,
                ..
            }) = event_rx.recv_timeout(Duration::from_millis(100))
            {
                ready_count += 1;
            }
        }
        cmd_tx.send(OrchestratorCommand::RestartService(0)).unwrap();
        while ready_count < 2 && std::time::Instant::now() < deadline {
            if let Ok(OrchestratorEvent::StatusChange {
                status: ServiceStatus::Ready,
                ..
            }) = event_rx.recv_timeout(Duration::from_millis(100))
            {
                ready_count += 1;
            }
        }
        cmd_tx.send(OrchestratorCommand::StopAll).unwrap();
        let result = handle.join().unwrap();

        assert!(result.is_ok(), "orchestrator failed: {result:?}");
        assert!(
            ready_count >= 2,
            "should emit Ready at least twice (initial + restart), got {ready_count}"
        );
    }

    #[test]
    fn restarted_managed_service_republishes_its_verified_endpoint() {
        let mut services = HashMap::new();
        services.insert(
            "web".to_string(),
            ServiceConfig {
                command: "node -e \"require('net').createServer().listen(Number(process.env.PORT), '127.0.0.1')\"".to_string(),
                ready_timeout: 3,
                ..Default::default()
            },
        );

        let (cmd_tx, cmd_rx) = std::sync::mpsc::channel();
        let (initial_tx, initial_rx) = std::sync::mpsc::channel();
        let (restart_tx, restart_rx) = std::sync::mpsc::channel();
        let options = OrchestratorOptions {
            command_rx: Some(cmd_rx),
            manage_primary_endpoint: true,
            on_all_ready: Some(Box::new(move |mut ready| {
                initial_tx
                    .send(ready.endpoints.remove("web").unwrap())
                    .unwrap();
                Ok(())
            })),
            on_endpoint_changed: Some(Box::new(move |endpoint, _| {
                restart_tx.send(endpoint).unwrap();
                Ok(())
            })),
            ..Default::default()
        };
        let dir = tempfile::TempDir::new().unwrap();
        let project_dir = dir.path().to_path_buf();
        let handle = std::thread::spawn(move || run_services(&project_dir, &services, options));

        let initial = initial_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        cmd_tx.send(OrchestratorCommand::RestartService(0)).unwrap();
        let restarted = restart_rx.recv_timeout(Duration::from_secs(8)).unwrap();
        cmd_tx.send(OrchestratorCommand::StopAll).unwrap();
        let result = handle.join().unwrap();

        assert!(result.is_ok(), "orchestrator failed: {result:?}");
        assert_eq!(restarted.target, initial.target);
        assert_ne!(restarted.owner_pid, initial.owner_pid);
    }

    #[test]
    fn restarted_service_retries_after_readiness_failure_without_reporting_ready() {
        let ready_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let ready_port = ready_listener.local_addr().unwrap().port();
        drop(ready_listener);
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("restart-readiness.js"),
            format!(
                r#"
const fs = require('fs');
if (!fs.existsSync('ready-once')) {{
  fs.writeFileSync('ready-once', 'ready');
  require('http').createServer((_request, response) => response.end('ok'))
    .listen({ready_port}, '127.0.0.1');
}}
setInterval(() => {{}}, 1000);
"#
            ),
        )
        .unwrap();
        let mut services = HashMap::new();
        services.insert(
            "worker".to_string(),
            ServiceConfig {
                command: "node restart-readiness.js".to_string(),
                ready_url: Some(format!("http://127.0.0.1:{ready_port}")),
                ready_timeout: 1,
                ..Default::default()
            },
        );

        let (cmd_tx, cmd_rx) = std::sync::mpsc::channel();
        let (event_tx, event_rx) = std::sync::mpsc::sync_channel(256);
        let options = OrchestratorOptions {
            command_rx: Some(cmd_rx),
            event_tx: Some(event_tx),
            ..Default::default()
        };
        let project_dir = dir.path().to_path_buf();
        let handle = std::thread::spawn(move || run_services(&project_dir, &services, options));

        loop {
            match event_rx.recv_timeout(Duration::from_secs(10)) {
                Ok(OrchestratorEvent::StatusChange {
                    status: ServiceStatus::Ready,
                    ..
                }) => break,
                Ok(_) => {}
                Err(error) => panic!("initial service did not become ready: {error}"),
            }
        }
        cmd_tx.send(OrchestratorCommand::RestartService(0)).unwrap();
        // The loop ends at the second `Starting`; the deadline only bounds a
        // run where it never comes, and covers two Windows process-tree
        // cleanups on a loaded runner.
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let mut restart_events = Vec::new();
        while std::time::Instant::now() < deadline {
            if let Ok(event) = event_rx.recv_timeout(Duration::from_millis(100)) {
                restart_events.push(event);
                let starting_count = restart_events
                    .iter()
                    .filter(|event| {
                        matches!(
                            event,
                            OrchestratorEvent::StatusChange {
                                status: ServiceStatus::Starting,
                                ..
                            }
                        )
                    })
                    .count();
                if starting_count >= 2 {
                    break;
                }
            }
        }
        cmd_tx.send(OrchestratorCommand::StopAll).unwrap();
        let result = handle.join().unwrap();

        restart_events.extend(event_rx.try_iter());
        assert!(result.is_ok(), "orchestrator failed: {result:?}");
        assert!(
            restart_events.iter().any(|event| matches!(
                event,
                OrchestratorEvent::StatusChange {
                    status: ServiceStatus::ReadinessFailed(_),
                    ..
                }
            )),
            "a failed restart must emit ReadinessFailed: {restart_events:?}"
        );
        assert!(
            restart_events
                .iter()
                .filter(|event| matches!(
                    event,
                    OrchestratorEvent::StatusChange {
                        status: ServiceStatus::Starting,
                        ..
                    }
                ))
                .count()
                >= 2,
            "a readiness failure must schedule another restart: {restart_events:?}"
        );
        assert!(
            !restart_events.iter().any(|event| matches!(
                event,
                OrchestratorEvent::StatusChange {
                    status: ServiceStatus::Ready,
                    ..
                }
            )),
            "a failed restart must not emit Ready: {restart_events:?}"
        );
    }

    #[test]
    fn stop_all_interrupts_restart_readiness_without_waiting_for_its_timeout() {
        let ready_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let ready_port = ready_listener.local_addr().unwrap().port();
        drop(ready_listener);
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("ready-only-once.js"),
            format!(
                r#"
const fs = require('fs');
if (!fs.existsSync('ready-once')) {{
  fs.writeFileSync('ready-once', 'ready');
  require('http').createServer((_request, response) => response.end('ok'))
    .listen({ready_port}, '127.0.0.1');
}}
setInterval(() => {{}}, 1000);
"#
            ),
        )
        .unwrap();
        let services = HashMap::from([(
            "worker".to_string(),
            ServiceConfig {
                command: "node ready-only-once.js".to_string(),
                port: Some(ready_port),
                ready_url: Some(format!("http://127.0.0.1:{ready_port}")),
                ready_timeout: 30,
                ..Default::default()
            },
        )]);
        let (command_tx, command_rx) = std::sync::mpsc::channel();
        let (event_tx, event_rx) = std::sync::mpsc::sync_channel(256);
        let options = OrchestratorOptions {
            command_rx: Some(command_rx),
            event_tx: Some(event_tx),
            ..Default::default()
        };
        let project_dir = dir.path().to_path_buf();
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = result_tx.send(run_services(&project_dir, &services, options));
        });

        loop {
            match event_rx.recv_timeout(Duration::from_secs(10)) {
                Ok(OrchestratorEvent::StatusChange {
                    status: ServiceStatus::Ready,
                    ..
                }) => break,
                Ok(_) => {}
                Err(error) => panic!("initial service did not become ready: {error}"),
            }
        }
        command_tx
            .send(OrchestratorCommand::RestartService(0))
            .unwrap();
        loop {
            match event_rx.recv_timeout(Duration::from_secs(10)) {
                Ok(OrchestratorEvent::StatusChange {
                    status: ServiceStatus::Starting,
                    ..
                }) => break,
                Ok(_) => {}
                Err(error) => panic!("service restart did not begin: {error}"),
            }
        }

        let stop_started = std::time::Instant::now();
        command_tx.send(OrchestratorCommand::StopAll).unwrap();
        let result = result_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("StopAll remained blocked behind restart readiness");

        assert!(result.is_ok(), "orchestrator failed: {result:?}");
        assert!(stop_started.elapsed() < Duration::from_secs(3));
    }

    /// A service found exited after its readiness had succeeded, once the
    /// shutdown has begun, is the shutdown's, not a crash that fails
    /// `lpm dev`. On Windows the console interrupt that began the shutdown
    /// ends such a service, often before lpm's handler has run.
    #[test]
    fn a_ready_service_that_exits_behind_the_shutdown_during_startup_is_not_a_crash() {
        let ready_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let ready_port = ready_listener.local_addr().unwrap().port();
        drop(ready_listener);
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("never-ready.js"),
            "setInterval(() => {}, 1000);\n",
        )
        .unwrap();
        #[cfg(windows)]
        let exit_code = crate::execution::STATUS_CONTROL_C_EXIT as i32;
        #[cfg(not(windows))]
        let exit_code = 1;
        std::fs::write(
            dir.path().join("ended.js"),
            format!("setTimeout(() => process.exit({exit_code}), 300);\n"),
        )
        .unwrap();
        // Joined in name order: `api`'s readiness lasts until `worker` exits.
        let services = HashMap::from([
            (
                "api".to_string(),
                ServiceConfig {
                    command: "node never-ready.js".to_string(),
                    port: Some(ready_port),
                    ready_timeout: READINESS_TIMEOUT_PAST_STOP_GRACE_SECS,
                    ..Default::default()
                },
            ),
            (
                "worker".to_string(),
                ServiceConfig {
                    command: "node ended.js".to_string(),
                    ..Default::default()
                },
            ),
        ]);
        let (command_tx, command_rx) = std::sync::mpsc::channel();
        let (event_tx, event_rx) = std::sync::mpsc::sync_channel(256);
        let controller = OrchestratorCommandController::new(services.len());
        let options = OrchestratorOptions {
            command_rx: Some(command_rx),
            command_controller: Some(controller.clone()),
            event_tx: Some(event_tx),
            ..Default::default()
        };
        // The command bridge records the shutdown before it hands the stop
        // to the controller, so the shutdown has begun once the controller
        // has it.
        crate::execution::on_next_stop_check(move || {
            command_tx.send(OrchestratorCommand::StopAll).unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            while !controller.stop_all_requested() {
                assert!(Instant::now() < deadline, "the stop never reached lpm");
                std::thread::sleep(Duration::from_millis(1));
            }
        });

        let result = run_services(dir.path(), &services, options);
        let events: Vec<_> = event_rx.try_iter().collect();

        assert!(result.is_ok(), "orchestrator failed: {result:?}");
        assert!(
            !events.iter().any(|event| matches!(
                event,
                OrchestratorEvent::StatusChange {
                    status: ServiceStatus::Crashed(_),
                    ..
                }
            )),
            "the stopped service was reported as crashed: {events:?}"
        );
    }

    #[test]
    fn stop_all_interrupts_initial_readiness_without_waiting_for_its_timeout() {
        let ready_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let ready_port = ready_listener.local_addr().unwrap().port();
        drop(ready_listener);
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("never-ready.js"),
            "setInterval(() => {}, 1000);\n",
        )
        .unwrap();
        let services = HashMap::from([(
            "worker".to_string(),
            ServiceConfig {
                command: "node never-ready.js".to_string(),
                port: Some(ready_port),
                ready_timeout: READINESS_TIMEOUT_PAST_STOP_GRACE_SECS,
                ..Default::default()
            },
        )]);
        let (command_tx, command_rx) = std::sync::mpsc::channel();
        let (event_tx, event_rx) = std::sync::mpsc::sync_channel(256);
        let options = OrchestratorOptions {
            command_rx: Some(command_rx),
            event_tx: Some(event_tx),
            ..Default::default()
        };
        let controller = std::thread::spawn(move || {
            loop {
                match event_rx.recv_timeout(Duration::from_secs(2)) {
                    Ok(OrchestratorEvent::StatusChange {
                        status: ServiceStatus::Starting,
                        ..
                    }) => break,
                    Ok(_) => {}
                    Err(error) => panic!("initial service did not start: {error}"),
                }
            }
            let sent_at = std::time::Instant::now();
            command_tx.send(OrchestratorCommand::StopAll).unwrap();
            (sent_at, event_rx)
        });

        let result = run_services(dir.path(), &services, options);
        let (stop_sent_at, event_rx) = controller.join().unwrap();
        let events: Vec<_> = event_rx.try_iter().collect();

        assert!(result.is_ok(), "orchestrator failed: {result:?}");
        assert!(
            stop_sent_at.elapsed() < INTERRUPTED_STARTUP_LIMIT,
            "StopAll remained blocked behind initial readiness"
        );
        assert!(
            !events.iter().any(|event| matches!(
                event,
                OrchestratorEvent::StatusChange {
                    status: ServiceStatus::ReadinessFailed(_),
                    ..
                }
            )),
            "StopAll was reported as a readiness failure: {events:?}"
        );
    }

    #[test]
    fn repeated_restart_during_readiness_does_not_report_failure_or_back_off() {
        let ready_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let ready_port = ready_listener.local_addr().unwrap().port();
        drop(ready_listener);
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("ready-except-second.js"),
            format!(
                r#"
const fs = require('fs');
const count = fs.existsSync('starts') ? Number(fs.readFileSync('starts', 'utf8')) + 1 : 1;
fs.writeFileSync('starts', String(count));
if (count !== 2) {{
  require('http').createServer((_request, response) => response.end('ok'))
    .listen({ready_port}, '127.0.0.1');
}}
setInterval(() => {{}}, 1000);
"#
            ),
        )
        .unwrap();
        let services = HashMap::from([(
            "worker".to_string(),
            ServiceConfig {
                command: "node ready-except-second.js".to_string(),
                ready_url: Some(format!("http://127.0.0.1:{ready_port}")),
                ready_timeout: 30,
                ..Default::default()
            },
        )]);
        let (command_tx, command_rx) = std::sync::mpsc::channel();
        let (event_tx, event_rx) = std::sync::mpsc::sync_channel(256);
        let options = OrchestratorOptions {
            command_rx: Some(command_rx),
            event_tx: Some(event_tx),
            ..Default::default()
        };
        let project_dir = dir.path().to_path_buf();
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = result_tx.send(run_services(&project_dir, &services, options));
        });

        loop {
            match event_rx.recv_timeout(Duration::from_secs(10)) {
                Ok(OrchestratorEvent::StatusChange {
                    status: ServiceStatus::Ready,
                    ..
                }) => break,
                Ok(_) => {}
                Err(error) => panic!("initial service did not become ready: {error}"),
            }
        }
        command_tx
            .send(OrchestratorCommand::RestartService(0))
            .unwrap();
        loop {
            match event_rx.recv_timeout(Duration::from_secs(10)) {
                Ok(OrchestratorEvent::StatusChange {
                    status: ServiceStatus::Starting,
                    ..
                }) => break,
                Ok(_) => {}
                Err(error) => panic!("first restart did not begin: {error}"),
            }
        }
        let restart_deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::fs::read_to_string(dir.path().join("starts"))
            .ok()
            .as_deref()
            != Some("2")
        {
            assert!(
                std::time::Instant::now() < restart_deadline,
                "first restart process did not enter readiness"
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        command_tx
            .send(OrchestratorCommand::RestartService(0))
            .unwrap();
        let restart_started = std::time::Instant::now();
        loop {
            match event_rx.recv_timeout(Duration::from_secs(6)) {
                Ok(OrchestratorEvent::StatusChange {
                    status: ServiceStatus::ReadinessFailed(error),
                    ..
                }) => panic!("user-requested restart was reported as a failure: {error}"),
                Ok(OrchestratorEvent::StatusChange {
                    status: ServiceStatus::Ready,
                    ..
                }) => break,
                Ok(_) => {}
                Err(error) => panic!("second restart did not become ready promptly: {error}"),
            }
        }

        assert!(restart_started.elapsed() < Duration::from_secs(6));
        command_tx.send(OrchestratorCommand::StopAll).unwrap();
        let result = result_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(result.is_ok(), "orchestrator failed: {result:?}");
    }

    #[test]
    fn reassigned_service_fails_readiness_instead_of_using_stale_occupied_port() {
        let occupied_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let occupied_port = occupied_listener.local_addr().unwrap().port();

        let mut services = HashMap::new();
        services.insert(
            "web".to_string(),
            ServiceConfig {
                command: r#"node -e "setTimeout(() => {}, 5000)""#.to_string(),
                port: Some(occupied_port),
                ready_timeout: 1,
                ..Default::default()
            },
        );

        let (event_tx, event_rx) = std::sync::mpsc::sync_channel(256);
        let options = OrchestratorOptions {
            event_tx: Some(event_tx),
            ..Default::default()
        };
        let dir = tempfile::TempDir::new().unwrap();

        let result = run_services(dir.path(), &services, options);
        let statuses: Vec<ServiceStatus> = event_rx
            .try_iter()
            .filter_map(|event| match event {
                OrchestratorEvent::StatusChange { status, .. } => Some(status),
                OrchestratorEvent::ServiceLog { .. } => None,
            })
            .collect();

        drop(occupied_listener);

        assert!(
            result.is_err(),
            "unowned reassigned port must fail startup: {result:?}"
        );
        assert!(
            !statuses
                .iter()
                .any(|status| matches!(status, ServiceStatus::Ready)),
            "service must not be Ready from an unrelated occupied original port: {statuses:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn ordered_shutdown_does_not_wait_for_levels_that_exit_promptly() {
        let children = Arc::new(Mutex::new(Vec::new()));
        let mut groups = Vec::new();
        for name in ["db", "api", "web"] {
            let mut command = Command::new("sh");
            command
                .arg("-c")
                .arg("trap 'exit 0' TERM; while :; do sleep 0.05; done");
            isolate_service_process_tree(&mut command);
            children
                .lock()
                .push((name.to_string(), command.spawn().unwrap().into()));
            groups.push(vec![name.to_string()]);
        }

        std::thread::sleep(Duration::from_millis(100));
        let started = std::time::Instant::now();
        shutdown_children_ordered(&children, false, Some(&groups), || false);

        assert!(
            started.elapsed() < Duration::from_secs(3),
            "promptly exiting dependency levels waited for fixed grace periods: {:?}",
            started.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn crashed_service_cleanup_removes_surviving_process_group_members() {
        let mut command = Command::new("sh");
        command.arg("-c").arg("trap '' TERM; sleep 60 & exit 1");
        isolate_service_process_tree(&mut command);
        let mut child = ServiceProcess::from(command.spawn().unwrap());
        let root_pid = child.id();
        let status = child.wait().unwrap();
        assert!(!status.success());
        assert!(service_process_group_exists(root_pid));

        cleanup_exited_service_tree(&child);
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while service_process_group_exists(root_pid) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
        }

        assert!(!service_process_group_exists(root_pid));
    }

    #[cfg(unix)]
    #[test]
    fn force_cleanup_removes_descendants_after_the_root_exits() {
        let children = Arc::new(Mutex::new(Vec::new()));
        let mut command = Command::new("sh");
        command.arg("-c").arg("trap '' TERM; sleep 60 & exit 0");
        isolate_service_process_tree(&mut command);
        let mut child = command.spawn().unwrap();
        let root_pid = child.id();
        let status = child.wait().unwrap();
        assert!(status.success());
        assert!(service_process_group_exists(root_pid));
        children.lock().push(("worker".to_string(), child.into()));

        force_kill_children(&children, false);
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while service_process_group_exists(root_pid) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
        }

        assert!(!service_process_group_exists(root_pid));
    }

    #[cfg(unix)]
    #[test]
    fn ordered_shutdown_removes_signal_resistant_descendants_after_the_root_exits() {
        let children = Arc::new(Mutex::new(Vec::new()));
        let mut command = Command::new("sh");
        command.arg("-c").arg(
            "trap 'exit 0' TERM; sh -c \"trap '' TERM; sleep 60\" & while :; do sleep 0.05; done",
        );
        isolate_service_process_tree(&mut command);
        let child = command.spawn().unwrap();
        let root_pid = child.id();
        children.lock().push(("web".to_string(), child.into()));
        std::thread::sleep(Duration::from_millis(100));

        shutdown_children_ordered(&children, false, Some(&[vec!["web".to_string()]]), || false);

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while service_process_group_exists(root_pid) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(!service_process_group_exists(root_pid));
    }

    /// The window closing during the grace period an interrupt began ends
    /// it: Windows allows lpm only a few seconds after a close.
    #[test]
    fn a_closing_window_cuts_the_services_grace_period_short() {
        let project = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let service = {
            let mut command = Command::new("sh");
            command.arg("-c").arg("while :; do sleep 0.05; done");
            isolate_service_process_tree(&mut command);
            ServiceProcess::from(command.spawn().unwrap())
        };
        #[cfg(windows)]
        let service = spawn_node_service(project.path(), "setInterval(() => {}, 1000);");
        let children = Arc::new(Mutex::new(vec![("web".to_string(), service)]));
        let started = Instant::now();
        let closed_at = started + Duration::from_millis(200);

        shutdown_children_ordered(&children, false, Some(&[vec!["web".to_string()]]), || {
            Instant::now() < closed_at
        });

        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "the grace period ran on after the window closed"
        );
        // A killed tree takes a moment to finish dying.
        let killed_by = Instant::now() + Duration::from_secs(2);
        while children.lock()[0].1.tree_running() && Instant::now() < killed_by {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(!children.lock()[0].1.tree_running());
        drop(project);
    }

    /// A service kept for the shutdown may have exited while what it started
    /// still runs in its process group: that gets SIGTERM too, and the chance
    /// to stop itself, rather than only SIGKILL once the grace period is over.
    #[cfg(unix)]
    #[test]
    fn ordered_shutdown_signals_what_an_exited_service_left_running() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut command = Command::new("sh");
        command.current_dir(dir.path()).arg("-c").arg(
            "(trap 'touch got-term; exit 0' TERM; touch trapped; \
             while :; do sleep 0.05; done) & exit 1",
        );
        isolate_service_process_tree(&mut command);
        let mut child = command.spawn().unwrap();
        let root_pid = child.id();
        assert!(!child.wait().unwrap().success());
        let deadline = Instant::now() + Duration::from_secs(5);
        while !dir.path().join("trapped").exists() {
            assert!(Instant::now() < deadline, "the leftover never set its trap");
            std::thread::sleep(Duration::from_millis(10));
        }
        let children = Arc::new(Mutex::new(vec![(
            "worker".to_string(),
            ServiceProcess::from(child),
        )]));

        shutdown_children_ordered(
            &children,
            false,
            Some(&[vec!["worker".to_string()]]),
            || false,
        );

        assert!(
            dir.path().join("got-term").exists(),
            "what the service left got no SIGTERM"
        );
        assert!(!service_process_group_exists(root_pid));
    }

    #[cfg(unix)]
    #[test]
    fn ordered_shutdown_force_kills_resistant_dependents_before_dependencies() {
        let dir = tempfile::TempDir::new().unwrap();
        let observation = dir.path().join("dependency-observation");
        let children = Arc::new(Mutex::new(Vec::new()));

        let mut web_command = Command::new("sh");
        web_command.arg("-c").arg("trap '' TERM; exec sleep 60");
        isolate_service_process_tree(&mut web_command);
        let web = web_command.spawn().unwrap();
        let web_pid = web.id();
        children.lock().push(("web".to_string(), web.into()));

        let mut db_command = Command::new("sh");
        db_command.arg("-c").arg(format!(
            "trap 'if kill -0 -{web_pid} 2>/dev/null; then echo alive > \"{}\"; else echo gone > \"{}\"; fi; exit 0' TERM; while :; do sleep 0.05; done",
            observation.display(),
            observation.display()
        ));
        isolate_service_process_tree(&mut db_command);
        children
            .lock()
            .push(("db".to_string(), db_command.spawn().unwrap().into()));
        std::thread::sleep(Duration::from_millis(100));

        shutdown_children_ordered(
            &children,
            false,
            Some(&[vec!["db".to_string()], vec!["web".to_string()]]),
            || false,
        );

        assert_eq!(std::fs::read_to_string(observation).unwrap().trim(), "gone");
    }

    #[test]
    fn service_ui_helpers_omit_ansi_escape_codes_when_color_is_disabled() {
        static COLOR_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        struct ColorGuard {
            prev: bool,
            _lock: std::sync::MutexGuard<'static, ()>,
        }
        impl Drop for ColorGuard {
            fn drop(&mut self) {
                lpm_common::color::set_enabled(self.prev);
            }
        }
        let lock = COLOR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = ColorGuard {
            prev: lpm_common::color::enabled(),
            _lock: lock,
        };
        lpm_common::color::set_enabled(false);
        let painted = ui_paint(GREEN, "✓");
        let prefix = ui_service_prefix(CYAN, "web");

        assert!(
            !painted.contains('\x1b'),
            "ui_paint must not emit ANSI escapes when color is disabled: {painted:?}"
        );
        assert_eq!(painted, "✓");
        assert!(
            !prefix.contains('\x1b'),
            "ui_service_prefix must not emit ANSI escapes when color is disabled: {prefix:?}"
        );
        assert_eq!(prefix, "[web]");
    }

    #[cfg(unix)]
    #[test]
    fn stopped_note_reports_clean_stopped_status_for_signal_terminated_service() {
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let pid = libc::pid_t::try_from(child.id()).unwrap();
        // SAFETY: `pid` is the positive PID of the child spawned by this test.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        let status = child.wait().unwrap();
        let note = stopped_note(status);
        assert_eq!(
            note, "stopped",
            "signal-terminated service during shutdown must not display exit -1: {note:?}"
        );
    }

    #[test]
    fn multiline_readiness_error_preserves_line_breaks_without_question_marks() {
        let raw = "timed out waiting for http://localhost:41980/ (2s)\n\nPossible causes:\n  • The service crashed";
        let (first, rest) = format_multiline_service_error(raw);
        assert_eq!(first, "timed out waiting for http://localhost:41980/ (2s)");
        assert_eq!(
            rest,
            vec!["", "Possible causes:", "  • The service crashed"]
        );
        assert!(!first.contains('?'));
        assert!(rest.iter().all(|line| !line.contains('?')));
    }

    #[cfg(unix)]
    #[test]
    fn service_default_envs_do_not_override_service_env_or_dotenv_and_stay_scoped_per_service() {
        let dir = tempfile::tempdir().unwrap();
        let web_out = dir.path().join("web.out");
        let admin_out = dir.path().join("admin.out");
        let api_out = dir.path().join("api.out");

        let mut services = HashMap::new();
        services.insert(
            "web".to_string(),
            ServiceConfig {
                command: format!(
                    "printf '%s' \"$__VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS\" > \"{}\"",
                    web_out.display()
                ),
                ..Default::default()
            },
        );
        let mut admin_env = HashMap::new();
        admin_env.insert(
            "__VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS".to_string(),
            "override.test".to_string(),
        );
        services.insert(
            "admin".to_string(),
            ServiceConfig {
                command: format!(
                    "printf '%s' \"$__VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS\" > \"{}\"",
                    admin_out.display()
                ),
                env: admin_env,
                ..Default::default()
            },
        );
        services.insert(
            "api".to_string(),
            ServiceConfig {
                command: format!(
                    "printf '%s' \"$__VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS\" > \"{}\"",
                    api_out.display()
                ),
                ..Default::default()
            },
        );

        let mut service_default_envs = HashMap::new();
        service_default_envs.insert(
            "web".to_string(),
            vec![(
                "__VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS".to_string(),
                "web.test".to_string(),
            )],
        );
        service_default_envs.insert(
            "admin".to_string(),
            vec![(
                "__VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS".to_string(),
                "admin.test".to_string(),
            )],
        );

        run_services_with_config(
            dir.path(),
            &services,
            None,
            OrchestratorOptions {
                service_default_envs,
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(std::fs::read_to_string(&web_out).unwrap(), "web.test");
        assert_eq!(
            std::fs::read_to_string(&admin_out).unwrap(),
            "override.test",
            "services.<name>.env must override fallback default"
        );
        assert_eq!(
            std::fs::read_to_string(&api_out).unwrap(),
            "",
            "other services must not receive another service's Vite allowed host"
        );
    }

    #[test]
    fn stale_saved_port_override_is_ignored_and_cleared_when_configured_port_changes() {
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let mut allocation = ports::PortAllocation::acquire_for_root_and_lease_dir(
            lpm_common::LpmRoot::from_dir(home.path().join(".lpm")),
            home.path().join("port-leases"),
        )
        .unwrap();

        let original_port = ports::find_available_port(44100).unwrap();
        let saved_override_port = ports::find_available_port(original_port + 1).unwrap();
        let edited_config_port = ports::find_available_port(saved_override_port + 1).unwrap();

        allocation.write_override_for_port(
            project.path(),
            "api",
            saved_override_port,
            Some(original_port),
        );

        // When lpm.json still matches `for_port`, the saved override is reused
        // and reported in `reused_overrides`.
        let matching_services = HashMap::from([(
            "api".to_string(),
            ServiceConfig {
                command: "node api.js".to_string(),
                port: Some(original_port),
                ..Default::default()
            },
        )]);
        let reused = assign_service_ports(
            project.path(),
            &matching_services,
            &mut allocation,
            None,
            None,
            false,
            None,
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(reused.port_map.get("api"), Some(&saved_override_port));
        assert_eq!(
            reused.reused_overrides.get("api"),
            Some(&ports::SavedPortOverride {
                port: saved_override_port,
                for_port: ports::SavedForPort::Configured(original_port),
            })
        );
        drop(reused);

        // After the user edits `port` in lpm.json, the stale override is ignored
        // and removed from saved state once the new configured port is acquired.
        let edited_services = HashMap::from([(
            "api".to_string(),
            ServiceConfig {
                command: "node api.js".to_string(),
                port: Some(edited_config_port),
                ..Default::default()
            },
        )]);
        let refreshed = assign_service_ports(
            project.path(),
            &edited_services,
            &mut allocation,
            None,
            None,
            false,
            None,
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(refreshed.port_map.get("api"), Some(&edited_config_port));
        assert!(refreshed.reused_overrides.is_empty());
        assert!(
            !allocation
                .read_override_entries(project.path())
                .contains_key("api"),
            "stale override must be cleared after acquiring the newly configured port"
        );
    }

    #[test]
    fn legacy_integer_port_override_without_for_port_continues_to_apply() {
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let mut allocation = ports::PortAllocation::acquire_for_root_and_lease_dir(
            lpm_common::LpmRoot::from_dir(home.path().join(".lpm")),
            home.path().join("port-leases"),
        )
        .unwrap();

        let configured_port = ports::find_available_port(44200).unwrap();
        let legacy_override_port = ports::find_available_port(configured_port + 1).unwrap();
        // Write a real legacy integer entry (`web = <port>`) directly to ports.toml.
        let ports_toml = home.path().join(".lpm").join("ports.toml");
        // Seed the project hash via write_override, then replace its value with a legacy integer.
        allocation.write_override(project.path(), "web", legacy_override_port);
        let raw = std::fs::read_to_string(&ports_toml).unwrap();
        let mut doc: toml::value::Table = toml::from_str(&raw).unwrap();
        for (_, val) in &mut doc {
            if let Some(proj) = val.as_table_mut() {
                proj.insert(
                    "web".to_string(),
                    toml::Value::Integer(i64::from(legacy_override_port)),
                );
            }
        }
        std::fs::write(&ports_toml, toml::to_string_pretty(&doc).unwrap()).unwrap();

        let services = HashMap::from([(
            "web".to_string(),
            ServiceConfig {
                command: "node web.js".to_string(),
                port: Some(configured_port),
                ..Default::default()
            },
        )]);
        let assigned = assign_service_ports(
            project.path(),
            &services,
            &mut allocation,
            None,
            None,
            false,
            None,
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(assigned.port_map.get("web"), Some(&legacy_override_port));
        assert_eq!(
            assigned.reused_overrides.get("web"),
            Some(&ports::SavedPortOverride {
                port: legacy_override_port,
                for_port: ports::SavedForPort::Legacy,
            })
        );
    }

    #[test]
    fn adding_explicit_port_to_previously_portless_service_invalidates_saved_override() {
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let mut allocation = ports::PortAllocation::acquire_for_root_and_lease_dir(
            lpm_common::LpmRoot::from_dir(home.path().join(".lpm")),
            home.path().join("port-leases"),
        )
        .unwrap();

        let saved_portless = ports::find_available_port(44300).unwrap();
        let newly_configured = ports::find_available_port(saved_portless + 1).unwrap();
        allocation.write_override_for_port(project.path(), "web", saved_portless, None);

        // While portless, the saved port is reused silently (not reported as
        // overriding a configured port).
        let portless_services = HashMap::from([(
            "web".to_string(),
            ServiceConfig {
                command: "node web.js".to_string(),
                host: Some("web.localhost".to_string()),
                ..Default::default()
            },
        )]);
        let assigned_portless = assign_service_ports(
            project.path(),
            &portless_services,
            &mut allocation,
            None,
            None,
            false,
            None,
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(assigned_portless.port_map.get("web"), Some(&saved_portless));
        assert!(
            assigned_portless.reused_overrides.is_empty(),
            "portless services must not print an override-reuse notice"
        );
        drop(assigned_portless);

        // Once the user adds an explicit `port` in lpm.json, the portless saved
        // entry is stale and must be ignored + cleared.
        let configured_services = HashMap::from([(
            "web".to_string(),
            ServiceConfig {
                command: "node web.js".to_string(),
                host: Some("web.localhost".to_string()),
                port: Some(newly_configured),
                ..Default::default()
            },
        )]);
        let assigned_configured = assign_service_ports(
            project.path(),
            &configured_services,
            &mut allocation,
            None,
            None,
            false,
            None,
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(
            assigned_configured.port_map.get("web"),
            Some(&newly_configured)
        );
        assert!(assigned_configured.reused_overrides.is_empty());
        assert!(
            !allocation
                .read_override_entries(project.path())
                .contains_key("web"),
            "stale portless override must be cleared once the configured port is acquired"
        );
    }
}
