//! Passive session publishing for long-lived servers launched via `lpm run`
//! or script shortcuts (such as `lpm start`, `lpm preview`, `lpm storybook`).
//!
//! Unlike `lpm dev`, ordinary scripts keep inherited stdio/TTY untouched and
//! incur zero listener-table or filesystem work unless the process is still
//! running after [`INITIAL_DELAY`]. A session record is published only once the
//! child process tree owns a single unambiguous, reachable loopback listener.

use crate::dev_endpoint::{
    DevEndpoint, listener_matches_target, listener_remains_owned_after_reachability,
    loopback_targets, target_is_reachable,
};
use crate::dev_session::{
    DevLaunchDetails, DevLaunchIdentity, DevSessionEndpoint, DevSessionLease, PreparedDevSession,
    PreviewUrl, ReadinessEvidence, TaskCachePolicy, resolved_home,
};
use crate::ports::{self, ListeningPort, ProcessIdentity};
use lpm_common::{LocalScheme, LpmRoot};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime};

/// Opt-out environment variable that disables passive script session publishing.
pub const LPM_NO_SESSION_ENV: &str = "LPM_NO_SESSION";

/// CI environment variables under which passive script session publishing stays off.
const CI_ENV_VARS: [&str; 5] = ["CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "CIRCLECI"];

/// Well-known debugger, database, and message-broker ports excluded from passive
/// browser-preview discovery so tools like `node --inspect` or local databases
/// are never published as web sessions or standalone tunnel targets.
const EXCLUDED_PASSIVE_PORTS: &[u16] = &[
    1433,  // Microsoft SQL Server
    2181,  // ZooKeeper
    3306,  // MySQL / MariaDB
    5432,  // PostgreSQL
    5433,  // PostgreSQL alternate
    5672,  // RabbitMQ / AMQP
    6379,  // Redis
    6380,  // Redis TLS
    9092,  // Kafka
    9222,  // Chrome DevTools Protocol
    9229,  // Node.js / V8 inspector
    11211, // Memcached
    27017, // MongoDB
];

const INITIAL_DELAY: Duration = Duration::from_millis(500);
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(30);
const INITIAL_POLL_INTERVAL: Duration = Duration::from_millis(500);
const MAX_POLL_INTERVAL: Duration = Duration::from_secs(4);
const KEEPER_REFRESH_INTERVAL: Duration = Duration::from_secs(15);
const LISTENER_SCAN_BUDGET: Duration = Duration::from_secs(2);

/// Offline resolver that computes a checkout's [`TaskCachePolicy`] once a
/// passive script session is actually published.
pub type TaskCachePolicyFn =
    fn(&LpmRoot, Option<&crate::lpm_json::LpmJsonConfig>, bool) -> TaskCachePolicy;

static TASK_CACHE_POLICY_RESOLVER: OnceLock<TaskCachePolicyFn> = OnceLock::new();

/// Registers the process-wide offline task-cache policy resolver (called once
/// by the CLI binary at startup).
pub fn register_task_cache_policy_resolver(resolver: TaskCachePolicyFn) {
    let _ = TASK_CACHE_POLICY_RESOLVER.set(resolver);
}

/// Facts captured when a script starts, used only if the script stays alive
/// long enough to open a verified server listener.
#[derive(Clone)]
pub struct PassiveSessionConfig {
    pub project_dir: PathBuf,
    pub script_name: String,
    pub environment: Option<String>,
    pub personal_overrides: bool,
}

#[derive(Clone, Copy)]
struct ObserverTiming {
    initial_delay: Duration,
    discovery_timeout: Duration,
    initial_poll_interval: Duration,
    max_poll_interval: Duration,
    keeper_refresh_interval: Duration,
    listener_scan_budget: Duration,
}

impl Default for ObserverTiming {
    fn default() -> Self {
        Self {
            initial_delay: INITIAL_DELAY,
            discovery_timeout: DISCOVERY_TIMEOUT,
            initial_poll_interval: INITIAL_POLL_INTERVAL,
            max_poll_interval: MAX_POLL_INTERVAL,
            keeper_refresh_interval: KEEPER_REFRESH_INTERVAL,
            listener_scan_budget: LISTENER_SCAN_BUDGET,
        }
    }
}

/// Returns whether a script invocation is eligible for passive session publishing.
pub fn should_observe_script_session(script_name: &str) -> bool {
    if script_name.is_empty() || is_excluded_script_name(script_name) {
        return false;
    }
    !env_disables_passive_session(|key| std::env::var_os(key))
}

/// Returns whether a script name belongs to test or internal scripts that should
/// never be published as live dev sessions.
pub(crate) fn is_excluded_script_name(script_name: &str) -> bool {
    let trimmed = script_name.trim();
    if trimmed.is_empty() || trimmed.starts_with('.') {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower == "test"
        || lower.starts_with("test:")
        || lower.starts_with("test-")
        || lower.starts_with("test_")
        || lower.ends_with(":test")
        || lower.ends_with("-test")
        || lower.ends_with("_test")
}

fn env_disables_passive_session(
    mut lookup: impl FnMut(&str) -> Option<std::ffi::OsString>,
) -> bool {
    if lookup(crate::script::LPM_SCRIPT_CHILD_ENV).is_some_and(|value| !value.is_empty()) {
        return true;
    }
    if lookup(LPM_NO_SESSION_ENV).is_some_and(|value| is_truthy_env(&value)) {
        return true;
    }
    CI_ENV_VARS
        .iter()
        .any(|key| lookup(key).is_some_and(|value| is_truthy_env(&value)))
}

fn is_truthy_env(value: &std::ffi::OsStr) -> bool {
    let Some(text) = value.to_str() else {
        return !value.is_empty();
    };
    let trimmed = text.trim();
    !trimmed.is_empty()
        && !trimmed.eq_ignore_ascii_case("0")
        && !trimmed.eq_ignore_ascii_case("false")
}

/// Returns whether `port` is a well-known debugger, database, or broker port
/// that passive discovery must ignore.
#[inline]
pub(crate) fn is_excluded_passive_port(port: u16) -> bool {
    EXCLUDED_PASSIVE_PORTS.binary_search(&port).is_ok()
}

/// RAII handle that stops the background observer thread and removes any
/// published session record as soon as the observed child exits or is stopped.
pub(crate) struct PassiveSessionGuard {
    cancel: Arc<AtomicBool>,
    wake: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl PassiveSessionGuard {
    /// Start passive observation for `root_pid` using production timings.
    pub(crate) fn start(root_pid: u32, config: PassiveSessionConfig) -> Option<Self> {
        Self::start_with_timing(root_pid, config, ObserverTiming::default())
    }

    fn start_with_timing(
        root_pid: u32,
        config: PassiveSessionConfig,
        timing: ObserverTiming,
    ) -> Option<Self> {
        let cancel = Arc::new(AtomicBool::new(false));
        let wake = Arc::new((Mutex::new(false), Condvar::new()));
        let thread_cancel = Arc::clone(&cancel);
        let thread_wake = Arc::clone(&wake);
        let identity = DevLaunchIdentity::new();
        let spawned = std::thread::Builder::new()
            .name("lpm-passive-session".to_string())
            .spawn(move || {
                run_observer(
                    root_pid,
                    config,
                    identity,
                    timing,
                    &thread_cancel,
                    &thread_wake,
                );
            });
        match spawned {
            Ok(handle) => Some(Self {
                cancel,
                wake,
                handle: Some(handle),
            }),
            Err(error) => {
                tracing::debug!(%error, "could not start passive session observer thread");
                None
            }
        }
    }
}

impl Drop for PassiveSessionGuard {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        {
            let mut stopped = self.wake.0.lock().unwrap_or_else(PoisonError::into_inner);
            *stopped = true;
        }
        self.wake.1.notify_all();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn wait_for_stop(wake: &(Mutex<bool>, Condvar), duration: Duration) -> bool {
    let guard = wake.0.lock().unwrap_or_else(PoisonError::into_inner);
    if *guard {
        return true;
    }
    let (guard, _) = wake
        .1
        .wait_timeout_while(guard, duration, |stopped| !*stopped)
        .unwrap_or_else(PoisonError::into_inner);
    *guard
}

fn run_observer(
    root_pid: u32,
    config: PassiveSessionConfig,
    identity: DevLaunchIdentity,
    timing: ObserverTiming,
    cancel: &AtomicBool,
    wake: &(Mutex<bool>, Condvar),
) {
    if wait_for_stop(wake, timing.initial_delay) || cancel.load(Ordering::Acquire) {
        return;
    }

    let Ok(home) = LpmRoot::from_env().map(|root| resolved_home(&root)) else {
        return;
    };

    let discovery_deadline = Instant::now() + timing.discovery_timeout;
    let mut poll_interval = timing.initial_poll_interval;
    let mut lease: Option<(DevSessionLease, Option<u32>, Option<ProcessIdentity>)> = None;

    while !cancel.load(Ordering::Acquire) {
        let now = Instant::now();
        if now >= discovery_deadline {
            break;
        }
        let scan_deadline = (now + timing.listener_scan_budget).min(discovery_deadline);
        if let Some(endpoint) = discover_passive_endpoint(root_pid, scan_deadline, cancel) {
            if cancel.load(Ordering::Acquire) {
                return;
            }
            if let Some(published) = publish_passive_endpoint(&home, &config, &identity, endpoint) {
                lease = Some(published);
                break;
            }
        }
        if cancel.load(Ordering::Acquire) || !ports::process_is_running(root_pid) {
            return;
        }
        let remaining = discovery_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        if wait_for_stop(wake, poll_interval.min(remaining)) {
            return;
        }
        poll_interval = (poll_interval * 2).min(timing.max_poll_interval);
    }

    let Some((mut current_lease, mut owner_pid, mut owner_identity)) = lease else {
        return;
    };

    while !wait_for_stop(wake, timing.keeper_refresh_interval) {
        if cancel.load(Ordering::Acquire) {
            break;
        }
        let owner_changed = match (owner_pid, owner_identity.as_ref()) {
            (Some(pid), Some(expected)) => {
                ports::process_identity_for_pid(pid).as_ref() != Some(expected)
            }
            _ => false,
        };
        if owner_changed {
            let scan_deadline = Instant::now() + timing.listener_scan_budget;
            if let Some(endpoint) = discover_passive_endpoint(root_pid, scan_deadline, cancel)
                && !cancel.load(Ordering::Acquire)
                && let Some((replacement, next_pid, next_identity)) =
                    publish_passive_endpoint(&home, &config, &identity, endpoint)
            {
                current_lease = replacement;
                owner_pid = next_pid;
                owner_identity = next_identity;
                continue;
            }
        }
        if let Err(error) = current_lease.refresh() {
            tracing::debug!(%error, "could not refresh passive session record");
        }
    }
    drop(current_lease);
}

fn publish_passive_endpoint(
    home: &LpmRoot,
    config: &PassiveSessionConfig,
    identity: &DevLaunchIdentity,
    endpoint: DevEndpoint,
) -> Option<(DevSessionLease, Option<u32>, Option<ProcessIdentity>)> {
    let preview = PreviewUrl {
        scheme: endpoint.target.scheme,
        host: "localhost".to_string(),
        port: endpoint.target.port,
        base_path: endpoint.target.base_path.clone(),
        address: Some(endpoint.target.address),
        any_loopback_family: endpoint.target.any_loopback_family,
    };
    let task_cache = TASK_CACHE_POLICY_RESOLVER.get().map(|resolve| {
        let lpm_config = crate::lpm_json::read_lpm_json(&config.project_dir)
            .ok()
            .flatten();
        resolve(home, lpm_config.as_ref(), config.personal_overrides)
    });
    let launch = identity.next(DevLaunchDetails {
        readiness: ReadinessEvidence::Listener,
        ready_at: Some(SystemTime::now()),
        preview: Some(preview),
        proxy_hosts: Vec::new(),
        network: None,
        tunnel: None,
        environment: config.environment.clone(),
        task_cache,
        script: Some(config.script_name.clone()),
    });
    let owner_pid = endpoint.owner_pid;
    let owner_identity = endpoint.owner_identity;
    let prepared = match PreparedDevSession::prepare_in(
        home,
        DevSessionEndpoint {
            project_dir: &config.project_dir,
            target: endpoint.target,
            owner_pid,
            owner_identity: owner_identity.clone(),
            service: None,
            https_active: false,
        },
        Some(launch),
    ) {
        Ok(prepared) => prepared,
        Err(error) => {
            tracing::debug!(%error, "could not stage passive session record");
            return None;
        }
    };
    match prepared.commit() {
        Ok(lease) => Some((lease, owner_pid, owner_identity)),
        Err(error) => {
            tracing::debug!(%error, "could not publish passive session record");
            None
        }
    }
}

fn discover_passive_endpoint(
    root_pid: u32,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Option<DevEndpoint> {
    let owned = owned_tree_listeners(root_pid, deadline, cancel)?;
    let port = single_candidate_port(&owned)?;
    for target in loopback_targets(LocalScheme::Http, port, "/") {
        let Some(listener) = owned
            .iter()
            .find(|listener| listener_matches_target(listener, &target))
        else {
            continue;
        };
        if cancel.load(Ordering::Acquire) {
            return None;
        }
        let owner_identity = listener_remains_owned_after_reachability(
            listener,
            &target,
            || target_is_reachable(&target),
            || {
                let recheck_deadline = Instant::now() + LISTENER_SCAN_BUDGET;
                owned_tree_listeners(root_pid, recheck_deadline, cancel).unwrap_or_default()
            },
        );
        if let Some(owner_identity) = owner_identity {
            return Some(DevEndpoint {
                target,
                service: None,
                owner_pid: listener.pid,
                owner_identity: Some(owner_identity),
            });
        }
    }
    None
}

/// Strictly inspects only `root_pid` and its verified descendants — never falls
/// back to system-wide CWD matching, so unrelated servers in the same checkout
/// cannot be misattributed to this script.
fn owned_tree_listeners(
    root_pid: u32,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Option<Vec<ListeningPort>> {
    let mut should_cancel = || cancel.load(Ordering::Acquire);
    let descendants =
        ports::descendant_process_snapshot_until(root_pid, deadline, &mut should_cancel)?;
    let descendant_ids = descendants.process_ids();
    let mut scoped_rows =
        ports::list_listening_ports_for_pids_until(&descendant_ids, deadline, &mut should_cancel)?;
    if !scoped_rows.is_empty() {
        let revalidated =
            ports::descendant_process_snapshot_until(root_pid, deadline, &mut should_cancel)?;
        scoped_rows.retain(|listener| {
            listener
                .pid
                .is_some_and(|pid| descendants.contains_same_process(pid, &revalidated))
        });
    }
    Some(scoped_rows)
}

/// Returns the single unambiguous loopback-reachable candidate port among
/// `listeners`, ignoring well-known debugger/database ports and treating dual-
/// stack IPv4+IPv6 sockets on the same port as one server.
pub(crate) fn single_candidate_port(listeners: &[ListeningPort]) -> Option<u16> {
    let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let mut candidate: Option<u16> = None;
    for listener in listeners {
        if is_excluded_passive_port(listener.port) {
            continue;
        }
        if !listener.listens_on(v4, listener.port) && !listener.listens_on(v6, listener.port) {
            continue;
        }
        match candidate {
            None => candidate = Some(listener.port),
            Some(existing) if existing == listener.port => {}
            Some(_) => return None,
        }
    }
    candidate
}

/// Convenience helper for callers that construct a [`PassiveSessionConfig`]
/// from a script run's working directory, name, and loaded environment.
pub(crate) fn passive_config_if_eligible(
    project_dir: &Path,
    script_name: &str,
    environment: Option<&str>,
    personal_overrides: bool,
) -> Option<PassiveSessionConfig> {
    should_observe_script_session(script_name).then(|| PassiveSessionConfig {
        project_dir: project_dir.to_path_buf(),
        script_name: script_name.to_owned(),
        environment: environment.map(str::to_owned),
        personal_overrides,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::ListeningAddressFamily;
    use std::ffi::OsString;

    fn listener(port: u16, address: &str, family: ListeningAddressFamily) -> ListeningPort {
        ListeningPort {
            port,
            address: Some(address.to_string()),
            address_family: Some(family),
            pid: Some(42),
            process: Some("node".to_string()),
            command: Some("node".to_string()),
            cwd: None,
            project_dir: None,
            project: None,
            framework: None,
            uptime: None,
        }
    }

    #[test]
    fn excluded_script_names_skip_tests_and_hidden_scripts_only() {
        for excluded in [
            "",
            "   ",
            ".internal",
            "test",
            "TEST",
            "test:unit",
            "test-e2e",
            "test_watch",
            "e2e:test",
            "unit-test",
            "smoke_test",
        ] {
            assert!(
                is_excluded_script_name(excluded),
                "expected `{excluded}` to be excluded"
            );
        }

        for allowed in [
            "start",
            "dev",
            "preview",
            "serve",
            "storybook",
            "docs",
            "build",
            "dev:web",
            "contest",
            "latest",
            "attest",
        ] {
            assert!(
                !is_excluded_script_name(allowed),
                "expected `{allowed}` to remain eligible"
            );
        }
    }

    #[test]
    fn env_gate_respects_nested_script_opt_out_and_ci_flags() {
        let none = |_: &str| None;
        assert!(!env_disables_passive_session(none));

        assert!(env_disables_passive_session(|key| {
            (key == crate::script::LPM_SCRIPT_CHILD_ENV).then(|| OsString::from("1"))
        }));
        assert!(env_disables_passive_session(|key| {
            (key == LPM_NO_SESSION_ENV).then(|| OsString::from("1"))
        }));
        assert!(env_disables_passive_session(|key| {
            (key == LPM_NO_SESSION_ENV).then(|| OsString::from("true"))
        }));
        assert!(!env_disables_passive_session(|key| {
            (key == LPM_NO_SESSION_ENV).then(|| OsString::from("0"))
        }));
        assert!(!env_disables_passive_session(|key| {
            (key == LPM_NO_SESSION_ENV).then(|| OsString::from("false"))
        }));
        for ci_var in CI_ENV_VARS {
            assert!(
                env_disables_passive_session(|key| {
                    (key == ci_var).then(|| OsString::from("true"))
                }),
                "expected {ci_var}=true to disable passive sessions"
            );
        }
        assert!(!env_disables_passive_session(|key| {
            (key == "CI").then(|| OsString::from("false"))
        }));
    }

    #[test]
    fn excluded_passive_ports_list_stays_sorted_for_binary_search() {
        assert!(
            EXCLUDED_PASSIVE_PORTS
                .windows(2)
                .all(|pair| pair[0] < pair[1]),
            "EXCLUDED_PASSIVE_PORTS must be strictly ascending"
        );
        assert!(is_excluded_passive_port(9229));
        assert!(is_excluded_passive_port(5432));
        assert!(is_excluded_passive_port(6379));
        assert!(!is_excluded_passive_port(3000));
        assert!(!is_excluded_passive_port(5173));
    }

    #[test]
    fn single_candidate_port_ignores_debugger_and_database_ports() {
        let listeners = vec![
            listener(9229, "127.0.0.1", ListeningAddressFamily::Ipv4),
            listener(5432, "127.0.0.1", ListeningAddressFamily::Ipv4),
            listener(3000, "127.0.0.1", ListeningAddressFamily::Ipv4),
        ];
        assert_eq!(single_candidate_port(&listeners), Some(3000));
    }

    #[test]
    fn single_candidate_port_accepts_dual_stack_sockets_on_one_port() {
        let listeners = vec![
            listener(5173, "127.0.0.1", ListeningAddressFamily::Ipv4),
            listener(5173, "::1", ListeningAddressFamily::Ipv6),
        ];
        assert_eq!(single_candidate_port(&listeners), Some(5173));
    }

    #[test]
    fn single_candidate_port_rejects_multiple_distinct_web_ports() {
        let listeners = vec![
            listener(3000, "127.0.0.1", ListeningAddressFamily::Ipv4),
            listener(4000, "127.0.0.1", ListeningAddressFamily::Ipv4),
        ];
        assert_eq!(single_candidate_port(&listeners), None);
    }

    #[test]
    fn single_candidate_port_ignores_non_loopback_interface_only_listener() {
        let listeners = vec![listener(3000, "192.168.1.50", ListeningAddressFamily::Ipv4)];
        assert_eq!(single_candidate_port(&listeners), None);

        let wildcard = vec![listener(3000, "0.0.0.0", ListeningAddressFamily::Ipv4)];
        assert_eq!(single_candidate_port(&wildcard), Some(3000));
    }

    #[test]
    fn guard_drop_cancels_before_initial_delay_without_waiting() {
        let started = Instant::now();
        let guard = PassiveSessionGuard::start_with_timing(
            std::process::id(),
            PassiveSessionConfig {
                project_dir: PathBuf::from("/tmp/nonexistent-passive-test"),
                script_name: "build".to_string(),
                environment: None,
                personal_overrides: false,
            },
            ObserverTiming {
                initial_delay: Duration::from_secs(30),
                ..ObserverTiming::default()
            },
        )
        .expect("observer thread should start");
        drop(guard);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "dropping the guard waited for initial_delay instead of cancelling promptly"
        );
    }
}
