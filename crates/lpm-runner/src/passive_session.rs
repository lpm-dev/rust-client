//! Passive session publishing for long-lived servers launched via `lpm run`
//! or script shortcuts (such as `lpm start`, `lpm preview`, `lpm storybook`).
//!
//! Ordinary unmasked scripts keep inherited stdio/TTY untouched and incur zero
//! observer threads, zero CSPRNG work, and zero listener-table scans unless the
//! child stays running past [`INITIAL_DELAY`] (masked `child_io` interposer
//! paths start a sleeping observer thread that still skips scans until
//! [`INITIAL_DELAY`]). Discovery relies strictly on OS listener ownership and
//! process identity without opening unsolicited TCP connections to the script's
//! server.

use crate::dev_endpoint::DevEndpoint;
use crate::dev_session::{
    DevLaunchDetails, DevLaunchIdentity, DevSessionEndpoint, DevSessionLease, OwnerClaim,
    PreparedDevSession, PreviewUrl, ReadinessEvidence, TaskCachePolicy, existing_claim_for_owner,
    resolved_home, unix_time_ms,
};
use crate::lpm_json::{LpmJsonConfig, RemoteCacheConfig};
use crate::ports::{self, ListeningPort, ProcessIdentity};
use lpm_common::{LocalScheme, LocalTarget, LpmRoot};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime};

/// Opt-out environment variable that disables passive script session publishing.
pub const LPM_NO_SESSION_ENV: &str = "LPM_NO_SESSION";

/// How long a child must stay alive before passive session observation begins.
pub(crate) const INITIAL_DELAY: Duration = Duration::from_millis(500);

/// CI environment variables under which passive script session publishing stays off.
const CI_ENV_VARS: [&str; 5] = ["CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "CIRCLECI"];

/// Well-known debugger, database, broker, and HMR side ports excluded from
/// passive browser-preview discovery.
const EXCLUDED_PASSIVE_PORTS: &[u16] = &[
    1433,  // Microsoft SQL Server
    2181,  // ZooKeeper
    2345,  // Go Delve debugger
    3306,  // MySQL / MariaDB
    4983,  // Drizzle Studio
    5005,  // Java JDWP debugger
    5432,  // PostgreSQL
    5433,  // PostgreSQL alternate
    5555,  // Prisma Studio
    5672,  // RabbitMQ / AMQP
    5678,  // Python debugpy
    6379,  // Redis
    6380,  // Redis TLS
    6499,  // Bun inspector
    9092,  // Kafka
    9200,  // Elasticsearch
    9222,  // Chrome DevTools Protocol
    11211, // Memcached
    24678, // Nuxt 3 HMR WebSocket
    27017, // MongoDB
];

/// Node.js / V8 inspector base port plus clustered/forked child inspector range.
const NODE_INSPECTOR_PORT_RANGE: std::ops::RangeInclusive<u16> = 9229..=9249;

const CONFIRM_DELAY: Duration = Duration::from_millis(150);
const INITIAL_POLL_INTERVAL: Duration = Duration::from_millis(500);
const MAX_POLL_INTERVAL: Duration = Duration::from_secs(30);
const EARLY_CLAIM_RECHECK_INTERVAL: Duration = Duration::from_millis(300);
const EARLY_CLAIM_RECHECK_COUNT: u8 = 3;
const OWNER_CHECK_INTERVAL: Duration = Duration::from_secs(2);
const KEEPER_REFRESH_INTERVAL: Duration = Duration::from_secs(15);
const LISTENER_SCAN_BUDGET: Duration = Duration::from_secs(2);

/// Immutable launch-time snapshot of the `lpm.json` fields needed to compute a
/// checkout's offline [`TaskCachePolicy`], so the observer never re-reads
/// `lpm.json` from disk.
#[derive(Clone, Debug, Default)]
pub struct PassiveTaskCacheConfig {
    pub cacheable_tasks: bool,
    pub remote_cache: Option<RemoteCacheConfig>,
}

impl PassiveTaskCacheConfig {
    pub fn from_lpm_config(config: &LpmJsonConfig) -> Self {
        let cacheable_tasks = config
            .tasks
            .values()
            .any(|task| task.cache && !task.outputs.is_empty());
        Self {
            cacheable_tasks,
            remote_cache: config.remote_cache.clone(),
        }
    }
}

/// Offline resolver that computes a checkout's [`TaskCachePolicy`] once a
/// passive script session is actually published.
pub type TaskCachePolicyFn = fn(&LpmRoot, Option<&PassiveTaskCacheConfig>, bool) -> TaskCachePolicy;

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
    pub requested_environment: Option<String>,
    pub has_extra_args: bool,
    pub personal_overrides: bool,
    pub task_cache_config: Option<PassiveTaskCacheConfig>,
}

#[derive(Clone, Copy)]
struct ObserverTiming {
    initial_delay: Duration,
    confirm_delay: Duration,
    initial_poll_interval: Duration,
    max_poll_interval: Duration,
    owner_check_interval: Duration,
    keeper_refresh_interval: Duration,
    listener_scan_budget: Duration,
}

impl Default for ObserverTiming {
    fn default() -> Self {
        Self {
            initial_delay: INITIAL_DELAY,
            confirm_delay: CONFIRM_DELAY,
            initial_poll_interval: INITIAL_POLL_INTERVAL,
            max_poll_interval: MAX_POLL_INTERVAL,
            owner_check_interval: OWNER_CHECK_INTERVAL,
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

fn starts_with_ignore_ascii_case(text: &str, prefix: &str) -> bool {
    text.len() >= prefix.len()
        && text.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

fn ends_with_ignore_ascii_case(text: &str, suffix: &str) -> bool {
    text.len() >= suffix.len()
        && text.as_bytes()[text.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

/// Allocation-free check for test, E2E, and hidden internal scripts that should
/// never be published as live dev sessions.
pub(crate) fn is_excluded_script_name(script_name: &str) -> bool {
    let trimmed = script_name.trim();
    if trimmed.is_empty() || trimmed.starts_with('.') {
        return true;
    }
    trimmed.eq_ignore_ascii_case("test")
        || trimmed.eq_ignore_ascii_case("e2e")
        || trimmed.eq_ignore_ascii_case("playwright")
        || trimmed.eq_ignore_ascii_case("cypress")
        || starts_with_ignore_ascii_case(trimmed, "test:")
        || starts_with_ignore_ascii_case(trimmed, "test-")
        || starts_with_ignore_ascii_case(trimmed, "test_")
        || ends_with_ignore_ascii_case(trimmed, ":test")
        || ends_with_ignore_ascii_case(trimmed, "-test")
        || ends_with_ignore_ascii_case(trimmed, "_test")
        || starts_with_ignore_ascii_case(trimmed, "e2e:")
        || starts_with_ignore_ascii_case(trimmed, "e2e-")
        || starts_with_ignore_ascii_case(trimmed, "e2e_")
        || ends_with_ignore_ascii_case(trimmed, ":e2e")
        || ends_with_ignore_ascii_case(trimmed, "-e2e")
        || ends_with_ignore_ascii_case(trimmed, "_e2e")
        || starts_with_ignore_ascii_case(trimmed, "playwright:")
        || starts_with_ignore_ascii_case(trimmed, "playwright-")
        || starts_with_ignore_ascii_case(trimmed, "cypress:")
        || starts_with_ignore_ascii_case(trimmed, "cypress-")
}

fn env_disables_passive_session(
    mut lookup: impl FnMut(&str) -> Option<std::ffi::OsString>,
) -> bool {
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

/// Returns whether `port` is a well-known debugger, database, broker, or HMR
/// side port that passive discovery must ignore.
#[inline]
pub(crate) fn is_excluded_passive_port(port: u16) -> bool {
    NODE_INSPECTOR_PORT_RANGE.contains(&port) || EXCLUDED_PASSIVE_PORTS.binary_search(&port).is_ok()
}

enum PassiveExitRecord {
    Active(Box<DevSessionLease>),
    Withdrawn {
        directory: PathBuf,
        entry: Box<crate::dev_session::RecentDevSession>,
    },
}

/// RAII handle that stops the background observer thread and removes any
/// published session record as soon as the observed child exits or is stopped.
pub(crate) struct PassiveSessionGuard {
    cancel: Arc<AtomicBool>,
    wake: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<std::thread::JoinHandle<Option<PassiveExitRecord>>>,
}

impl PassiveSessionGuard {
    fn stop_and_take_exit_record(&mut self) -> Option<PassiveExitRecord> {
        self.cancel.store(true, Ordering::Release);
        {
            let mut stopped = self.wake.0.lock().unwrap_or_else(PoisonError::into_inner);
            *stopped = true;
        }
        self.wake.1.notify_all();
        self.handle
            .take()
            .and_then(|handle| handle.join().ok())
            .flatten()
    }

    fn finalize_exit_record(record: PassiveExitRecord, code: Option<i32>) {
        match record {
            PassiveExitRecord::Active(mut lease) => {
                lease.set_exit_code(code);
                drop(lease);
            }
            PassiveExitRecord::Withdrawn {
                directory,
                mut entry,
            } => {
                let now_ms = unix_time_ms();
                entry.stopped_at_ms = now_ms;
                entry.exit_code = code;
                crate::dev_session::record_recent_session_in(&directory, *entry, now_ms);
            }
        }
    }

    /// Records the child's exit code synchronously after joining the observer
    /// thread and before dropping any active or withdrawn session record.
    pub(crate) fn finish(mut self, code: Option<i32>) {
        if let Some(record) = self.stop_and_take_exit_record() {
            Self::finalize_exit_record(record, code);
        }
    }
    /// Start passive observation after [`INITIAL_DELAY`] (used by interposer
    /// paths that cannot hook `ChildWait`).
    pub(crate) fn start_delayed(root_pid: u32, config: PassiveSessionConfig) -> Option<Self> {
        let root_identity = ports::process_identity_for_pid(root_pid)?;
        Self::start_with_timing(
            root_pid,
            root_identity,
            unix_time_ms(),
            config,
            ObserverTiming::default(),
        )
    }

    /// Start passive observation immediately once the caller has already waited
    /// [`INITIAL_DELAY`] in `ChildWait` without spawning a thread for fast runs.
    pub(crate) fn start_immediate(
        root_pid: u32,
        started_at_ms: u64,
        config: PassiveSessionConfig,
    ) -> Option<Self> {
        let root_identity = ports::process_identity_for_pid(root_pid)?;
        Self::start_with_timing(
            root_pid,
            root_identity,
            started_at_ms,
            config,
            ObserverTiming {
                initial_delay: Duration::ZERO,
                ..ObserverTiming::default()
            },
        )
    }

    fn start_with_timing(
        root_pid: u32,
        root_identity: ProcessIdentity,
        started_at_ms: u64,
        config: PassiveSessionConfig,
        timing: ObserverTiming,
    ) -> Option<Self> {
        let cancel = Arc::new(AtomicBool::new(false));
        let wake = Arc::new((Mutex::new(false), Condvar::new()));
        let thread_cancel = Arc::clone(&cancel);
        let thread_wake = Arc::clone(&wake);
        let spawned = std::thread::Builder::new()
            .name("lpm-passive-session".to_string())
            .spawn(move || {
                run_observer(
                    root_pid,
                    root_identity,
                    started_at_ms,
                    config,
                    timing,
                    &thread_cancel,
                    &thread_wake,
                )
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
        if let Some(record) = self.stop_and_take_exit_record() {
            Self::finalize_exit_record(record, None);
        }
    }
}

fn wait_for_stop(wake: &(Mutex<bool>, Condvar), duration: Duration) -> bool {
    if duration.is_zero() {
        return *wake.0.lock().unwrap_or_else(PoisonError::into_inner);
    }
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct PassiveCandidate {
    endpoint: DevEndpoint,
    preview_host: String,
    descendant_pids: HashSet<u32>,
}

impl PassiveCandidate {
    fn same_binding(&self, other: &Self) -> bool {
        self.endpoint.target == other.endpoint.target
            && self.preview_host == other.preview_host
            && self.endpoint.owner_pid == other.endpoint.owner_pid
            && self.endpoint.owner_identity == other.endpoint.owner_identity
    }
}

#[derive(Debug)]
enum TreeScan {
    Incomplete,
    None,
    Ambiguous,
    Unique(PassiveCandidate),
}

struct ActiveLease {
    lease: DevSessionLease,
    candidate: PassiveCandidate,
    last_full_check: Instant,
    early_claim_rechecks_remaining: u8,
}

fn root_matches_identity(root_pid: u32, expected: &ProcessIdentity) -> bool {
    ports::process_identity_for_pid(root_pid)
        .is_some_and(|current| current.same_process_across_exec(expected))
}

fn should_yield_to_claim(claim: OwnerClaim) -> bool {
    matches!(
        claim,
        OwnerClaim::Native
            | OwnerClaim::Passive {
                from_descendant: false
            }
    )
}

/// Withdraws an active lease due to yielding to another owner or replacement;
/// clears any deferred stopped-session snapshot so no false stop is recorded.
fn yield_active(
    active: &mut Option<ActiveLease>,
    deferred: &mut Option<(PathBuf, crate::dev_session::RecentDevSession)>,
) {
    if let Some(mut withdrawn) = active.take() {
        withdrawn.lease.suppress_recent_history();
    }
    *deferred = None;
}

/// Withdraws an active lease because its listener disappeared while the wrapper
/// process is still running, preserving its snapshot so `finish(code)` records
/// the real exit once the wrapper process terminates.
fn defer_active_until_exit(
    active: &mut Option<ActiveLease>,
    deferred: &mut Option<(PathBuf, crate::dev_session::RecentDevSession)>,
) {
    if let Some(mut withdrawn) = active.take() {
        if let Some(snapshot) = withdrawn.lease.deferred_recent_snapshot() {
            *deferred = Some(snapshot);
        }
        withdrawn.lease.suppress_recent_history();
    }
}

fn run_observer(
    root_pid: u32,
    root_identity: ProcessIdentity,
    started_at_ms: u64,
    config: PassiveSessionConfig,
    timing: ObserverTiming,
    cancel: &AtomicBool,
    wake: &(Mutex<bool>, Condvar),
) -> Option<PassiveExitRecord> {
    if !timing.initial_delay.is_zero()
        && (wait_for_stop(wake, timing.initial_delay) || cancel.load(Ordering::Acquire))
    {
        return None;
    }
    if cancel.load(Ordering::Acquire) || !root_matches_identity(root_pid, &root_identity) {
        return None;
    }

    let Ok(home) = LpmRoot::from_env().map(|root| resolved_home(&root)) else {
        return None;
    };
    run_observer_loop(
        &home,
        root_pid,
        &root_identity,
        started_at_ms,
        config,
        timing,
        cancel,
        wake,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal observer loop shares cancellation, identity, and timing state"
)]
fn run_observer_loop(
    home: &LpmRoot,
    root_pid: u32,
    root_identity: &ProcessIdentity,
    started_at_ms: u64,
    config: PassiveSessionConfig,
    timing: ObserverTiming,
    cancel: &AtomicBool,
    wake: &(Mutex<bool>, Condvar),
) -> Option<PassiveExitRecord> {
    let my_lpm_pid = std::process::id();
    let mut launch_identity: Option<DevLaunchIdentity> = None;
    let mut cached_task_cache: Option<Option<TaskCachePolicy>> = None;
    let mut active: Option<ActiveLease> = None;
    let mut deferred_exit: Option<(PathBuf, crate::dev_session::RecentDevSession)> = None;
    let mut poll_interval = timing.initial_poll_interval;
    let worktree_root = crate::dev_session::worktree_scope_root(&config.project_dir);

    while !cancel.load(Ordering::Acquire) {
        if !root_matches_identity(root_pid, root_identity) {
            break;
        }

        if let Some(current) = active.as_mut() {
            let base_step = timing
                .owner_check_interval
                .min(timing.keeper_refresh_interval);
            let sleep_step = if current.early_claim_rechecks_remaining > 0 {
                EARLY_CLAIM_RECHECK_INTERVAL.min(base_step)
            } else {
                base_step
            };
            if wait_for_stop(wake, sleep_step) || cancel.load(Ordering::Acquire) {
                break;
            }
            if !root_matches_identity(root_pid, root_identity) {
                break;
            }
            let owner_changed = match (
                current.candidate.endpoint.owner_pid,
                current.candidate.endpoint.owner_identity.as_ref(),
            ) {
                (Some(pid), Some(expected)) => {
                    ports::process_identity_for_pid(pid).as_ref() != Some(expected)
                }
                _ => false,
            };
            let full_check_due =
                current.last_full_check.elapsed() >= timing.keeper_refresh_interval;
            if !owner_changed && !full_check_due {
                if current.early_claim_rechecks_remaining > 0 {
                    current.early_claim_rechecks_remaining -= 1;
                    if should_yield_to_claim(claim_for_candidate(
                        home,
                        my_lpm_pid,
                        &current.candidate,
                    )) {
                        yield_active(&mut active, &mut deferred_exit);
                        poll_interval = timing.initial_poll_interval;
                    }
                }
                continue;
            }

            let preferred_owner = current
                .candidate
                .endpoint
                .owner_pid
                .zip(current.candidate.endpoint.owner_identity.as_ref());
            let scan_deadline = Instant::now() + timing.listener_scan_budget;
            let mut scan_result = scan_tree_candidate(
                root_pid,
                root_identity,
                scan_deadline,
                cancel,
                preferred_owner,
            );

            // Absorb a brief reload gap before withdrawing an active lease on
            // `TreeScan::None`.
            if matches!(scan_result, TreeScan::None) && !timing.confirm_delay.is_zero() {
                if wait_for_stop(wake, timing.confirm_delay) || cancel.load(Ordering::Acquire) {
                    break;
                }
                let confirm_deadline = Instant::now() + timing.listener_scan_budget;
                scan_result = scan_tree_candidate(
                    root_pid,
                    root_identity,
                    confirm_deadline,
                    cancel,
                    preferred_owner,
                );
            }

            match scan_result {
                TreeScan::Ambiguous | TreeScan::None => {
                    defer_active_until_exit(&mut active, &mut deferred_exit);
                    poll_interval = timing.initial_poll_interval;
                }
                TreeScan::Unique(next) => {
                    if should_yield_to_claim(claim_for_candidate(home, my_lpm_pid, &next)) {
                        yield_active(&mut active, &mut deferred_exit);
                        poll_interval = timing.initial_poll_interval;
                        continue;
                    }
                    if !current.candidate.same_binding(&next) {
                        let confirmed = if timing.confirm_delay.is_zero() {
                            Some(next)
                        } else if wait_for_stop(wake, timing.confirm_delay)
                            || cancel.load(Ordering::Acquire)
                        {
                            break;
                        } else {
                            let next_owner = next
                                .endpoint
                                .owner_pid
                                .zip(next.endpoint.owner_identity.as_ref());
                            let confirm_deadline = Instant::now() + timing.listener_scan_budget;
                            match scan_tree_candidate(
                                root_pid,
                                root_identity,
                                confirm_deadline,
                                cancel,
                                next_owner,
                            ) {
                                TreeScan::Unique(second) if next.same_binding(&second) => {
                                    Some(second)
                                }
                                TreeScan::Ambiguous | TreeScan::None => {
                                    defer_active_until_exit(&mut active, &mut deferred_exit);
                                    poll_interval = timing.initial_poll_interval;
                                    continue;
                                }
                                _ => {
                                    if owner_changed {
                                        defer_active_until_exit(&mut active, &mut deferred_exit);
                                        poll_interval = timing.initial_poll_interval;
                                    }
                                    continue;
                                }
                            }
                        };
                        let Some(confirmed) = confirmed else {
                            continue;
                        };
                        if cancel.load(Ordering::Acquire) {
                            break;
                        }
                        if should_yield_to_claim(claim_for_candidate(home, my_lpm_pid, &confirmed))
                        {
                            yield_active(&mut active, &mut deferred_exit);
                            poll_interval = timing.initial_poll_interval;
                            continue;
                        }
                        let identity = launch_identity.get_or_insert_with(|| {
                            DevLaunchIdentity::new_with_start(started_at_ms)
                        });
                        let task_cache =
                            resolve_cached_task_cache(&mut cached_task_cache, home, &config);
                        if let Some(mut replacement) = publish_passive_endpoint(
                            home,
                            &config,
                            &worktree_root,
                            identity,
                            task_cache,
                            &confirmed,
                        ) {
                            if should_yield_to_claim(claim_for_candidate(
                                home, my_lpm_pid, &confirmed,
                            )) {
                                replacement.suppress_recent_history();
                                drop(replacement);
                                yield_active(&mut active, &mut deferred_exit);
                                poll_interval = timing.initial_poll_interval;
                                continue;
                            }
                            current.lease.suppress_recent_history();
                            current.lease = replacement;
                            current.candidate = confirmed;
                            current.last_full_check = Instant::now();
                            current.early_claim_rechecks_remaining = EARLY_CLAIM_RECHECK_COUNT;
                            deferred_exit = None;
                        } else {
                            defer_active_until_exit(&mut active, &mut deferred_exit);
                            poll_interval = timing.initial_poll_interval;
                        }
                        continue;
                    }
                    current.last_full_check = Instant::now();
                    if let Err(error) = current.lease.refresh() {
                        tracing::debug!(%error, "could not refresh passive session record");
                    }
                }
                TreeScan::Incomplete => {
                    if !owner_changed && full_check_due {
                        current.last_full_check = Instant::now();
                        if let Err(error) = current.lease.refresh() {
                            tracing::debug!(%error, "could not refresh passive session record");
                        }
                    }
                }
            }
            continue;
        }

        let scan_deadline = Instant::now() + timing.listener_scan_budget;
        if let TreeScan::Unique(first) =
            scan_tree_candidate(root_pid, root_identity, scan_deadline, cancel, None)
        {
            if should_yield_to_claim(claim_for_candidate(home, my_lpm_pid, &first)) {
                deferred_exit = None;
            } else {
                // Confirm on a second poll so staggered multi-port startups (e.g.
                // `concurrently "vite" "node api.js"`) do not race publication.
                let confirmed = if timing.confirm_delay.is_zero() {
                    Some(first)
                } else if wait_for_stop(wake, timing.confirm_delay)
                    || cancel.load(Ordering::Acquire)
                {
                    break;
                } else {
                    let first_owner = first
                        .endpoint
                        .owner_pid
                        .zip(first.endpoint.owner_identity.as_ref());
                    let confirm_deadline = Instant::now() + timing.listener_scan_budget;
                    match scan_tree_candidate(
                        root_pid,
                        root_identity,
                        confirm_deadline,
                        cancel,
                        first_owner,
                    ) {
                        TreeScan::Unique(second) if first.same_binding(&second) => Some(second),
                        _ => None,
                    }
                };
                if let Some(candidate) = confirmed
                    && !cancel.load(Ordering::Acquire)
                {
                    if should_yield_to_claim(claim_for_candidate(home, my_lpm_pid, &candidate)) {
                        deferred_exit = None;
                    } else {
                        let identity = launch_identity.get_or_insert_with(|| {
                            DevLaunchIdentity::new_with_start(started_at_ms)
                        });
                        let task_cache =
                            resolve_cached_task_cache(&mut cached_task_cache, home, &config);
                        if let Some(mut lease) = publish_passive_endpoint(
                            home,
                            &config,
                            &worktree_root,
                            identity,
                            task_cache,
                            &candidate,
                        ) {
                            if should_yield_to_claim(claim_for_candidate(
                                home, my_lpm_pid, &candidate,
                            )) {
                                lease.suppress_recent_history();
                                drop(lease);
                                deferred_exit = None;
                            } else {
                                deferred_exit = None;
                                active = Some(ActiveLease {
                                    lease,
                                    candidate,
                                    last_full_check: Instant::now(),
                                    early_claim_rechecks_remaining: EARLY_CLAIM_RECHECK_COUNT,
                                });
                                poll_interval = timing.initial_poll_interval;
                                continue;
                            }
                        }
                    }
                }
            }
        }

        if cancel.load(Ordering::Acquire) || !root_matches_identity(root_pid, root_identity) {
            break;
        }
        if wait_for_stop(wake, poll_interval) {
            break;
        }
        poll_interval = (poll_interval * 2).min(timing.max_poll_interval);
    }

    if let Some(active) = active {
        Some(PassiveExitRecord::Active(Box::new(active.lease)))
    } else {
        deferred_exit.map(|(directory, entry)| PassiveExitRecord::Withdrawn {
            directory,
            entry: Box::new(entry),
        })
    }
}

fn claim_for_candidate(
    home: &LpmRoot,
    my_lpm_pid: u32,
    candidate: &PassiveCandidate,
) -> OwnerClaim {
    let (Some(owner_pid), Some(owner_identity)) = (
        candidate.endpoint.owner_pid,
        candidate.endpoint.owner_identity.as_ref(),
    ) else {
        return OwnerClaim::None;
    };
    existing_claim_for_owner(
        home,
        my_lpm_pid,
        &candidate.descendant_pids,
        owner_pid,
        owner_identity,
    )
}

fn resolve_cached_task_cache(
    cache_slot: &mut Option<Option<TaskCachePolicy>>,
    home: &LpmRoot,
    config: &PassiveSessionConfig,
) -> Option<TaskCachePolicy> {
    cache_slot
        .get_or_insert_with(|| {
            TASK_CACHE_POLICY_RESOLVER.get().map(|resolve| {
                resolve(
                    home,
                    config.task_cache_config.as_ref(),
                    config.personal_overrides,
                )
            })
        })
        .clone()
}

fn publish_passive_endpoint(
    home: &LpmRoot,
    config: &PassiveSessionConfig,
    worktree_root: &Path,
    identity: &DevLaunchIdentity,
    task_cache: Option<TaskCachePolicy>,
    candidate: &PassiveCandidate,
) -> Option<DevSessionLease> {
    let endpoint = &candidate.endpoint;
    let preview = PreviewUrl {
        scheme: endpoint.target.scheme,
        host: candidate.preview_host.clone(),
        port: endpoint.target.port,
        base_path: endpoint.target.base_path.clone(),
        address: Some(endpoint.target.address),
        any_loopback_family: endpoint.target.any_loopback_family,
    };
    let relaunch_flags = {
        let scrub_env = crate::shell::explicit_strict_scrub_requested();
        let no_env_check = crate::script::should_skip_env_validation();
        let no_verify_deps = crate::script::should_skip_verify_deps();
        let launch_path = crate::dev_session::capture_launch_path();
        Some(crate::dev_session::DevRelaunchFlags {
            scrub_env,
            no_env_check,
            no_verify_deps,
            requested_environment: config.requested_environment.clone(),
            has_extra_args: config.has_extra_args,
            launch_path,
            ..Default::default()
        })
    };
    let mut launch = identity.next(DevLaunchDetails {
        readiness: ReadinessEvidence::Listener,
        ready_at: Some(SystemTime::now()),
        preview: Some(preview),
        proxy_hosts: Vec::new(),
        network: None,
        tunnel: None,
        environment: config.environment.clone(),
        task_cache,
        script: Some(config.script_name.clone()),
        services: Vec::new(),
        no_primary: false,
        relaunch_flags,
    });
    launch.worktree_root = Some(worktree_root.to_path_buf());
    let prepared = match PreparedDevSession::prepare_in(
        home,
        DevSessionEndpoint {
            project_dir: &config.project_dir,
            target: endpoint.target.clone(),
            owner_pid: endpoint.owner_pid,
            owner_identity: endpoint.owner_identity.clone(),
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
        Ok(lease) => Some(lease),
        Err(error) => {
            tracing::debug!(%error, "could not publish passive session record");
            None
        }
    }
}

/// Strictly inspects `root_pid` and its verified descendants using one direct
/// OS listener query without opening any TCP connection to the child server.
fn scan_tree_candidate(
    root_pid: u32,
    root_identity: &ProcessIdentity,
    deadline: Instant,
    cancel: &AtomicBool,
    preferred_owner: Option<(u32, &ProcessIdentity)>,
) -> TreeScan {
    if cancel.load(Ordering::Acquire) || !root_matches_identity(root_pid, root_identity) {
        return TreeScan::Incomplete;
    }
    let mut should_cancel = || cancel.load(Ordering::Acquire);
    let Some(descendants) =
        ports::descendant_process_snapshot_until(root_pid, deadline, &mut should_cancel)
    else {
        return TreeScan::Incomplete;
    };
    if !descendants.is_complete() {
        return TreeScan::Incomplete;
    }
    if !descendants
        .identity(root_pid)
        .is_some_and(|current| current.same_process_across_exec(root_identity))
    {
        return TreeScan::Incomplete;
    }
    let descendant_ids = descendants.process_ids();
    let Some(scan) = ports::list_listening_ports_for_pids_direct_until(&descendant_ids, deadline)
    else {
        return TreeScan::Incomplete;
    };
    if !scan.unread.is_empty() || cancel.load(Ordering::Acquire) {
        return TreeScan::Incomplete;
    }

    // Revalidate each unique listening PID against its identity captured in
    // `descendants` in O(1) without a second full process-table scan.
    let mut verified_identities: HashMap<u32, ProcessIdentity> = HashMap::new();
    let mut verified_rows = Vec::with_capacity(scan.rows.len());
    for listener in scan.rows {
        let Some(pid) = listener.pid else {
            continue;
        };
        if !descendants.contains(pid) {
            continue;
        }
        let Some(expected) = descendants.identity(pid) else {
            return TreeScan::Incomplete;
        };
        let verified = if let Some(cached) = verified_identities.get(&pid) {
            cached == expected
        } else if ports::process_identity_for_pid(pid).as_ref() == Some(expected) {
            verified_identities.insert(pid, expected.clone());
            true
        } else {
            false
        };
        if verified {
            verified_rows.push(listener);
        }
    }
    if !root_matches_identity(root_pid, root_identity) {
        return TreeScan::Incomplete;
    }

    classify_passive_listeners(
        &verified_rows,
        &verified_identities,
        descendant_ids,
        preferred_owner,
    )
}

fn prefer_listener_row(
    candidate: &ListeningPort,
    current: Option<&ListeningPort>,
    preferred_owner: Option<(u32, &ProcessIdentity)>,
    identities: &HashMap<u32, ProcessIdentity>,
) -> bool {
    let Some(cand_pid) = candidate.pid else {
        return false;
    };
    let Some(existing) = current else {
        return true;
    };
    let Some(existing_pid) = existing.pid else {
        return true;
    };
    if let Some((pref_pid, pref_identity)) = preferred_owner {
        let cand_is_pref = cand_pid == pref_pid && identities.get(&cand_pid) == Some(pref_identity);
        let existing_is_pref =
            existing_pid == pref_pid && identities.get(&existing_pid) == Some(pref_identity);
        if cand_is_pref != existing_is_pref {
            return cand_is_pref;
        }
    }
    cand_pid < existing_pid
}

fn classify_passive_listeners(
    listeners: &[ListeningPort],
    identities: &HashMap<u32, ProcessIdentity>,
    descendant_pids: HashSet<u32>,
    preferred_owner: Option<(u32, &ProcessIdentity)>,
) -> TreeScan {
    let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let mut candidate_port: Option<u16> = None;
    let mut v4_listener: Option<&ListeningPort> = None;
    let mut v6_listener: Option<&ListeningPort> = None;
    let mut v6_wildcard = false;

    for listener in listeners {
        if is_excluded_passive_port(listener.port) {
            continue;
        }
        let listens_v4 = listener.listens_on(v4, listener.port);
        let listens_v6 = listener.listens_on(v6, listener.port);
        if !listens_v4 && !listens_v6 {
            continue;
        }
        match candidate_port {
            None => candidate_port = Some(listener.port),
            Some(existing) if existing == listener.port => {}
            Some(_) => return TreeScan::Ambiguous,
        }
        if listens_v4 && prefer_listener_row(listener, v4_listener, preferred_owner, identities) {
            v4_listener = Some(listener);
        }
        if listens_v6 {
            v6_wildcard |= listener.listens_on_all_interfaces();
            if prefer_listener_row(listener, v6_listener, preferred_owner, identities) {
                v6_listener = Some(listener);
            }
        }
    }

    let Some(port) = candidate_port else {
        return TreeScan::None;
    };

    let (chosen, address, any_loopback_family, preview_host) = match (v4_listener, v6_listener) {
        (Some(v4_row), Some(_)) => (v4_row, v4, true, "localhost".to_string()),
        (Some(v4_row), None) => (v4_row, v4, false, "127.0.0.1".to_string()),
        (None, Some(v6_row)) if v6_wildcard => (v6_row, v6, true, "localhost".to_string()),
        (None, Some(v6_row)) => (v6_row, v6, false, "::1".to_string()),
        (None, None) => return TreeScan::None,
    };
    let Some(owner_pid) = chosen.pid else {
        return TreeScan::Incomplete;
    };
    let Some(owner_identity) = identities.get(&owner_pid).cloned() else {
        return TreeScan::Incomplete;
    };

    TreeScan::Unique(PassiveCandidate {
        endpoint: DevEndpoint {
            target: LocalTarget {
                scheme: LocalScheme::Http,
                address,
                port,
                base_path: "/".to_string(),
                any_loopback_family,
            },
            service: None,
            owner_pid: Some(owner_pid),
            owner_identity: Some(owner_identity),
        },
        preview_host,
        descendant_pids,
    })
}

/// Convenience helper for callers that construct a [`PassiveSessionConfig`]
/// from a script run's working directory, name, loaded environment, and
/// launch-time `lpm.json` snapshot.
pub(crate) fn passive_config_if_eligible(
    project_dir: &Path,
    script_name: &str,
    environment: Option<&str>,
    requested_environment: Option<&str>,
    has_extra_args: bool,
    personal_overrides: impl FnOnce() -> bool,
    lpm_config: Option<&LpmJsonConfig>,
) -> Option<PassiveSessionConfig> {
    should_observe_script_session(script_name).then(|| PassiveSessionConfig {
        project_dir: project_dir.to_path_buf(),
        script_name: script_name.to_owned(),
        environment: environment.map(str::to_owned),
        requested_environment: requested_environment.map(str::to_owned),
        has_extra_args,
        personal_overrides: personal_overrides(),
        task_cache_config: lpm_config.map(PassiveTaskCacheConfig::from_lpm_config),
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

    fn fake_identities(pid: u32) -> HashMap<u32, ProcessIdentity> {
        let identity = ports::process_identity_for_pid(std::process::id())
            .expect("current process should have a readable identity");
        HashMap::from([(pid, identity)])
    }

    #[test]
    fn excluded_script_names_skip_tests_e2e_and_hidden_scripts_only() {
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
            "e2e",
            "E2E",
            "e2e:web",
            "web:e2e",
            "playwright",
            "playwright:ui",
            "cypress",
            "cypress:open",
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
    fn env_gate_respects_opt_out_and_ci_flags_without_blocking_nested_scripts() {
        let none = |_: &str| None;
        assert!(!env_disables_passive_session(none));

        // Nested scripts rely on `existing_claim_for_owner` deduplication so
        // `concurrently "lpm run api" "lpm run web"` can still publish each child.
        assert!(!env_disables_passive_session(|key| {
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
    fn excluded_passive_ports_list_stays_sorted_and_covers_debuggers_databases_and_hmr() {
        assert!(
            EXCLUDED_PASSIVE_PORTS
                .windows(2)
                .all(|pair| pair[0] < pair[1]),
            "EXCLUDED_PASSIVE_PORTS must be strictly ascending"
        );
        for excluded in [
            2345, 4983, 5005, 5432, 5555, 5678, 6379, 6499, 9200, 9222, 9229, 9230, 9249, 24678,
            27017,
        ] {
            assert!(
                is_excluded_passive_port(excluded),
                "expected port {excluded} to be excluded"
            );
        }
        assert!(!is_excluded_passive_port(3000));
        assert!(!is_excluded_passive_port(5173));
        assert!(!is_excluded_passive_port(8888));
        assert!(!is_excluded_passive_port(9250));
    }

    #[test]
    fn classify_listeners_ignores_excluded_ports_and_uses_literal_host_for_single_family() {
        let listeners = vec![
            listener(9229, "127.0.0.1", ListeningAddressFamily::Ipv4),
            listener(9230, "127.0.0.1", ListeningAddressFamily::Ipv4),
            listener(24678, "127.0.0.1", ListeningAddressFamily::Ipv4),
            listener(5432, "127.0.0.1", ListeningAddressFamily::Ipv4),
            listener(3000, "127.0.0.1", ListeningAddressFamily::Ipv4),
        ];
        let TreeScan::Unique(candidate) =
            classify_passive_listeners(&listeners, &fake_identities(42), HashSet::from([42]), None)
        else {
            panic!("expected unique IPv4 candidate");
        };
        assert_eq!(candidate.endpoint.target.port, 3000);
        assert_eq!(candidate.preview_host, "127.0.0.1");
        assert!(!candidate.endpoint.target.any_loopback_family);
    }

    #[test]
    fn classify_listeners_uses_localhost_for_dual_family_and_ipv6_wildcard_only() {
        let dual = vec![
            listener(5173, "127.0.0.1", ListeningAddressFamily::Ipv4),
            listener(5173, "::1", ListeningAddressFamily::Ipv6),
        ];
        let TreeScan::Unique(dual_candidate) =
            classify_passive_listeners(&dual, &fake_identities(42), HashSet::from([42]), None)
        else {
            panic!("expected unique dual-stack candidate");
        };
        assert_eq!(dual_candidate.preview_host, "localhost");
        assert!(dual_candidate.endpoint.target.any_loopback_family);

        let v6_wildcard = vec![listener(3000, "::", ListeningAddressFamily::Ipv6)];
        let TreeScan::Unique(v6_wild_candidate) = classify_passive_listeners(
            &v6_wildcard,
            &fake_identities(42),
            HashSet::from([42]),
            None,
        ) else {
            panic!("expected unique IPv6 wildcard candidate");
        };
        assert_eq!(v6_wild_candidate.preview_host, "localhost");
        assert_eq!(
            v6_wild_candidate.endpoint.target.address,
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
        assert!(v6_wild_candidate.endpoint.target.any_loopback_family);

        let v6_only = vec![listener(5173, "::1", ListeningAddressFamily::Ipv6)];
        let TreeScan::Unique(v6_candidate) =
            classify_passive_listeners(&v6_only, &fake_identities(42), HashSet::from([42]), None)
        else {
            panic!("expected unique IPv6 candidate");
        };
        assert_eq!(v6_candidate.preview_host, "::1");
        assert!(!v6_candidate.endpoint.target.any_loopback_family);
    }

    #[test]
    fn classify_listeners_selects_deterministic_owner_and_retains_preferred_owner_for_shared_sockets()
     {
        let mut high = listener(3000, "127.0.0.1", ListeningAddressFamily::Ipv4);
        high.pid = Some(200);
        let mut low = listener(3000, "127.0.0.1", ListeningAddressFamily::Ipv4);
        low.pid = Some(100);
        let base = ports::process_identity_for_pid(std::process::id()).unwrap();
        let identities = HashMap::from([(100, base.clone()), (200, base.clone())]);

        let TreeScan::Unique(order_a) = classify_passive_listeners(
            &[high.clone(), low.clone()],
            &identities,
            HashSet::from([100, 200]),
            None,
        ) else {
            panic!("expected unique candidate");
        };
        let TreeScan::Unique(order_b) = classify_passive_listeners(
            &[low.clone(), high.clone()],
            &identities,
            HashSet::from([100, 200]),
            None,
        ) else {
            panic!("expected unique candidate");
        };
        assert_eq!(order_a.endpoint.owner_pid, Some(100));
        assert_eq!(order_b.endpoint.owner_pid, Some(100));

        let TreeScan::Unique(retained) = classify_passive_listeners(
            &[low, high],
            &identities,
            HashSet::from([100, 200]),
            Some((200, &base)),
        ) else {
            panic!("expected unique candidate");
        };
        assert_eq!(retained.endpoint.owner_pid, Some(200));
    }

    #[test]
    fn classify_listeners_marks_multiple_distinct_web_ports_as_ambiguous() {
        let listeners = vec![
            listener(3000, "127.0.0.1", ListeningAddressFamily::Ipv4),
            listener(4000, "127.0.0.1", ListeningAddressFamily::Ipv4),
        ];
        assert!(matches!(
            classify_passive_listeners(&listeners, &fake_identities(42), HashSet::from([42]), None),
            TreeScan::Ambiguous
        ));
    }

    #[test]
    fn classify_listeners_ignores_non_loopback_interface_only_listener() {
        let listeners = vec![listener(3000, "192.168.1.50", ListeningAddressFamily::Ipv4)];
        assert!(matches!(
            classify_passive_listeners(&listeners, &fake_identities(42), HashSet::from([42]), None),
            TreeScan::None
        ));

        let wildcard = vec![listener(3000, "0.0.0.0", ListeningAddressFamily::Ipv4)];
        let TreeScan::Unique(candidate) =
            classify_passive_listeners(&wildcard, &fake_identities(42), HashSet::from([42]), None)
        else {
            panic!("expected wildcard IPv4 candidate");
        };
        assert_eq!(candidate.endpoint.target.port, 3000);
        assert_eq!(candidate.preview_host, "127.0.0.1");
    }

    #[test]
    fn guard_drop_cancels_before_initial_delay_without_waiting() {
        let started = Instant::now();
        let pid = std::process::id();
        let identity = ports::process_identity_for_pid(pid)
            .expect("current process should have a readable identity");
        let guard = PassiveSessionGuard::start_with_timing(
            pid,
            identity,
            unix_time_ms(),
            PassiveSessionConfig {
                project_dir: PathBuf::from("/tmp/nonexistent-passive-test"),
                script_name: "build".to_string(),
                environment: None,
                requested_environment: None,
                has_extra_args: false,
                personal_overrides: false,
                task_cache_config: None,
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

    #[test]
    fn passive_discovery_tracks_port_changes_ambiguity_and_listener_close_without_probing() {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Command, Stdio};

        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("lpm");
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let home_root = resolved_home(&LpmRoot::from_dir(&home));

        let helper_js = r#"
const net = require("net");
const readline = require("readline");
let connections = 0;
const onConnect = (s) => { connections += 1; s.end(); };
let a = net.createServer(onConnect);
let b = null;
a.listen(0, "127.0.0.1", () => {
  console.log("PORT_A " + a.address().port);
});
const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  if (line === "OPEN_B") {
    b = net.createServer(onConnect);
    b.listen(0, "127.0.0.1", () => console.log("PORT_B " + b.address().port));
  } else if (line === "CLOSE_A") {
    a.close(() => console.log("CLOSED_A"));
  } else if (line === "CLOSE_B") {
    b.close(() => console.log("CLOSED_B"));
  } else if (line === "EXIT") {
    process.exit(connections === 0 ? 0 : 42);
  }
});
"#;
        let mut child = Command::new("node")
            .args(["-e", helper_js])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("node helper should spawn");
        let child_pid = child.id();
        let mut child_stdin = child.stdin.take().unwrap();
        let mut child_stdout = BufReader::new(child.stdout.take().unwrap());

        let mut line = String::new();
        child_stdout.read_line(&mut line).unwrap();
        let port_a: u16 = line
            .trim()
            .strip_prefix("PORT_A ")
            .expect("expected PORT_A line")
            .parse()
            .unwrap();
        let root_identity = ports::process_identity_for_pid(child_pid)
            .expect("helper child should have a readable identity");

        let timing = ObserverTiming {
            initial_delay: Duration::from_millis(10),
            confirm_delay: Duration::from_millis(20),
            initial_poll_interval: Duration::from_millis(25),
            max_poll_interval: Duration::from_millis(50),
            owner_check_interval: Duration::from_millis(25),
            keeper_refresh_interval: Duration::from_millis(50),
            listener_scan_budget: Duration::from_secs(2),
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let wake = Arc::new((Mutex::new(false), Condvar::new()));
        let t_cancel = Arc::clone(&cancel);
        let t_wake = Arc::clone(&wake);
        let config = PassiveSessionConfig {
            project_dir: project,
            script_name: "start".to_string(),
            environment: Some("development".to_string()),
            requested_environment: None,
            has_extra_args: false,
            personal_overrides: false,
            task_cache_config: None,
        };
        let handle = std::thread::spawn(move || {
            run_observer_in_home(
                &resolved_home(&LpmRoot::from_dir(&home)),
                child_pid,
                root_identity,
                unix_time_ms(),
                config,
                timing,
                &t_cancel,
                &t_wake,
            );
        });

        let read_ports = || -> Vec<u16> {
            let Ok(entries) = std::fs::read_dir(home_root.dev_sessions_dir()) else {
                return Vec::new();
            };
            entries
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
                .filter_map(|e| std::fs::read(e.path()).ok())
                .filter_map(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                .filter_map(|v| v["target"]["port"].as_u64().map(|p| p as u16))
                .collect()
        };

        // 1. Wait for port_a publication.
        let deadline = Instant::now() + Duration::from_secs(5);
        while read_ports() != vec![port_a] {
            assert!(
                Instant::now() < deadline,
                "expected port {port_a}, saw {:?}",
                read_ports()
            );
            std::thread::sleep(Duration::from_millis(25));
        }

        // 2. Open a second port in the same child -> becomes ambiguous -> lease withdrawn.
        writeln!(child_stdin, "OPEN_B").unwrap();
        child_stdin.flush().unwrap();
        line.clear();
        child_stdout.read_line(&mut line).unwrap();
        let port_b: u16 = line
            .trim()
            .strip_prefix("PORT_B ")
            .expect("expected PORT_B line")
            .parse()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !read_ports().is_empty() {
            assert!(
                Instant::now() < deadline,
                "expected lease withdrawal on ambiguity, saw {:?}",
                read_ports()
            );
            std::thread::sleep(Duration::from_millis(25));
        }

        // 3. Close port_a, leaving only port_b -> republishes port_b.
        writeln!(child_stdin, "CLOSE_A").unwrap();
        child_stdin.flush().unwrap();
        line.clear();
        child_stdout.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "CLOSED_A");
        let deadline = Instant::now() + Duration::from_secs(5);
        while read_ports() != vec![port_b] {
            assert!(
                Instant::now() < deadline,
                "expected republish on port {port_b}, saw {:?}",
                read_ports()
            );
            std::thread::sleep(Duration::from_millis(25));
        }

        // 4. Close port_b while child stays alive -> TreeScan::None withdraws the dead lease.
        writeln!(child_stdin, "CLOSE_B").unwrap();
        child_stdin.flush().unwrap();
        line.clear();
        child_stdout.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "CLOSED_B");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !read_ports().is_empty() {
            assert!(
                Instant::now() < deadline,
                "expected dead lease withdrawal after listener closed, saw {:?}",
                read_ports()
            );
            std::thread::sleep(Duration::from_millis(25));
        }

        cancel.store(true, Ordering::Release);
        {
            *wake.0.lock().unwrap() = true;
        }
        wake.1.notify_all();
        handle.join().unwrap();

        writeln!(child_stdin, "EXIT").unwrap();
        child_stdin.flush().unwrap();
        let status = child.wait().unwrap();
        assert!(
            status.success(),
            "helper child saw an unsolicited TCP connection (status: {status})"
        );
    }

    #[cfg(unix)]
    #[test]
    fn passive_observer_survives_shell_exec_replacing_root_image() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("lpm");
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let home_root = resolved_home(&LpmRoot::from_dir(&home));

        // Capture root identity while the child is still `/bin/sh`, then let
        // `sh` replace its own image via `exec node`, bumping macOS `id_version`.
        let mut child = Command::new("/bin/sh")
            .args([
                "-c",
                r#"sleep 0.15; exec node -e 'const net=require("net");const s=net.createServer();s.listen(0,"127.0.0.1",()=>{console.log("PORT "+s.address().port);setTimeout(()=>s.close(()=>process.exit(0)),15000);});'"#,
            ])
            .stdout(Stdio::piped())
            .spawn()
            .expect("sh child should spawn");
        let child_pid = child.id();
        let initial_root_identity = ports::process_identity_for_pid(child_pid)
            .expect("shell child should have a readable identity");

        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        let port: u16 = line
            .trim()
            .strip_prefix("PORT ")
            .expect("expected PORT line after exec")
            .parse()
            .unwrap();

        let timing = ObserverTiming {
            initial_delay: Duration::from_millis(10),
            confirm_delay: Duration::from_millis(20),
            initial_poll_interval: Duration::from_millis(25),
            max_poll_interval: Duration::from_millis(50),
            owner_check_interval: Duration::from_millis(25),
            keeper_refresh_interval: Duration::from_millis(50),
            listener_scan_budget: Duration::from_secs(2),
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let wake = Arc::new((Mutex::new(false), Condvar::new()));
        let t_cancel = Arc::clone(&cancel);
        let t_wake = Arc::clone(&wake);
        let config = PassiveSessionConfig {
            project_dir: project,
            script_name: "start".to_string(),
            environment: None,
            requested_environment: None,
            has_extra_args: false,
            personal_overrides: false,
            task_cache_config: None,
        };
        let handle = std::thread::spawn(move || {
            run_observer_in_home(
                &resolved_home(&LpmRoot::from_dir(&home)),
                child_pid,
                initial_root_identity,
                unix_time_ms(),
                config,
                timing,
                &t_cancel,
                &t_wake,
            );
        });

        let read_ports = || -> Vec<u16> {
            let Ok(entries) = std::fs::read_dir(home_root.dev_sessions_dir()) else {
                return Vec::new();
            };
            entries
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
                .filter_map(|e| std::fs::read(e.path()).ok())
                .filter_map(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                .filter_map(|v| v["target"]["port"].as_u64().map(|p| p as u16))
                .collect()
        };

        let deadline = Instant::now() + Duration::from_secs(5);
        while read_ports() != vec![port] {
            assert!(
                Instant::now() < deadline,
                "observer failed to publish port {port} after shell exec (saw {:?})",
                read_ports()
            );
            std::thread::sleep(Duration::from_millis(25));
        }

        cancel.store(true, Ordering::Release);
        {
            *wake.0.lock().unwrap() = true;
        }
        wake.1.notify_all();
        handle.join().unwrap();
        let _ = child.kill();
        let _ = child.wait();
    }

    #[expect(clippy::too_many_arguments)]
    fn run_observer_in_home(
        home: &LpmRoot,
        root_pid: u32,
        root_identity: ProcessIdentity,
        started_at_ms: u64,
        config: PassiveSessionConfig,
        timing: ObserverTiming,
        cancel: &AtomicBool,
        wake: &(Mutex<bool>, Condvar),
    ) {
        if !timing.initial_delay.is_zero()
            && (wait_for_stop(wake, timing.initial_delay) || cancel.load(Ordering::Acquire))
        {
            return;
        }
        if cancel.load(Ordering::Acquire) || !root_matches_identity(root_pid, &root_identity) {
            return;
        }
        let lease = run_observer_loop(
            home,
            root_pid,
            &root_identity,
            started_at_ms,
            config,
            timing,
            cancel,
            wake,
        );
        drop(lease);
    }

    #[test]
    fn passive_session_withdraw_suppresses_recent_history_while_finish_records_exit_code() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("home"));
        let project = dir.path().join("web");
        std::fs::create_dir_all(&project).unwrap();
        let canonical_project = std::fs::canonicalize(&project).unwrap();
        let identity = DevLaunchIdentity::new();
        let config = PassiveSessionConfig {
            project_dir: project,
            script_name: "dev".to_string(),
            environment: Some("development".to_string()),
            requested_environment: None,
            has_extra_args: false,
            personal_overrides: false,
            task_cache_config: None,
        };
        let candidate = PassiveCandidate {
            endpoint: DevEndpoint {
                target: LocalTarget::loopback(LocalScheme::Http, 5173),
                owner_pid: None,
                owner_identity: None,
                service: None,
            },
            preview_host: "localhost".to_string(),
            descendant_pids: HashSet::new(),
        };

        // Yielding to another claim suppresses recent history and clears deferred exit.
        let lease = publish_passive_endpoint(
            &root,
            &config,
            &canonical_project,
            &identity,
            None,
            &candidate,
        )
        .expect("passive lease should publish");
        let mut active = Some(ActiveLease {
            lease,
            candidate: candidate.clone(),
            last_full_check: Instant::now(),
            early_claim_rechecks_remaining: 0,
        });
        let mut deferred = None;
        yield_active(&mut active, &mut deferred);
        assert!(active.is_none());
        assert!(deferred.is_none());
        assert!(
            crate::dev_session::read_recent_sessions(&root, unix_time_ms()).is_empty(),
            "yielded passive lease must not publish a stopped entry"
        );

        // Listener disappearing while wrapper stays alive defers history until finish(code).
        let lease = publish_passive_endpoint(
            &root,
            &config,
            &canonical_project,
            &identity,
            None,
            &candidate,
        )
        .expect("passive lease should publish");
        let mut active = Some(ActiveLease {
            lease,
            candidate,
            last_full_check: Instant::now(),
            early_claim_rechecks_remaining: 0,
        });
        defer_active_until_exit(&mut active, &mut deferred);
        assert!(active.is_none());
        assert!(deferred.is_some());
        assert!(
            crate::dev_session::read_recent_sessions(&root, unix_time_ms()).is_empty(),
            "listener disappearance while wrapper still runs must not write history yet"
        );

        let (directory, entry) = deferred.take().unwrap();
        let guard = PassiveSessionGuard {
            cancel: Arc::new(AtomicBool::new(false)),
            wake: Arc::new((Mutex::new(false), Condvar::new())),
            handle: Some(std::thread::spawn(move || {
                Some(PassiveExitRecord::Withdrawn {
                    directory,
                    entry: Box::new(entry),
                })
            })),
        };
        guard.finish(Some(2));

        let recent = crate::dev_session::read_recent_sessions(&root, unix_time_ms());
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].project_dir, canonical_project);
        assert_eq!(recent[0].exit_code, Some(2));
        assert_eq!(recent[0].relaunch.script(), Some("dev"));
        assert_eq!(recent[0].relaunch.environment(), None);
    }
}
