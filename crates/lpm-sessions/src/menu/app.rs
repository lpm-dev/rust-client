//! The menu bar item and its popover. Every AppKit object lives on the main
//! thread; scans and revalidation run on a worker and come back as owned,
//! sanitized data.

use super::launch::ReadySignal;
use super::main_queue::run_on_main;
use super::refresh::RefreshState;
use crate::control::{ControlServer, MenuIdentity, Operation};
use crate::crons::{
    CronJobItem, CronTabSnapshot, RecentCronRun, format_duration_compact, format_failed_relative,
    format_future_relative, format_past_relative, load_cron_log_view_content, load_crons_snapshot,
    now_utc_secs, toggle_cron_enabled, trigger_cron_run_detached, verify_cron_log_for_reveal,
};
use crate::favicon::{FaviconCache, project_monogram};
use crate::label::LabelCache;
use crate::model::{
    CacheBadge, InactiveSessionView, LanAccess, SessionState, SessionView, Snapshot, ago, now_ms,
};
use crate::profile::{
    ConnectionSeverity, ConnectionVerifyResult, LogoutOutcome, PROFILE_DASHBOARD_URL,
    PROFILE_DOCS_URL, ProfileConnection, ProfileSnapshot, StorePruneResult, avatar_initial,
    fetch_profile_snapshot, format_binary_bytes, format_decimal_bytes,
    now_utc_secs as profile_now_utc_secs, read_cached_profile, run_logout, run_store_prune,
    usage_ratio, verify_connection,
};
use crate::qr::{
    HTTPS_TRUST_DOCS_URL, HttpsTrustHint, PhoneAccess, PhoneDestination, PhonePlan,
    PhoneResolveError, encode_qr_bmp, recommended_qr_module_px, resolve_phone_plan,
};
use crate::tunnel::{
    ManagedTunnel, ManagedTunnelPhase, ManagedTunnelSupervisor, SessionTunnelEvent, TunnelFailure,
    validate_loopback_inspector_url,
};
use crate::update::{
    SelfUpdateOutcome, UpdateAvailable, cached_update_for_current_version, format_header_version,
    is_version_newer, run_self_update,
};
use lpm_common::LpmRoot;
use lpm_cron::{JobHealthState, RunStatus, RunTrigger};
use lpm_runner::dev_session::{
    DevSessionId, ReadinessEvidence, RelaunchSpec, StopSessionOutcome, StopSessionTarget,
    TunnelAccess,
};
use lpm_runner::ports::ProcessIdentity;
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{
    AllocAnyThread, ClassType, DefinedClass, MainThreadMarker, MainThreadOnly, Message,
    define_class, msg_send, sel,
};
use objc2_app_kit::{
    NSAccessibility, NSApplication, NSApplicationActivationPolicy, NSApplicationDelegate,
    NSBezelStyle, NSBox, NSBoxType, NSButton, NSColor, NSControlSize, NSEvent,
    NSEventModifierFlags, NSFont, NSImage, NSImageScaling, NSImageView, NSLayoutAttribute,
    NSLineBreakMode, NSPasteboard, NSPasteboardContentsOptions, NSPasteboardItem, NSPopover,
    NSPopoverBehavior, NSPopoverDelegate, NSScrollView, NSScroller, NSScrollerStyle, NSStackView,
    NSStatusBar, NSStatusItem, NSSwitch, NSTextAlignment, NSTextField,
    NSUserInterfaceLayoutOrientation, NSVariableStatusItemLength, NSView, NSViewController,
    NSWorkspace,
};
use objc2_core_foundation::CGFloat;
use objc2_foundation::{
    NSArray, NSData, NSNotification, NSPoint, NSRect, NSRectEdge, NSSize, NSString, NSURL,
};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, mpsc};

const CONTENT_WIDTH: CGFloat = 480.0;
const MAX_ROWS_HEIGHT: CGFloat = 460.0;
/// The width of a line inside the popover's margins.
const LINE_WIDTH: CGFloat = CONTENT_WIDTH - 32.0;
const PROJECT_ICON_SIZE: CGFloat = 28.0;
const PROJECT_TILE_BOX: CGFloat = 30.0;
const PROJECT_TILE_GAP: CGFloat = 10.0;
const QR_IMAGE_SIZE: CGFloat = 176.0;
const PASTEBOARD_STRING_TYPE: &str = "public.utf8-plain-text";
const WAKE_NOTIFICATION: &str = "NSWorkspaceDidWakeNotification";
/// Safety unlock ceiling if a menu-started child stays alive without ever
/// publishing a session record (e.g. a hung script or non-listening task).
const RELAUNCH_SAFETY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
/// Safety unlock ceiling for an in-flight stop request if the session process
/// ignores `SIGTERM` and stays alive.
const STOP_SAFETY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const MAX_RELAUNCH_LOGS: usize = 32;

type RelaunchKey = (PathBuf, bool, Option<String>);
type StopControllerKey = (u32, ProcessIdentity);

#[derive(Clone)]
struct PendingStop {
    attempt_id: u64,
    started_at: std::time::Instant,
    title: String,
}

#[derive(Clone)]
struct RecordedRelaunchLog {
    attempt_id: u64,
    log_file: String,
    recorded_at_ms: u64,
    inserted_at: std::time::Instant,
}

/// Picks the log file shown for an inactive session row. A menu relaunch log
/// captured after the inactive entry stopped (for example an immediate startup
/// failure that never wrote a new session record) takes precedence over the
/// older stopped record's `log_file`; conversely, an older menu relaunch log is
/// never attached to a newer stopped run (such as a terminal run with no log).
fn select_inactive_session_log<'a>(
    session: &'a InactiveSessionView,
    relaunch_log: Option<&'a RecordedRelaunchLog>,
) -> Option<&'a str> {
    if let Some(recorded) = relaunch_log
        && recorded.recorded_at_ms >= session.stopped_at_ms
    {
        return Some(recorded.log_file.as_str());
    }
    session.log_file.as_deref()
}

struct StopFinishedUiAction {
    should_render: bool,
    should_refresh: bool,
    schedule_followup: bool,
    stop_managed_tunnel_ids: Vec<DevSessionId>,
}

fn relaunch_key(project_dir: &std::path::Path, relaunch: &RelaunchSpec) -> RelaunchKey {
    let (is_script, script) = relaunch.dedup_key();
    (
        project_dir.to_path_buf(),
        is_script,
        script.map(crate::sanitize_label).filter(|s| !s.is_empty()),
    )
}

#[derive(Clone)]
struct PendingRelaunch {
    attempt_id: u64,
    started_at: std::time::Instant,
}

struct ActiveRelaunchAttempt {
    child_pid: Option<u32>,
    ever_became_active: bool,
    started_at_ms: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum ActiveTab {
    #[default]
    Sessions,
    Crons,
    Profile,
}

/// Work the main thread hands the worker.
enum WorkerRequest {
    Refresh,
    CheckUpdate,
    CheckAutostart {
        heal_plist: bool,
    },
    RefreshCrons,
    OpenCronLog {
        job_id: String,
        name: String,
        log_file: Option<String>,
        fallback_message: Option<String>,
        request_id: u64,
    },
    /// Keep the control socket reachable; off the main thread, so a home on
    /// a mount that stops answering never stalls the menu bar.
    KeepReachable(std::sync::Weak<crate::control::ServedControl>),
    Resolve {
        id: DevSessionId,
        generation: u64,
        then: UrlUse,
    },
    ResolvePhone {
        id: DevSessionId,
        generation: u64,
        title: String,
        request_id: u64,
        is_refresh: bool,
    },
    RevealFolder(PathBuf),
    RevealCronLog {
        job_id: String,
        log_file: String,
    },
    OpenSessionLog {
        title: String,
        log_file: String,
        request_id: u64,
    },
    RevealSessionLog {
        log_file: String,
    },
}

struct SnapshotWithIcons {
    snapshot: Snapshot,
    active_lpm_pids: HashSet<u32>,
    favicons: HashMap<PathBuf, Arc<[u8]>>,
    update_available: Option<UpdateAvailable>,
}

struct CronsWithIcons {
    snapshot: CronTabSnapshot,
    favicons: HashMap<PathBuf, Arc<[u8]>>,
    update_available: Option<UpdateAvailable>,
}

struct CronLogViewState {
    job_id: String,
    name: String,
    content: String,
    log_file: Option<String>,
    scroll_to_bottom: bool,
}

struct SessionLogViewState {
    title: String,
    content: String,
    log_file: String,
    scroll_to_bottom: bool,
}

#[derive(Clone, Copy)]
enum UrlUse {
    Open,
    Copy,
}

/// Whether a finished scan rebuilds the open popover rather than only its
/// header: when the rows changed, or when expanded details show ages the
/// scan just renewed.
fn rebuilds_after_scan(finished: super::refresh::Finished, any_expanded: bool) -> bool {
    finished.changed || any_expanded
}

/// How long a checked URL stays good to open or copy: the session can
/// restart while the reply waits for the main thread.
const RESOLUTION_FRESH_FOR: std::time::Duration = std::time::Duration::from_secs(2);

/// When a URL check began and how long it ran awake. `Instant` stops while
/// the Mac sleeps, so only a clock that keeps counting can age the check.
#[derive(Debug, Clone, Copy)]
struct CheckedAt {
    /// The continuous clock when the check began.
    began: Option<std::time::Duration>,
    /// How long the check ran by `Instant`.
    ran: std::time::Duration,
}

impl CheckedAt {
    /// The time since the check finished plus any sleep while it ran, by
    /// the continuous clock at `now`; unknown counts as too old.
    fn age(self, now: Option<std::time::Duration>) -> std::time::Duration {
        match (self.began, now) {
            (Some(began), Some(now)) => now.saturating_sub(began).saturating_sub(self.ran),
            _ => std::time::Duration::MAX,
        }
    }

    /// Total time since the check began, including any worker time spent in
    /// subprocesses or table scans; unknown counts as too old.
    fn elapsed_since_start(self, now: Option<std::time::Duration>) -> std::time::Duration {
        match (self.began, now) {
            (Some(began), Some(now)) => now.saturating_sub(began),
            _ => std::time::Duration::MAX,
        }
    }
}

/// The time on a clock that keeps counting while the Mac sleeps.
fn continuous_clock() -> Option<std::time::Duration> {
    crate::control::monotonic_now()
}

/// `result`, unless the check behind it is older than a URL stays good.
fn still_fresh(result: Result<String, String>, age: std::time::Duration) -> Result<String, String> {
    if age > RESOLUTION_FRESH_FOR && result.is_ok() {
        return Err("The session was checked too long ago. Try again.".to_string());
    }
    result
}

/// The note a revalidated preview leaves, and whether the list must be
/// scanned again: only when the check failed, as the session then changed
/// or stopped.
fn after_resolution(
    result: Result<String, String>,
    then: UrlUse,
    acted: bool,
) -> (Option<String>, bool) {
    match (result, then) {
        (Ok(_), UrlUse::Open) if acted => (None, false),
        (Ok(url), UrlUse::Open) => (Some(format!("macOS could not open {url}.")), false),
        (Ok(url), UrlUse::Copy) if acted => (Some(format!("Copied {url}")), false),
        (Ok(url), UrlUse::Copy) => (Some(format!("macOS could not copy {url}.")), false),
        (Err(error), _) => (Some(lpm_common::sanitize_server_text(&error, 200)), true),
    }
}

/// What the worker or the control socket hands back.
enum MainMessage {
    Snapshot(Result<SnapshotWithIcons, String>),
    WorkerStopped,
    UpdateChecked(Option<UpdateAvailable>),
    SelfUpdateFinished(SelfUpdateOutcome, Option<UpdateAvailable>),
    CronsLoaded(Result<CronsWithIcons, String>),
    CronActionFinished {
        job_id: String,
        result: Result<(), String>,
    },
    CronLogLoaded {
        request_id: u64,
        result: Result<CronLogViewState, String>,
    },
    ProfileAccountInvalidated {
        request_id: u64,
    },
    ProfileCacheHint {
        request_id: u64,
        snapshot: ProfileSnapshot,
    },
    ProfileSubprocessStarted {
        request_id: u64,
    },
    ProfileValidationUnchanged {
        request_id: u64,
    },
    ProfileLoaded {
        request_id: u64,
        result: Result<ProfileSnapshot, String>,
        disk_cached: bool,
    },
    ConnectionVerified {
        connection_id: String,
        verify_epoch: u64,
        result: Result<ConnectionVerifyResult, String>,
    },
    StorePruned(Result<StorePruneResult, String>),
    LogoutFinished(LogoutOutcome),
    AutostartStateLoaded(bool),
    AutostartToggled {
        enabled: bool,
        result: Result<(), String>,
    },
    SessionRelaunchFinished {
        key: RelaunchKey,
        attempt_id: u64,
        title: String,
        result: Result<crate::relaunch::RelaunchSpawnOutcome, String>,
    },
    SessionRelaunchExited {
        key: RelaunchKey,
        attempt_id: u64,
        title: String,
        exit_code: Option<i32>,
        log_path: Option<PathBuf>,
    },
    SessionRelaunchTimeout {
        key: RelaunchKey,
        attempt_id: u64,
    },
    SessionStopFinished {
        target: StopSessionTarget,
        attempt_id: u64,
        title: String,
        result: Result<StopSessionOutcome, String>,
    },
    SessionStopFollowUp {
        controller_key: StopControllerKey,
        attempt_id: u64,
    },
    SessionStopTimeout {
        controller_key: StopControllerKey,
        attempt_id: u64,
        still_running: bool,
    },
    SessionLogLoaded {
        request_id: u64,
        result: Result<SessionLogViewState, String>,
    },
    /// Atomically verify zero live managed tunnels on the main thread and
    /// latch handover shutdown only if the control waiter is still waiting.
    PrepareQuitIfIdle(Ticket),
    /// A checked preview URL, with when the check ran.
    Resolved(Result<String, String>, UrlUse, CheckedAt),
    /// Verified phone-reachable destinations, tagged with its presentation
    /// request ID so stale replies after closing or switching are discarded.
    PhoneResolved(Result<PhonePlan, PhoneResolveError>, CheckedAt, u64, bool),
    /// Status or telemetry update from a menubar-managed tunnel child.
    TunnelEvent(DevSessionId, u64, SessionTunnelEvent),
    FolderChecked(Result<PathBuf, String>),
    /// Acknowledge through the sender, then show the popover.
    Reveal(Ticket, Option<std::time::Duration>),
    /// Take the ticket, then quit.
    Quit(Ticket),
    RecordsChanged,
    CronsChanged,
    HomeChanged,
    /// The LPM home the menu locked was replaced.
    Orphaned,
}

/// What a button in the popover does, by its tag.
enum RowAction {
    SelectTab(ActiveTab),
    RunSelfUpdate,
    ToggleCron {
        job_id: String,
        enable: bool,
    },
    RunCronNow {
        job_id: String,
    },
    OpenCronLog {
        job_id: String,
        name: String,
        log_file: Option<String>,
        fallback_message: Option<String>,
    },
    CloseCronLog,
    ToggleRecentCrons,
    RevealCronLog {
        job_id: String,
        log_file: String,
    },
    ToggleStoreManage,
    RunStorePrune,
    VerifyConnection(String),
    ToggleLogoutPrompt,
    ConfirmLogout,
    ToggleAutostart {
        enable: bool,
    },
    ToggleInactiveSessions,
    RelaunchSession {
        project_dir: PathBuf,
        relaunch: RelaunchSpec,
        title: String,
    },
    StopSession {
        target: StopSessionTarget,
        title: String,
    },
    OpenSessionLog {
        title: String,
        log_file: String,
    },
    RefreshSessionLog,
    CloseSessionLog,
    RevealSessionLog {
        log_file: String,
    },
    Resolve {
        id: DevSessionId,
        generation: u64,
        then: UrlUse,
    },
    OpenPhone {
        id: DevSessionId,
        generation: u64,
        title: String,
    },
    ClosePhone,
    SelectPhoneDestination {
        index: usize,
        url: String,
    },
    TogglePhoneTokenQr,
    CopyDirect {
        text: String,
        notice: Option<String>,
        secret: bool,
    },
    OpenExternalUrl(&'static str),
    OpenInspectorUrl(String),
    OpenLatestTunnelError(DevSessionId),
    ToggleTunnelPrompt {
        id: DevSessionId,
        generation: u64,
    },
    StartManagedTunnel {
        id: DevSessionId,
        generation: u64,
        public: bool,
    },
    StopManagedTunnel(DevSessionId),
    ToggleTunnelCard(DevSessionId),
    DismissTunnelFailure(DevSessionId),
    RevealFolder(PathBuf),
    ToggleDetails(String),
}

struct PhoneViewState {
    plan: PhonePlan,
    selected: usize,
    selected_url: Option<String>,
}

impl PhoneViewState {
    fn still_matches(&self, snapshot: &Snapshot) -> bool {
        let mut matches = snapshot
            .sessions
            .iter()
            .filter(|s| s.id.as_ref() == Some(&self.plan.session_id));
        let Some(session) = matches.next() else {
            return false;
        };
        if matches.next().is_some() {
            return false;
        }
        if session.generation != Some(self.plan.generation)
            || session.state != SessionState::Ready
            || session.preview.as_ref().is_none_or(|p| !p.listening)
        {
            return false;
        }
        let had_lan = self
            .plan
            .destinations
            .iter()
            .any(|d| matches!(d.access, PhoneAccess::Lan { .. }));
        let had_tunnel = self.plan.destinations.iter().any(|d| {
            matches!(
                d.access,
                PhoneAccess::PublicTunnel { .. }
                    | PhoneAccess::ProtectedTunnel { .. }
                    | PhoneAccess::UnknownTunnel { .. }
            )
        });
        if had_lan && session.lan.is_none() {
            return false;
        }
        if had_tunnel && session.tunnel.is_none() {
            return false;
        }
        true
    }
}

struct LiveTunnelWidgets {
    requests: Retained<NSTextField>,
    error_button: Option<Retained<NSButton>>,
    error_label: Option<Retained<NSTextField>>,
    websockets: Option<Retained<NSTextField>>,
}

struct Ui {
    status_item: Retained<NSStatusItem>,
    /// Tiny blue badge dot anchored to the menu bar icon when an update is cached.
    update_dot: RefCell<Option<Retained<NSView>>>,
    popover: Retained<NSPopover>,
    view_controller: Retained<NSViewController>,
    /// The popover's one content view; a render replaces what it holds.
    container: Retained<NSView>,
    /// The contextual summary count, updated in place while a scan runs.
    summary: RefCell<Option<Retained<NSTextField>>>,
    /// The footer's Refresh button, whose title follows the scan in place.
    refresh_button: RefCell<Option<Retained<NSButton>>>,
    /// The rows' scroll view, whose position survives a re-render.
    scroll: RefCell<Option<Retained<NSScrollView>>>,
    /// Retained metric labels for expanded live tunnel cards, updated in place
    /// so request bursts never tear down buttons or drop clicks.
    live_tunnels: RefCell<HashMap<DevSessionId, LiveTunnelWidgets>>,
}

#[derive(Default)]
struct ViewState {
    active_tab: ActiveTab,
    update_available: Option<UpdateAvailable>,
    installed_update_version: Option<String>,
    updating: bool,
    refresh: RefreshState,
    favicons: HashMap<PathBuf, Arc<[u8]>>,
    cron_favicons: HashMap<PathBuf, Arc<[u8]>>,
    crons: Option<CronTabSnapshot>,
    crons_error: Option<String>,
    crons_loading: bool,
    crons_show_loading: bool,
    crons_stale: bool,
    cron_busy_ids: HashSet<String>,
    cron_log: Option<CronLogViewState>,
    cron_log_request_id: u64,
    recent_crons_expanded: bool,
    scroll_recent_crons_to_bottom: bool,
    inactive_sessions_expanded: bool,
    scroll_inactive_sessions_to_bottom: bool,
    relaunching_sessions: HashMap<RelaunchKey, PendingRelaunch>,
    active_relaunch_attempts: HashMap<u64, ActiveRelaunchAttempt>,
    relaunch_logs: HashMap<RelaunchKey, RecordedRelaunchLog>,
    stopping_sessions: HashMap<StopControllerKey, PendingStop>,
    stop_attempt_seq: u64,
    session_log: Option<SessionLogViewState>,
    session_log_request_id: u64,
    starting_notice: Option<(u64, String)>,
    relaunch_attempt_seq: u64,
    profile: Option<ProfileSnapshot>,
    profile_was_disk_cached: bool,
    profile_error: Option<String>,
    profile_loading: bool,
    profile_in_flight_request_id: Option<u64>,
    profile_in_flight_forced: bool,
    profile_pending_force: bool,
    profile_request_id: u64,
    profile_verify_epoch: u64,
    store_manage_open: bool,
    store_pruning: bool,
    logout_prompt_open: bool,
    logging_out: bool,
    autostart_enabled: bool,
    autostart_busy: bool,
    handover_closing: bool,
    verifying_connections: HashSet<String>,
    phone: Option<PhoneViewState>,
    /// Explicit opt-in inside the phone view to encode a menubar-owned
    /// protected tunnel's `?__tunnel_auth=` access link; always reset on close/wake.
    phone_reveal_token: bool,
    /// Incremented whenever the phone view opens, closes, or the popover
    /// hides/wakes, so late worker replies cannot resurrect a dismissed view.
    phone_request_id: u64,
    /// Scroll offset saved when entering `phone_view` so returning restores it.
    saved_scroll_origin: Option<NSPoint>,
    /// Menubar-managed tunnels keyed by `DevSessionId` with their `run_id`.
    managed_tunnels: HashMap<DevSessionId, (u64, ManagedTunnel)>,
    /// Explicitly stopped `(session_id, run_id)` pairs awaiting terminal events so
    /// capture-cleanup errors can still surface as notices.
    stopping_tunnels: HashSet<(DevSessionId, u64)>,
    /// Session `(id, generation)` currently showing the inline Start Protected / Public chooser.
    tunnel_prompt_for: Option<(DevSessionId, u64)>,
    /// Sessions whose live tunnel card (or upgrade/failure card) is expanded.
    expanded_tunnel_cards: HashSet<DevSessionId>,
    notice: Option<String>,
    /// Notice recorded while the popover was closed, promoted on next open.
    pending_closed_notice: Option<String>,
    expanded: HashSet<String>,
    actions: Vec<RowAction>,
    /// Counts renders. A button's tag carries the render that made it, so a
    /// click that lands after a re-render can't act on another session.
    epoch: u32,
    /// A reveal that came before the status item existed.
    reveal_pending: bool,
    /// When the popover last began to close.
    closed_at: Option<std::time::Instant>,
    phase: PopoverPhase,
    /// A click or reveal that came while the popover was closing.
    show_when_closed: bool,
}

impl ViewState {
    fn close_phone(&mut self, preserve_saved_scroll: bool) -> bool {
        let had_phone = self.phone.take().is_some();
        self.phone_reveal_token = false;
        self.phone_request_id = self.phone_request_id.wrapping_add(1);
        if !preserve_saved_scroll {
            self.saved_scroll_origin = None;
        }
        QR_IMAGE_CACHE.with(|cache| *cache.borrow_mut() = None);
        had_phone
    }

    fn close_cron_log(&mut self, preserve_saved_scroll: bool) -> bool {
        let had_log = self.cron_log.take().is_some();
        self.cron_log_request_id = self.cron_log_request_id.wrapping_add(1);
        if !preserve_saved_scroll {
            self.saved_scroll_origin = None;
        }
        had_log
    }

    fn close_session_log(&mut self, preserve_saved_scroll: bool) -> bool {
        let had_log = self.session_log.take().is_some();
        self.session_log_request_id = self.session_log_request_id.wrapping_add(1);
        if !preserve_saved_scroll {
            self.saved_scroll_origin = None;
        }
        had_log
    }

    fn is_stopping_controller(&self, pid: u32, identity: &ProcessIdentity) -> bool {
        self.stopping_sessions
            .get(&(pid, identity.clone()))
            .is_some_and(|pending| pending.started_at.elapsed() < STOP_SAFETY_TIMEOUT)
    }

    fn record_relaunch_log(
        &mut self,
        key: &RelaunchKey,
        attempt_id: u64,
        log_path: Option<&std::path::Path>,
        recorded_at_ms: u64,
    ) {
        let Some(name) = log_path
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .filter(|name| lpm_runner::dev_session::is_safe_session_log_filename(name))
        else {
            return;
        };
        if self
            .relaunch_logs
            .get(key)
            .is_some_and(|existing| existing.attempt_id >= attempt_id)
        {
            return;
        }
        self.relaunch_logs.insert(
            key.clone(),
            RecordedRelaunchLog {
                attempt_id,
                log_file: name.to_string(),
                recorded_at_ms,
                inserted_at: std::time::Instant::now(),
            },
        );
        while self.relaunch_logs.len() > MAX_RELAUNCH_LOGS {
            let oldest = self
                .relaunch_logs
                .iter()
                .min_by_key(|(_, entry)| entry.inserted_at)
                .map(|(k, _)| k.clone());
            let Some(oldest) = oldest else {
                break;
            };
            self.relaunch_logs.remove(&oldest);
        }
    }

    fn apply_session_stop_finished(
        &mut self,
        target: &StopSessionTarget,
        attempt_id: u64,
        title: &str,
        result: Result<StopSessionOutcome, String>,
    ) -> StopFinishedUiAction {
        let controller_key = (target.expected_pid, target.expected_identity.clone());
        let matches_attempt = self
            .stopping_sessions
            .get(&controller_key)
            .is_some_and(|pending| pending.attempt_id == attempt_id);
        let popover_shown = self.phase == PopoverPhase::Shown;

        let teardown_controller_ui =
            |state: &mut ViewState, include_siblings: bool| -> (bool, Vec<DevSessionId>) {
                let mut affected: Vec<(DevSessionId, Option<u64>)> =
                    vec![(target.id.clone(), Some(target.generation))];
                if include_siblings && let Some(snapshot) = state.refresh.snapshot.as_ref() {
                    for session in &snapshot.sessions {
                        if session.local_origin
                            && session.lpm_pid == target.expected_pid
                            && session.lpm_identity.as_ref() == Some(&target.expected_identity)
                            && let Some(sid) = session.id.as_ref()
                            && !affected.iter().any(|(existing, _)| existing == sid)
                        {
                            affected.push((sid.clone(), session.generation));
                        }
                    }
                }
                let mut ui_changed = false;
                let mut stopped_tunnels = Vec::new();
                for (sid, gen_opt) in affected {
                    if state.tunnel_prompt_for.as_ref().is_some_and(|(pid, pgen)| {
                        pid == &sid && gen_opt.is_none_or(|g| *pgen == g)
                    }) {
                        state.tunnel_prompt_for = None;
                        ui_changed = true;
                    }
                    if state.phone.as_ref().is_some_and(|phone| {
                        phone.plan.session_id == sid
                            && gen_opt.is_none_or(|g| phone.plan.generation == g)
                    }) {
                        state.close_phone(false);
                        ui_changed = true;
                    }
                    let matches_tunnel =
                        state.managed_tunnels.get(&sid).is_some_and(|(_, managed)| {
                            gen_opt.is_none_or(|g| managed.generation == g)
                        });
                    if matches_tunnel && let Some((run_id, _)) = state.managed_tunnels.remove(&sid)
                    {
                        if run_id != 0 {
                            state.stopping_tunnels.insert((sid.clone(), run_id));
                        }
                        state.expanded_tunnel_cards.remove(&sid);
                        stopped_tunnels.push(sid);
                        ui_changed = true;
                    }
                }
                (ui_changed, stopped_tunnels)
            };

        match result {
            Ok(StopSessionOutcome::Stopped) => {
                let removed = if matches_attempt {
                    self.stopping_sessions.remove(&controller_key).is_some()
                } else {
                    false
                };
                let (ui_changed, stop_managed_tunnel_ids) = teardown_controller_ui(self, true);
                StopFinishedUiAction {
                    should_render: removed || ui_changed,
                    should_refresh: true,
                    schedule_followup: false,
                    stop_managed_tunnel_ids,
                }
            }
            Ok(StopSessionOutcome::AlreadyStopped) => {
                let removed = if matches_attempt {
                    self.stopping_sessions.remove(&controller_key).is_some()
                } else {
                    false
                };
                // `AlreadyStopped` can occur when only the selected session record vanished while
                // a sibling under the same controller is still alive, so limit cleanup to target.
                let (ui_changed, stop_managed_tunnel_ids) = teardown_controller_ui(self, false);
                StopFinishedUiAction {
                    should_render: removed || ui_changed,
                    should_refresh: true,
                    schedule_followup: false,
                    stop_managed_tunnel_ids,
                }
            }
            Ok(StopSessionOutcome::Signaled) => {
                let (ui_changed, stop_managed_tunnel_ids) = teardown_controller_ui(self, true);
                StopFinishedUiAction {
                    should_render: ui_changed,
                    should_refresh: true,
                    schedule_followup: matches_attempt,
                    stop_managed_tunnel_ids,
                }
            }
            Err(error) => {
                if matches_attempt {
                    self.stopping_sessions.remove(&controller_key);
                }
                let clean = lpm_common::sanitize_server_text(&error, 180);
                let msg = format!("Could not stop {title}: {clean}");
                let msg = lpm_common::sanitize_server_text(&msg, 200);
                if popover_shown {
                    self.notice = Some(msg);
                } else {
                    self.pending_closed_notice = Some(msg);
                }
                StopFinishedUiAction {
                    should_render: true,
                    should_refresh: true,
                    schedule_followup: false,
                    stop_managed_tunnel_ids: Vec::new(),
                }
            }
        }
    }

    fn apply_session_stop_timeout(
        &mut self,
        controller_key: &StopControllerKey,
        attempt_id: u64,
        still_running: bool,
    ) -> bool {
        let matches = self
            .stopping_sessions
            .get(controller_key)
            .is_some_and(|pending| pending.attempt_id == attempt_id);
        if !matches {
            return false;
        }
        let Some(pending) = self.stopping_sessions.remove(controller_key) else {
            return false;
        };
        if still_running {
            let msg = lpm_common::sanitize_server_text(
                &format!("{} is still running after SIGTERM.", pending.title),
                200,
            );
            if self.phase == PopoverPhase::Shown {
                self.notice = Some(msg);
            } else {
                self.pending_closed_notice = Some(msg);
            }
        }
        true
    }

    fn begin_profile_refresh(&mut self, force: bool, now_utc: i64) -> ProfileRefreshPlan {
        if let Some(in_flight_id) = self.profile_in_flight_request_id {
            if in_flight_id != self.profile_request_id {
                // An earlier logout or store prune invalidated the running fetch;
                // queue a single follow-up for forced and non-forced callers alike.
                self.profile_loading = true;
                self.profile_pending_force = true;
            } else if force && !self.profile_in_flight_forced {
                self.profile_request_id = self.profile_request_id.wrapping_add(1);
                self.profile_loading = true;
                self.profile_pending_force = true;
            }
            return ProfileRefreshPlan::Skip;
        }
        self.profile_request_id = self.profile_request_id.wrapping_add(1);
        self.profile_in_flight_request_id = Some(self.profile_request_id);
        self.profile_in_flight_forced = force;
        self.profile_pending_force = false;
        let fresh_in_memory = (!force)
            .then(|| {
                self.profile
                    .as_ref()
                    .filter(|snap| snap.is_fresh_at(now_utc))
                    .map(|snap| FreshInMemoryProfile {
                        generation: snap.account_generation.clone(),
                        observed_at_utc: snap.observed_at_utc,
                        had_disk_cache: self.profile_was_disk_cached,
                    })
            })
            .flatten();
        if fresh_in_memory.is_none() {
            self.profile_loading = true;
        }
        ProfileRefreshPlan::Spawn {
            request_id: self.profile_request_id,
            force,
            fresh_in_memory,
        }
    }

    fn install_profile_snapshot(&mut self, snapshot: ProfileSnapshot, disk_cached: bool) -> bool {
        let account_changed = self.profile.as_ref().is_some_and(|prev| {
            prev.logged_in != snapshot.logged_in
                || prev.account_generation != snapshot.account_generation
                || prev.username != snapshot.username
        });
        if account_changed {
            self.verifying_connections.clear();
            self.profile_verify_epoch = self.profile_verify_epoch.wrapping_add(1);
        }
        let content_changed = self
            .profile
            .as_ref()
            .is_none_or(|prev| !prev.same_visible_content(&snapshot));
        self.profile = Some(snapshot);
        self.profile_was_disk_cached = disk_cached;
        content_changed
    }

    fn apply_profile_account_invalidated(&mut self, request_id: u64) -> bool {
        if self.profile_request_id != request_id {
            return false;
        }
        let had_profile = self.profile.take().is_some();
        self.profile_was_disk_cached = false;
        self.profile_error = None;
        self.profile_loading = true;
        self.verifying_connections.clear();
        self.profile_verify_epoch = self.profile_verify_epoch.wrapping_add(1);
        had_profile && self.active_tab == ActiveTab::Profile
    }

    fn apply_profile_cache_hint(&mut self, request_id: u64, snapshot: ProfileSnapshot) -> bool {
        if self.profile_request_id != request_id || self.profile.is_some() {
            return false;
        }
        let changed = self.install_profile_snapshot(snapshot, true);
        self.active_tab == ActiveTab::Profile && changed
    }

    fn apply_profile_validation_unchanged(&mut self, request_id: u64) -> ProfileLoadedOutcome {
        self.profile_in_flight_request_id = None;
        self.profile_in_flight_forced = false;
        let retry_force = std::mem::take(&mut self.profile_pending_force);
        if self.profile_request_id != request_id {
            if !retry_force {
                self.profile_loading = false;
            }
            return ProfileLoadedOutcome {
                should_render: false,
                retry_force,
            };
        }
        self.profile_loading = false;
        ProfileLoadedOutcome {
            should_render: false,
            retry_force,
        }
    }

    fn apply_profile_loaded(
        &mut self,
        request_id: u64,
        result: Result<ProfileSnapshot, String>,
        disk_cached: bool,
    ) -> ProfileLoadedOutcome {
        self.profile_in_flight_request_id = None;
        self.profile_in_flight_forced = false;
        if self.profile_request_id != request_id {
            let retry_force = std::mem::take(&mut self.profile_pending_force);
            if !retry_force {
                self.profile_loading = false;
            }
            return ProfileLoadedOutcome {
                should_render: false,
                retry_force,
            };
        }
        self.profile_loading = false;
        let mut changed = false;
        match result {
            Ok(snapshot) => {
                if self.profile_error.take().is_some() {
                    changed = true;
                }
                if self.install_profile_snapshot(snapshot, disk_cached) {
                    changed = true;
                }
            }
            Err(error) => {
                let clean = lpm_common::sanitize_server_text(&error, 200);
                if self.profile_error.as_deref() != Some(clean.as_str()) || self.profile.is_none() {
                    self.profile_error = Some(clean);
                    changed = true;
                }
            }
        }
        let retry_force = std::mem::take(&mut self.profile_pending_force);
        ProfileLoadedOutcome {
            should_render: self.active_tab == ActiveTab::Profile && changed,
            retry_force,
        }
    }

    fn apply_store_pruned(&mut self, result: Result<StorePruneResult, String>) -> bool {
        self.store_pruning = false;
        self.store_manage_open = false;
        // Invalidate any in-flight pre-prune fetch and expire any in-memory
        // snapshot so post-prune store totals are always reloaded.
        self.profile_request_id = self.profile_request_id.wrapping_add(1);
        self.profile_was_disk_cached = false;
        if let Some(profile) = self.profile.as_mut() {
            profile.observed_at_utc = 0;
        }
        let msg = match result {
            Ok(done) => done.message,
            Err(error) => lpm_common::sanitize_server_text(&error, 200),
        };
        if self.phase == PopoverPhase::Shown {
            self.notice = Some(msg);
        } else {
            self.pending_closed_notice = Some(msg);
        }
        self.phase == PopoverPhase::Shown && self.active_tab == ActiveTab::Profile
    }

    fn apply_logout_finished(&mut self, outcome: LogoutOutcome) -> bool {
        self.logging_out = false;
        self.logout_prompt_open = false;
        let cleared = outcome.ok || outcome.local_cleared;
        if cleared {
            self.profile = None;
            self.profile_was_disk_cached = false;
            self.profile_error = None;
            self.profile_loading = false;
            self.verifying_connections.clear();
            self.profile_request_id = self.profile_request_id.wrapping_add(1);
            self.profile_verify_epoch = self.profile_verify_epoch.wrapping_add(1);
        } else if outcome.should_refresh {
            self.profile_request_id = self.profile_request_id.wrapping_add(1);
            self.profile_was_disk_cached = false;
            if let Some(profile) = self.profile.as_mut() {
                profile.observed_at_utc = 0;
            }
        }
        let msg = lpm_common::sanitize_server_text(&outcome.message, 200);
        if self.phase == PopoverPhase::Shown {
            self.notice = Some(msg);
        } else {
            self.pending_closed_notice = Some(msg);
        }
        (cleared || outcome.should_refresh)
            && self.phase == PopoverPhase::Shown
            && self.active_tab == ActiveTab::Profile
    }

    fn set_starting_notice(&mut self, attempt_id: u64, title: &str) {
        let msg = format!("Starting {title}…");
        self.notice = Some(msg.clone());
        self.starting_notice = Some((attempt_id, msg));
    }

    fn set_relaunch_notice(&mut self, popover_shown: bool, msg: String) {
        if popover_shown {
            self.starting_notice = None;
            self.notice = Some(msg);
        } else {
            self.pending_closed_notice = Some(msg);
        }
    }

    fn clear_starting_notice_for(&mut self, attempt_id: u64) -> bool {
        if let Some((owner, expected)) = self.starting_notice.as_ref()
            && *owner == attempt_id
        {
            let matches = self.notice.as_deref() == Some(expected.as_str());
            self.starting_notice = None;
            if matches {
                self.notice = None;
                return true;
            }
        }
        false
    }

    fn mark_active_relaunch_pids(&mut self, pids: &HashSet<u32>) -> bool {
        let mut cleared_notice = false;
        let mut newly_active = Vec::new();
        for (&attempt_id, attempt) in self.active_relaunch_attempts.iter_mut() {
            if !attempt.ever_became_active
                && attempt.child_pid.is_some_and(|pid| pids.contains(&pid))
            {
                attempt.ever_became_active = true;
                newly_active.push(attempt_id);
            }
        }
        for attempt_id in newly_active {
            cleared_notice |= self.clear_starting_notice_for(attempt_id);
        }
        cleared_notice
    }

    fn apply_relaunch_finished(
        &mut self,
        key: &RelaunchKey,
        attempt_id: u64,
        title: &str,
        result: Result<crate::relaunch::RelaunchSpawnOutcome, String>,
    ) -> (bool, bool) {
        let popover_shown = self.phase == PopoverPhase::Shown;
        let is_current_pending = self
            .relaunching_sessions
            .get(key)
            .is_some_and(|pending| pending.attempt_id == attempt_id);
        let recorded_at_ms = self
            .active_relaunch_attempts
            .get(&attempt_id)
            .map(|attempt| attempt.started_at_ms);
        match result {
            Ok(crate::relaunch::RelaunchSpawnOutcome::Running {
                child_pid,
                log_path,
            }) => {
                if let Some(started_at_ms) = recorded_at_ms {
                    self.record_relaunch_log(key, attempt_id, log_path.as_deref(), started_at_ms);
                }
                if let Some(attempt) = self.active_relaunch_attempts.get_mut(&attempt_id) {
                    attempt.child_pid = Some(child_pid);
                }
                if is_current_pending && popover_shown {
                    self.set_starting_notice(attempt_id, title);
                }
                (is_current_pending, true)
            }
            Ok(crate::relaunch::RelaunchSpawnOutcome::ExitedCleanly { log_path }) => {
                if let Some(started_at_ms) = recorded_at_ms {
                    self.record_relaunch_log(key, attempt_id, log_path.as_deref(), started_at_ms);
                }
                self.active_relaunch_attempts.remove(&attempt_id);
                if is_current_pending {
                    self.relaunching_sessions.remove(key);
                }
                let cleared_notice = self.clear_starting_notice_for(attempt_id);
                (is_current_pending || cleared_notice, true)
            }
            Ok(crate::relaunch::RelaunchSpawnOutcome::FailedImmediate {
                log_path,
                message,
                ..
            }) => {
                if let Some(started_at_ms) = recorded_at_ms {
                    self.record_relaunch_log(key, attempt_id, log_path.as_deref(), started_at_ms);
                }
                self.active_relaunch_attempts.remove(&attempt_id);
                if is_current_pending {
                    self.relaunching_sessions.remove(key);
                }
                let _ = self.clear_starting_notice_for(attempt_id);
                let msg = lpm_common::sanitize_server_text(&message, 200);
                self.set_relaunch_notice(popover_shown, msg);
                (true, false)
            }
            Err(error) => {
                self.active_relaunch_attempts.remove(&attempt_id);
                if is_current_pending {
                    self.relaunching_sessions.remove(key);
                }
                let _ = self.clear_starting_notice_for(attempt_id);
                let msg = lpm_common::sanitize_server_text(&error, 200);
                self.set_relaunch_notice(popover_shown, msg);
                (true, false)
            }
        }
    }

    fn apply_relaunch_exited(
        &mut self,
        key: &RelaunchKey,
        attempt_id: u64,
        title: &str,
        exit_code: Option<i32>,
        log_path: Option<&std::path::Path>,
    ) -> bool {
        let attempt = self.active_relaunch_attempts.remove(&attempt_id);
        if let Some(ref attempt) = attempt {
            self.record_relaunch_log(key, attempt_id, log_path, attempt.started_at_ms);
        }
        let removed_pending = if self
            .relaunching_sessions
            .get(key)
            .is_some_and(|pending| pending.attempt_id == attempt_id)
        {
            self.relaunching_sessions.remove(key);
            true
        } else {
            false
        };
        let cleared_notice = self.clear_starting_notice_for(attempt_id);
        let ever_became_active = attempt.as_ref().is_some_and(|a| a.ever_became_active);
        let is_failure = match exit_code {
            Some(code) => code != 0 && code != 129 && code != 130 && code != 143,
            None => true,
        };
        if attempt.is_some() && !ever_became_active && is_failure {
            let suffix = log_path
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .map(|name| format!(" (see sessions/logs/{name})"))
                .unwrap_or_default();
            let msg = match exit_code {
                Some(code) => format!("{title} exited with code {code}{suffix}."),
                None => format!("{title} exited unexpectedly{suffix}."),
            };
            let msg = lpm_common::sanitize_server_text(&msg, 200);
            self.set_relaunch_notice(self.phase == PopoverPhase::Shown, msg);
        }
        removed_pending
            || cleared_notice
            || (attempt.is_some() && !ever_became_active && is_failure)
    }

    fn apply_relaunch_timeout(&mut self, key: &RelaunchKey, attempt_id: u64) -> bool {
        let removed_pending = if self
            .relaunching_sessions
            .get(key)
            .is_some_and(|pending| pending.attempt_id == attempt_id)
        {
            self.relaunching_sessions.remove(key);
            true
        } else {
            false
        };
        let cleared_notice = self.clear_starting_notice_for(attempt_id);
        removed_pending || cleared_notice
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FreshInMemoryProfile {
    generation: String,
    observed_at_utc: i64,
    had_disk_cache: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProfileRefreshPlan {
    Skip,
    Spawn {
        request_id: u64,
        force: bool,
        fresh_in_memory: Option<FreshInMemoryProfile>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProfileLoadedOutcome {
    should_render: bool,
    retry_force: bool,
}

/// Where the popover is, from its delegate's calls. `isShown` stays true
/// while it animates closed, and content swapped then can leave the next
/// popover empty in a corner of the screen.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum PopoverPhase {
    #[default]
    Closed,
    Shown,
    Closing,
}

impl PopoverPhase {
    /// Whether a change rebuilds the content now; otherwise the next show
    /// does.
    fn rebuilds(self) -> bool {
        self == Self::Shown
    }
}

/// What a click on the menu bar item does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Toggle {
    Show,
    Close,
    /// Show the popover once its close has run.
    ShowWhenClosed,
    Nothing,
}

fn toggle_for(
    phase: PopoverPhase,
    closed_at: Option<std::time::Instant>,
    now: std::time::Instant,
) -> Toggle {
    match phase {
        PopoverPhase::Shown => Toggle::Close,
        _ if closed_by_this_click(closed_at, now) => Toggle::Nothing,
        PopoverPhase::Closing => Toggle::ShowWhenClosed,
        PopoverPhase::Closed => Toggle::Show,
    }
}

/// A transient popover closes on the mouse-down of a click on its own menu
/// bar item, whose action then comes on mouse-up: that click closed it and
/// must not open it again.
const SAME_CLICK: std::time::Duration = std::time::Duration::from_millis(300);

fn closed_by_this_click(closed_at: Option<std::time::Instant>, now: std::time::Instant) -> bool {
    closed_at.is_some_and(|closed_at| now.saturating_duration_since(closed_at) < SAME_CLICK)
}

/// A button tag: the render in the high half, the action in the low half.
fn action_tag(epoch: u32, index: usize) -> isize {
    let index = u32::try_from(index).unwrap_or(u32::MAX);
    ((i64::from(epoch) << 32) | i64::from(index)) as isize
}

fn split_action_tag(tag: isize) -> (u32, usize) {
    let tag = tag as i64;
    ((tag >> 32) as u32, (tag & 0xffff_ffff) as usize)
}

pub(super) struct Ivars {
    root: LpmRoot,
    worker: mpsc::Sender<WorkerRequest>,
    tunnels: RefCell<ManagedTunnelSupervisor>,
    active_tunnels_counter: std::sync::Arc<std::sync::atomic::AtomicU32>,
    control: RefCell<Option<std::sync::Arc<crate::control::ServedControl>>>,
    ready: RefCell<ReadySignal>,
    ui: RefCell<Option<Ui>>,
    state: RefCell<ViewState>,
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements and Controller has
    // no Drop implementation.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "LPMSessionsMenuController"]
    #[ivars = Ivars]
    pub(super) struct Controller;

    unsafe impl NSObjectProtocol for Controller {}

    unsafe impl NSApplicationDelegate for Controller {
        #[unsafe(method(applicationDidFinishLaunching:))]
        fn application_did_finish_launching(&self, _notification: &NSNotification) {
            self.install_status_item();
        }

        #[unsafe(method(applicationWillTerminate:))]
        fn application_will_terminate(&self, _notification: &NSNotification) {
            self.ivars().tunnels.borrow_mut().stop_all();
            drop(self.ivars().control.borrow_mut().take());
        }
    }

    unsafe impl NSPopoverDelegate for Controller {
        #[unsafe(method(popoverWillShow:))]
        fn popover_will_show(&self, _notification: &NSNotification) {
            self.ivars().state.borrow_mut().phase = PopoverPhase::Shown;
            self.keep_reachable();
            self.refresh_active_tab(false);
        }

        #[unsafe(method(popoverWillClose:))]
        fn popover_will_close(&self, _notification: &NSNotification) {
            let had_log = {
                let mut state = self.ivars().state.borrow_mut();
                state.phase = PopoverPhase::Closing;
                state.closed_at = Some(std::time::Instant::now());
                state.close_phone(false);
                let had_cron_log = state.close_cron_log(false);
                let had_session_log = state.close_session_log(false);
                state.tunnel_prompt_for = None;
                state.store_manage_open = false;
                state.logout_prompt_open = false;
                had_cron_log || had_session_log
            };
            if had_log && let Some(ui) = self.ivars().ui.borrow().as_ref() {
                *ui.scroll.borrow_mut() = None;
            }
        }

        #[unsafe(method(popoverDidClose:))]
        fn popover_did_close(&self, _notification: &NSNotification) {
            let show = {
                let mut state = self.ivars().state.borrow_mut();
                state.phase = PopoverPhase::Closed;
                std::mem::take(&mut state.show_when_closed)
            };
            if show {
                self.show_popover();
            }
        }
    }

    impl Controller {
        #[unsafe(method(togglePopover:))]
        fn toggle_popover(&self, _sender: Option<&AnyObject>) {
            let toggle = {
                let mut state = self.ivars().state.borrow_mut();
                let toggle = toggle_for(state.phase, state.closed_at, std::time::Instant::now());
                if toggle == Toggle::ShowWhenClosed {
                    state.show_when_closed = true;
                }
                toggle
            };
            match toggle {
                Toggle::Show => self.show_popover(),
                Toggle::Close => self.close_popover(),
                Toggle::ShowWhenClosed | Toggle::Nothing => {}
            }
        }

        #[unsafe(method(refreshSessions:))]
        fn refresh_sessions(&self, _sender: Option<&AnyObject>) {
            self.refresh_active_tab(true);
        }

        #[unsafe(method(quitMenu:))]
        fn quit_menu(&self, _sender: Option<&AnyObject>) {
            NSApplication::sharedApplication(self.mtm()).terminate(None);
        }

        #[unsafe(method(rowAction:))]
        fn row_action(&self, sender: Option<&AnyObject>) {
            let Some(sender) = sender else {
                return;
            };
            // SAFETY: every button that targets this action is an NSControl.
            let tag: isize = unsafe { msg_send![sender, tag] };
            let (epoch, index) = split_action_tag(tag);
            if epoch == self.ivars().state.borrow().epoch {
                self.perform(index);
            }
        }

        #[unsafe(method(workspaceDidWake:))]
        fn workspace_did_wake(&self, _notification: &NSNotification) {
            let (had_drilldown, had_log) = {
                let mut state = self.ivars().state.borrow_mut();
                let had_phone = state.close_phone(false);
                let had_cron_log = state.close_cron_log(false);
                let had_session_log = state.close_session_log(false);
                let had_log = had_cron_log || had_session_log;
                (had_phone || had_log, had_log)
            };
            if had_log && let Some(ui) = self.ivars().ui.borrow().as_ref() {
                *ui.scroll.borrow_mut() = None;
            }
            if had_drilldown && self.popover_shown() {
                self.render();
            }
            self.keep_reachable();
            self.records_changed();
            self.crons_changed();
        }
    }
);

define_class!(
    // SAFETY: NSView has no subclassing requirements and FlippedView has no
    // Drop implementation.
    #[unsafe(super(NSView, objc2_app_kit::NSResponder, NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "LPMSessionsFlippedView"]
    struct FlippedView;

    impl FlippedView {
        /// Origin at the top, so a scroll position is a distance from the
        /// first row and stays on it when rows below change height.
        #[unsafe(method(isFlipped))]
        fn is_flipped(&self) -> bool {
            true
        }
    }
);

define_class!(
    // SAFETY: NSStackView has no subclassing requirements and RowSummary
    // has no Drop implementation.
    #[unsafe(super(NSStackView, NSView, objc2_app_kit::NSResponder, NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = std::cell::Cell<isize>]
    #[name = "LPMSessionsRowSummary"]
    struct RowSummary;

    impl RowSummary {
        /// The action a click on the summary sends, tagged as a button's.
        #[unsafe(method(tag))]
        fn tag(&self) -> isize {
            self.ivars().get()
        }

        /// Its buttons keep their own clicks; anywhere else on it, its
        /// labels included, a click is the summary's.
        #[unsafe(method_id(hitTest:))]
        fn hit_test(&self, point: NSPoint) -> Option<Retained<NSView>> {
            // SAFETY: NSView's hitTest: takes a point in the superview's
            // coordinates and returns a descendant, itself or nil.
            let hit: Option<Retained<NSView>> = unsafe { msg_send![super(self), hitTest: point] };
            match hit {
                Some(button) if button.isKindOfClass(NSButton::class()) => Some(button),
                Some(_) => Some(Retained::into_super(Retained::into_super(self.retain()))),
                None => None,
            }
        }

        /// Taken, so the mouse-up that ends the click comes here too.
        #[unsafe(method(mouseDown:))]
        fn mouse_down(&self, _event: &NSEvent) {}

        #[unsafe(method(mouseUp:))]
        fn mouse_up(&self, event: &NSEvent) {
            let point = self.convertPoint_fromView(event.locationInWindow(), None);
            if self.mouse_inRect(point, self.bounds()) {
                // SAFETY: with no target the action goes up the responder
                // chain to the app delegate, the controller, whose
                // rowAction: reads the sender's tag, which this view has.
                unsafe {
                    NSApplication::sharedApplication(self.mtm()).sendAction_to_from(
                        sel!(rowAction:),
                        None,
                        Some(self.as_ref()),
                    );
                }
            }
        }
    }
);

impl RowSummary {
    /// The lines of a row a click toggles the details of, with `tag` the
    /// toggle's action.
    fn new(mtm: MainThreadMarker, tag: isize) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(std::cell::Cell::new(tag));
        // SAFETY: NSStackView's initializer for a view sized by constraints.
        let summary: Retained<Self> = unsafe { msg_send![super(this), init] };
        summary.setOrientation(NSUserInterfaceLayoutOrientation::Vertical);
        summary.setAlignment(NSLayoutAttribute::Leading);
        summary.setSpacing(4.0);
        summary
    }
}

impl FlippedView {
    fn new(mtm: MainThreadMarker) -> Retained<Self> {
        // SAFETY: NSView's designated initializer for a view sized by
        // constraints.
        unsafe { msg_send![Self::alloc(mtm), init] }
    }
}

thread_local! {
    static CONTROLLER: RefCell<Option<Retained<Controller>>> = const { RefCell::new(None) };
}

fn post(message: MainMessage) {
    run_on_main(move || {
        CONTROLLER.with(|controller| {
            if let Some(controller) = controller.borrow().as_ref() {
                controller.receive(message);
            }
        });
    });
}

/// Runs the menu until it quits. Returns only on a startup failure.
pub(super) fn run(
    mtm: MainThreadMarker,
    root: LpmRoot,
    server: ControlServer,
    mut ready: ReadySignal,
) -> i32 {
    let app = NSApplication::sharedApplication(mtm);
    if !app.setActivationPolicy(NSApplicationActivationPolicy::Accessory) {
        ready.failed("macOS refused to show a menu bar item for LPM");
        return 1;
    }
    let sessions_dir = root.dev_sessions_dir();
    let cron_dir = root.root().join("cron");
    let tunnel_root = root.clone();
    let worker = spawn_worker(root);
    let _ = worker.send(WorkerRequest::CheckUpdate);
    let _ = worker.send(WorkerRequest::CheckAutostart { heal_plist: true });
    let active_tunnels_counter = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let controller = Controller::new(
        mtm,
        worker,
        tunnel_root,
        std::sync::Arc::clone(&active_tunnels_counter),
        ready,
    );
    CONTROLLER.with(|slot| *slot.borrow_mut() = Some(controller.clone()));
    app.setDelegate(Some(ProtocolObject::from_ref(&*controller)));

    let identity = MenuIdentity::new(super::VERSION, super::build_identity().map(str::to_owned))
        .with_active_tunnels(active_tunnels_counter);
    let served = server.serve(identity, |asked: crate::control::Asked| {
        match asked.operation {
            Operation::Hello => {}
            Operation::Reveal => {
                return post_and_wait(
                    |ticket| post(MainMessage::Reveal(ticket, asked.reply_by)),
                    reveal_wait(asked.reply_by, continuous_clock()),
                );
            }
            Operation::QuitIfIdle => {
                return post_and_wait_idle(
                    |ticket| post(MainMessage::PrepareQuitIfIdle(ticket)),
                    reveal_wait(asked.reply_by, continuous_clock()),
                );
            }
            Operation::Quit => quit_or_exit(
                |ticket| post(MainMessage::Quit(ticket)),
                QUIT_WAIT,
                || std::process::exit(0),
            ),
            Operation::Unknown => return Err("unsupported operation".to_string()),
        }
        Ok(())
    });
    match served {
        Ok(served) => *controller.ivars().control.borrow_mut() = Some(std::sync::Arc::new(served)),
        Err(error) => {
            controller
                .ivars()
                .ready
                .borrow_mut()
                .failed(&format!("could not answer requests: {error}"));
            return 1;
        }
    }
    let update_dir = crate::update::default_update_cache_path()
        .and_then(|p| p.parent())
        .map(PathBuf::from);
    super::watch::watch(sessions_dir, || post(MainMessage::RecordsChanged));
    super::watch::watch_cron(
        cron_dir,
        update_dir,
        || post(MainMessage::CronsChanged),
        || post(MainMessage::HomeChanged),
    );
    // SAFETY: the controller implements the selector, and the observer is
    // never removed because it lives as long as the process.
    unsafe {
        NSWorkspace::sharedWorkspace()
            .notificationCenter()
            .addObserver_selector_name_object(
                &controller,
                sel!(workspaceDidWake:),
                Some(&NSString::from_str(WAKE_NOTIFICATION)),
                None,
            );
    }
    app.run();
    0
}

/// Calls its closure when dropped while the thread panics.
struct OnPanic<F: FnMut()>(F);

impl<F: FnMut()> Drop for OnPanic<F> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            (self.0)();
        }
    }
}

/// How long a reveal request waits for the main thread to take it.
const REVEAL_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

const TICKET_PENDING: u8 = 0;
const TICKET_TAKEN: u8 = 1;
const TICKET_GIVEN_UP: u8 = 2;
const TICKET_REJECTED: u8 = 3;

/// A request handed to the main thread, which either takes it or its
/// waiter gives up on it, never both.
struct Ticket {
    state: std::sync::Arc<std::sync::atomic::AtomicU8>,
    woken: mpsc::Sender<()>,
}

impl Ticket {
    /// A pending ticket, and what its taking wakes.
    fn new() -> (Self, mpsc::Receiver<()>) {
        let (woken, wakes) = mpsc::channel();
        (
            Self {
                state: std::sync::Arc::new(std::sync::atomic::AtomicU8::new(TICKET_PENDING)),
                woken,
            },
            wakes,
        )
    }

    /// Takes the request, unless its waiter gave up on it first.
    fn take(&self) -> bool {
        let taken = self
            .state
            .compare_exchange(
                TICKET_PENDING,
                TICKET_TAKEN,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_ok();
        if taken {
            let _ = self.woken.send(());
        }
        taken
    }

    /// Rejects the request (e.g. `QuitIfIdle` refused because tunnels are
    /// live), unless its waiter already gave up on it.
    fn reject(&self) {
        if self
            .state
            .compare_exchange(
                TICKET_PENDING,
                TICKET_REJECTED,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_ok()
        {
            let _ = self.woken.send(());
        }
    }
}

/// Hands a message to the main thread through `post` and waits for it to
/// take it: a stuck main thread must not pass for a menu that showed
/// itself, and one that takes it as the wait ends still counts.
fn post_and_wait(post: impl FnOnce(Ticket), wait: std::time::Duration) -> Result<(), String> {
    let (ticket, wakes) = Ticket::new();
    let state = std::sync::Arc::clone(&ticket.state);
    post(ticket);
    let _ = wakes.recv_timeout(wait);
    match state.compare_exchange(
        TICKET_PENDING,
        TICKET_GIVEN_UP,
        std::sync::atomic::Ordering::AcqRel,
        std::sync::atomic::Ordering::Acquire,
    ) {
        Ok(_) => Err("the menu did not respond".to_string()),
        Err(_) => Ok(()),
    }
}

/// Hands a conditional `QuitIfIdle` check to the main thread and waits for
/// either acceptance (`TICKET_TAKEN`), refusal (`TICKET_REJECTED`), or
/// timeout (`TICKET_GIVEN_UP`). A late main thread never latches shutdown.
fn post_and_wait_idle(post: impl FnOnce(Ticket), wait: std::time::Duration) -> Result<(), String> {
    let (ticket, wakes) = Ticket::new();
    let state = std::sync::Arc::clone(&ticket.state);
    post(ticket);
    let _ = wakes.recv_timeout(wait);
    match state.compare_exchange(
        TICKET_PENDING,
        TICKET_GIVEN_UP,
        std::sync::atomic::Ordering::AcqRel,
        std::sync::atomic::Ordering::Acquire,
    ) {
        Ok(_) => Err("the menu did not respond".to_string()),
        Err(TICKET_TAKEN) => Ok(()),
        Err(TICKET_REJECTED) => Err("active_tunnels".to_string()),
        Err(_) => Err("the menu did not respond".to_string()),
    }
}

/// Atomically evaluates `QuitIfIdle` on the main thread: refuses when any
/// menubar-managed tunnel is live, and latches `handover_closing` only if the
/// control waiter has not timed out.
fn apply_prepare_quit_if_idle(state: &mut ViewState, ticket: &Ticket) {
    if live_managed_tunnel_count(state) > 0 {
        ticket.reject();
    } else if ticket.take() {
        state.handover_closing = true;
    }
}

/// How long a quit waits for the main thread before the menu exits by
/// itself: one whose main thread never takes it would keep its lock, so no
/// command could close or replace it.
const QUIT_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Hands a quit to the main thread through `post`, and runs `exit` when the
/// main thread doesn't take it within `wait`; it can't act on it later.
fn quit_or_exit(post: impl FnOnce(Ticket), wait: std::time::Duration, exit: impl FnOnce()) {
    if post_and_wait(post, wait).is_err() {
        exit();
    }
}

/// How long before its client stops waiting a reveal must be taken, so the
/// reply still reaches it.
const REPLY_MARGIN: std::time::Duration = std::time::Duration::from_millis(250);

/// How long a reveal waits for the main thread: as long as its client
/// waits, a second without a deadline, and never longer than a client
/// can, as the control thread answers no one else meanwhile.
fn reveal_wait(
    reply_by: Option<std::time::Duration>,
    now: Option<std::time::Duration>,
) -> std::time::Duration {
    reply_by
        .zip(now)
        .map_or(REVEAL_WAIT, |(reply_by, now)| {
            reply_by.saturating_sub(now).saturating_sub(REPLY_MARGIN)
        })
        .min(crate::control::IO_TIMEOUT)
}

/// Acknowledges a reveal request, and whether it may still show the menu:
/// one taken too late for its client to hear the reply, or that the menu's
/// own control thread stopped waiting for, was reported as unanswered, so it
/// never shows the menu later.
fn take_reveal(
    ticket: &Ticket,
    reply_by: Option<std::time::Duration>,
    now: Option<std::time::Duration>,
) -> bool {
    let in_time = reply_by
        .is_none_or(|reply_by| now.is_some_and(|now| now.saturating_add(REPLY_MARGIN) < reply_by));
    in_time && ticket.take()
}

/// The headline and hint of an empty list. A scan that couldn't read every
/// record never says that nothing runs; the warning below it says why.
fn empty_list_text(complete: bool) -> (&'static str, Option<&'static str>) {
    if complete {
        (
            "No sessions are running.",
            Some(
                "Run lpm dev or a server script such as lpm start in a project and it appears here. Closing this menu leaves every server running.",
            ),
        )
    } else {
        ("No session could be listed.", None)
    }
}

/// Keeps the menu's control socket reachable, and the message that quits
/// the menu once its LPM home was replaced. Nothing once the menu let go
/// of its control.
fn keep_reachable_off_main(
    control: &std::sync::Weak<crate::control::ServedControl>,
) -> Option<MainMessage> {
    let control = control.upgrade()?;
    match control.keep_reachable() {
        Ok(crate::control::Reachability::Orphaned) => Some(MainMessage::Orphaned),
        Ok(crate::control::Reachability::Rebound) => {
            tracing::debug!("bound the Sessions control socket again");
            None
        }
        Ok(crate::control::Reachability::Bound) => None,
        Err(error) => {
            tracing::debug!(%error, "could not bind the Sessions control socket again");
            None
        }
    }
}

/// Runs a worker's `body` on its channel, and when it panics closes the
/// channel before `report` runs, so once the menu hears the worker stopped,
/// no request it sends can reach it.
fn run_guarded<R>(
    receiver: mpsc::Receiver<R>,
    report: impl FnMut(),
    body: impl FnOnce(&mpsc::Receiver<R>),
) {
    let _reports_a_panic = OnPanic(report);
    // Declared after the guard, so it drops first.
    let receiver = receiver;
    body(&receiver);
}

fn spawn_worker(root: LpmRoot) -> mpsc::Sender<WorkerRequest> {
    let (sender, receiver) = mpsc::channel::<WorkerRequest>();
    let spawned = std::thread::Builder::new()
        .name("lpm-sessions-worker".to_string())
        .spawn(move || {
            // A refresh in progress would otherwise wait for an answer that
            // never comes; later requests then find the worker gone.
            let report = || {
                post(MainMessage::WorkerStopped);
            };
            run_guarded(receiver, report, |receiver| {
                let mut labels = LabelCache::default();
                let mut cron_labels = LabelCache::default();
                let mut favicons = FaviconCache::default();
                let mut cron_favicons = FaviconCache::default();
                let mut pending = std::collections::VecDeque::new();
                while let Some(request) = pending.pop_front().or_else(|| receiver.recv().ok()) {
                    match request {
                        WorkerRequest::Refresh => {
                            // Several refresh requests queued while one ran are one.
                            while let Ok(next) = receiver.try_recv() {
                                if !matches!(next, WorkerRequest::Refresh) {
                                    pending.push_back(next);
                                }
                            }
                            // Records of exited LPM processes go, so they can't
                            // pile up toward the scan's limit when only the menu
                            // looks; a replaced record is never removed.
                            let scanned =
                                crate::model::snapshot_and_prune_with_pids(&root, &mut labels);
                            let update_available =
                                cached_update_for_current_version(super::VERSION);
                            let loaded = scanned.map(|(snapshot, active_lpm_pids)| {
                                let current: HashSet<&std::path::Path> = snapshot
                                    .sessions
                                    .iter()
                                    .map(|session| session.project_dir.as_path())
                                    .chain(
                                        snapshot
                                            .inactive
                                            .iter()
                                            .map(|session| session.project_dir.as_path()),
                                    )
                                    .collect();
                                // Avoid evicting caches on a partial empty scan whose
                                // previous rows the UI may preserve.
                                if snapshot.discovery.complete()
                                    || !snapshot.sessions.is_empty()
                                    || !snapshot.inactive.is_empty()
                                {
                                    labels.retain(|project| current.contains(project));
                                    favicons.retain(|project| current.contains(project));
                                }
                                let mut icon_map = HashMap::new();
                                for project in &current {
                                    if let Some(bytes) = favicons.load(project) {
                                        icon_map.insert(project.to_path_buf(), bytes);
                                    }
                                }
                                SnapshotWithIcons {
                                    snapshot,
                                    active_lpm_pids,
                                    favicons: icon_map,
                                    update_available,
                                }
                            });
                            post(MainMessage::Snapshot(
                                loaded.map_err(|error| error.to_string()),
                            ));
                        }
                        WorkerRequest::CheckUpdate => {
                            let update = cached_update_for_current_version(super::VERSION);
                            post(MainMessage::UpdateChecked(update));
                        }
                        WorkerRequest::CheckAutostart { heal_plist } => {
                            if heal_plist {
                                let _ = super::autostart::heal_missing_executable(&root);
                            }
                            let enabled = super::autostart::is_enabled(&root);
                            post(MainMessage::AutostartStateLoaded(enabled));
                        }
                        WorkerRequest::RefreshCrons => {
                            while let Ok(next) = receiver.try_recv() {
                                if !matches!(next, WorkerRequest::RefreshCrons) {
                                    pending.push_back(next);
                                }
                            }
                            let loaded =
                                load_crons_with_icons(&root, &mut cron_labels, &mut cron_favicons);
                            post(MainMessage::CronsLoaded(loaded));
                        }
                        WorkerRequest::OpenCronLog {
                            job_id,
                            name,
                            log_file,
                            fallback_message,
                            request_id,
                        } => {
                            let result = load_cron_log_view_content(
                                &root,
                                &job_id,
                                log_file.as_deref(),
                                fallback_message.as_deref(),
                            )
                            .map(|(content, verified_log_file)| CronLogViewState {
                                job_id: job_id.clone(),
                                name: name.clone(),
                                content,
                                log_file: verified_log_file,
                                scroll_to_bottom: true,
                            });
                            post(MainMessage::CronLogLoaded { request_id, result });
                        }
                        WorkerRequest::Resolve {
                            id,
                            generation,
                            then,
                        } => {
                            let began = continuous_clock();
                            let started = std::time::Instant::now();
                            let resolved = crate::open::resolve_exact(&root, &id, generation);
                            post(MainMessage::Resolved(
                                resolved,
                                then,
                                CheckedAt {
                                    began,
                                    ran: started.elapsed(),
                                },
                            ));
                        }
                        WorkerRequest::ResolvePhone {
                            mut id,
                            mut generation,
                            mut title,
                            mut request_id,
                            mut is_refresh,
                        } => {
                            // Coalesce queued phone-resolve requests across both `pending`
                            // and `receiver` so only the latest request executes.
                            let mut kept = std::collections::VecDeque::with_capacity(pending.len());
                            while let Some(queued) = pending.pop_front() {
                                match queued {
                                    WorkerRequest::ResolvePhone {
                                        id: next_id,
                                        generation: next_gen,
                                        title: next_title,
                                        request_id: next_req,
                                        is_refresh: next_refresh,
                                    } => {
                                        id = next_id;
                                        generation = next_gen;
                                        title = next_title;
                                        request_id = next_req;
                                        is_refresh = next_refresh;
                                    }
                                    other => kept.push_back(other),
                                }
                            }
                            pending = kept;
                            while let Ok(next) = receiver.try_recv() {
                                match next {
                                    WorkerRequest::ResolvePhone {
                                        id: next_id,
                                        generation: next_gen,
                                        title: next_title,
                                        request_id: next_req,
                                        is_refresh: next_refresh,
                                    } => {
                                        id = next_id;
                                        generation = next_gen;
                                        title = next_title;
                                        request_id = next_req;
                                        is_refresh = next_refresh;
                                    }
                                    other => pending.push_back(other),
                                }
                            }
                            let began = continuous_clock();
                            let started = std::time::Instant::now();
                            let resolved = resolve_phone_plan(&root, &id, generation, Some(title));
                            post(MainMessage::PhoneResolved(
                                resolved,
                                CheckedAt {
                                    began,
                                    ran: started.elapsed(),
                                },
                                request_id,
                                is_refresh,
                            ));
                        }
                        WorkerRequest::KeepReachable(control) => {
                            if let Some(message) = keep_reachable_off_main(&control) {
                                post(message);
                            }
                        }
                        WorkerRequest::RevealFolder(path) => {
                            let checked = if path.is_dir() {
                                Ok(path)
                            } else {
                                Err("The checkout folder no longer exists.".to_string())
                            };
                            post(MainMessage::FolderChecked(checked));
                        }
                        WorkerRequest::RevealCronLog { job_id, log_file } => {
                            let checked = verify_cron_log_for_reveal(&root, &job_id, &log_file);
                            post(MainMessage::FolderChecked(checked));
                        }
                        WorkerRequest::OpenSessionLog {
                            title,
                            log_file,
                            request_id,
                        } => {
                            let result = crate::relaunch::read_session_log_content(
                                &root, &log_file,
                            )
                            .map(|(content, _)| SessionLogViewState {
                                title: title.clone(),
                                content,
                                log_file: log_file.clone(),
                                scroll_to_bottom: true,
                            });
                            post(MainMessage::SessionLogLoaded { request_id, result });
                        }
                        WorkerRequest::RevealSessionLog { log_file } => {
                            let checked =
                                crate::relaunch::verify_session_log_for_reveal(&root, &log_file);
                            post(MainMessage::FolderChecked(checked));
                        }
                    }
                }
            });
        });
    if spawned.is_err() {
        tracing::error!("could not start the Sessions worker thread");
    }
    sender
}

fn load_crons_with_icons(
    root: &LpmRoot,
    labels: &mut LabelCache,
    favicons: &mut FaviconCache,
) -> Result<CronsWithIcons, String> {
    let snapshot = load_crons_snapshot(root, labels, now_utc_secs())?;
    let current: HashSet<&std::path::Path> = snapshot
        .jobs
        .iter()
        .filter_map(|job| job.project_dir.as_deref())
        .collect();
    labels.retain(|project| current.contains(project));
    favicons.retain(|project| current.contains(project));
    let mut icon_map = HashMap::new();
    for project in &current {
        if let Some(bytes) = favicons.load(project) {
            icon_map.insert(project.to_path_buf(), bytes);
        }
    }
    let update_available = cached_update_for_current_version(super::VERSION);
    Ok(CronsWithIcons {
        snapshot,
        favicons: icon_map,
        update_available,
    })
}

impl Controller {
    fn new(
        mtm: MainThreadMarker,
        worker: mpsc::Sender<WorkerRequest>,
        tunnel_root: LpmRoot,
        active_tunnels_counter: std::sync::Arc<std::sync::atomic::AtomicU32>,
        ready: ReadySignal,
    ) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(Ivars {
            root: tunnel_root.clone(),
            worker,
            tunnels: RefCell::new(ManagedTunnelSupervisor::new(tunnel_root)),
            active_tunnels_counter,
            control: RefCell::new(None),
            ready: RefCell::new(ready),
            ui: RefCell::new(None),
            state: RefCell::new(ViewState::default()),
        });
        // SAFETY: NSObject's designated initializer.
        unsafe { msg_send![super(this), init] }
    }

    fn sync_active_tunnel_count(&self) {
        let count = {
            let state = self.ivars().state.borrow();
            u32::try_from(live_managed_tunnel_count(&state)).unwrap_or(u32::MAX)
        };
        self.ivars()
            .active_tunnels_counter
            .store(count, std::sync::atomic::Ordering::Relaxed);
    }

    fn install_status_item(&self) {
        let mtm = self.mtm();
        let status_item =
            NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength);
        let Some(button) = status_item.button(mtm) else {
            self.ivars()
                .ready
                .borrow_mut()
                .failed("macOS gave the menu bar item no button");
            NSApplication::sharedApplication(mtm).terminate(None);
            return;
        };
        match menu_icon().or_else(|| icon_image("monitor", 16.0, "LPM Sessions")) {
            Some(image) => {
                image.setTemplate(true);
                button.setImage(Some(&image));
            }
            None => button.setTitle(&NSString::from_str("LPM")),
        }
        button.setToolTip(Some(&NSString::from_str("LPM CLI")));
        button.setAccessibilityLabel(Some(&NSString::from_str("LPM CLI")));
        // SAFETY: the controller implements the selector and outlives the item.
        unsafe {
            button.setTarget(Some(self));
            button.setAction(Some(sel!(togglePopover:)));
        }
        let update_dot = status_bar_update_dot(mtm, &button);
        let has_update = self.ivars().state.borrow().update_available.is_some();
        update_dot.setHidden(!has_update);

        let popover = NSPopover::new(mtm);
        popover.setBehavior(NSPopoverBehavior::Transient);
        popover.setAnimates(true);
        popover.setDelegate(Some(ProtocolObject::from_ref(self)));
        let view_controller = NSViewController::new(mtm);
        // Set once: a view controller's view replaced while the popover is
        // on screen makes it vanish and come back at the new size.
        let container = NSView::new(mtm);
        view_controller.setView(&container);
        popover.setContentViewController(Some(&view_controller));
        *self.ivars().ui.borrow_mut() = Some(Ui {
            status_item,
            update_dot: RefCell::new(Some(update_dot)),
            popover,
            view_controller,
            container,
            summary: RefCell::new(None),
            refresh_button: RefCell::new(None),
            scroll: RefCell::new(None),
            live_tunnels: RefCell::new(HashMap::new()),
        });
        self.ivars().ready.borrow_mut().ready();
        if std::mem::take(&mut self.ivars().state.borrow_mut().reveal_pending) {
            self.show_popover();
        }
    }

    fn update_status_dot(&self) {
        let ui = self.ivars().ui.borrow();
        let Some(ui) = ui.as_ref() else {
            return;
        };
        let has_update = self.ivars().state.borrow().update_available.is_some();
        if let Some(dot) = ui.update_dot.borrow().as_ref() {
            dot.setHidden(!has_update);
        }
    }

    fn refresh_active_tab(&self, manual: bool) {
        let tab = self.ivars().state.borrow().active_tab;
        match tab {
            ActiveTab::Sessions => self.request_refresh(),
            ActiveTab::Crons => self.request_refresh_crons(manual),
            ActiveTab::Profile => {
                let _ = self
                    .ivars()
                    .worker
                    .send(WorkerRequest::CheckAutostart { heal_plist: false });
                self.request_refresh_profile(manual);
                let _ = self.ivars().worker.send(WorkerRequest::CheckUpdate);
            }
        }
    }

    fn request_refresh_profile(&self, force: bool) {
        let (plan, needs_loading_render, is_loading) = {
            let mut state = self.ivars().state.borrow_mut();
            let plan = state.begin_profile_refresh(force, profile_now_utc_secs());
            let needs_loading_render =
                state.active_tab == ActiveTab::Profile && state.profile.is_none();
            let is_loading = state.profile_loading;
            (plan, needs_loading_render, is_loading)
        };
        match plan {
            ProfileRefreshPlan::Skip => {
                if self.popover_shown() && (force || (needs_loading_render && is_loading)) {
                    if needs_loading_render {
                        self.render();
                    } else {
                        self.update_summary();
                    }
                }
            }
            ProfileRefreshPlan::Spawn {
                request_id,
                force,
                fresh_in_memory,
            } => {
                if self.popover_shown() {
                    if needs_loading_render && is_loading {
                        self.render();
                    } else {
                        self.update_summary();
                    }
                }
                self.spawn_profile_fetch(request_id, force, fresh_in_memory);
            }
        }
    }

    fn spawn_profile_fetch(
        &self,
        request_id: u64,
        force: bool,
        fresh_in_memory: Option<FreshInMemoryProfile>,
    ) {
        struct ProfileFetchPanicGuard {
            request_id: u64,
            posted: bool,
        }
        impl Drop for ProfileFetchPanicGuard {
            fn drop(&mut self) {
                if !self.posted {
                    post(MainMessage::ProfileLoaded {
                        request_id: self.request_id,
                        result: Err("Profile refresh stopped unexpectedly.".to_string()),
                        disk_cached: false,
                    });
                }
            }
        }

        let root = self.ivars().root.clone();
        let spawned = std::thread::Builder::new()
            .name("lpm-sessions-profile-fetch".to_string())
            .spawn(move || {
                let mut guard = ProfileFetchPanicGuard {
                    request_id,
                    posted: false,
                };
                if !force {
                    let current_gen = crate::cache_check::generation(&root);
                    if let Some(mem) = fresh_in_memory {
                        let gen_changed = !mem.generation.is_empty()
                            && current_gen.as_deref() != Some(mem.generation.as_str());
                        if gen_changed {
                            post(MainMessage::ProfileAccountInvalidated { request_id });
                        } else if let Some(cached) = read_cached_profile(&root) {
                            if cached.is_fresh_at(profile_now_utc_secs()) {
                                guard.posted = true;
                                if cached.observed_at_utc <= mem.observed_at_utc {
                                    post(MainMessage::ProfileValidationUnchanged { request_id });
                                } else {
                                    post(MainMessage::ProfileLoaded {
                                        request_id,
                                        result: Ok(cached),
                                        disk_cached: true,
                                    });
                                }
                                return;
                            }
                        } else if !mem.had_disk_cache {
                            // Uncacheable snapshot (e.g. offline) with unchanged
                            // generation stays within its 60s TTL without re-spawning.
                            guard.posted = true;
                            post(MainMessage::ProfileValidationUnchanged { request_id });
                            return;
                        }
                    } else if let Some(cached) = read_cached_profile(&root) {
                        if cached.is_fresh_at(profile_now_utc_secs()) {
                            guard.posted = true;
                            post(MainMessage::ProfileLoaded {
                                request_id,
                                result: Ok(cached),
                                disk_cached: true,
                            });
                            return;
                        }
                        post(MainMessage::ProfileCacheHint {
                            request_id,
                            snapshot: cached,
                        });
                    }
                    post(MainMessage::ProfileSubprocessStarted { request_id });
                }
                let result = fetch_profile_snapshot(&root, false);
                let disk_cached = result.is_ok() && read_cached_profile(&root).is_some();
                guard.posted = true;
                post(MainMessage::ProfileLoaded {
                    request_id,
                    result,
                    disk_cached,
                });
            });
        if spawned.is_err() {
            let mut state = self.ivars().state.borrow_mut();
            state.profile_in_flight_request_id = None;
            state.profile_in_flight_forced = false;
            state.profile_pending_force = false;
            if state.profile_request_id == request_id {
                state.profile_loading = false;
                state.profile_error =
                    Some("Could not start background thread to load profile.".to_string());
            }
            drop(state);
            if self.popover_shown() {
                self.render();
            }
        }
    }

    fn request_refresh_crons(&self, show_loading: bool) {
        let (should_start, visible_loading) = {
            let mut state = self.ivars().state.borrow_mut();
            let visible = show_loading || state.crons.is_none();
            if visible {
                state.crons_show_loading = true;
            }
            if state.crons_loading {
                state.crons_stale = true;
                (false, visible)
            } else {
                state.crons_loading = true;
                state.crons_stale = false;
                (true, visible)
            }
        };
        if should_start
            && self
                .ivars()
                .worker
                .send(WorkerRequest::RefreshCrons)
                .is_err()
        {
            let mut state = self.ivars().state.borrow_mut();
            state.crons_loading = false;
            state.crons_show_loading = false;
            state.crons_error = Some("The background scan stopped.".to_string());
            drop(state);
            self.render();
            return;
        }
        if visible_loading {
            self.update_summary();
        }
    }

    fn crons_changed(&self) {
        let refresh_now = {
            let mut state = self.ivars().state.borrow_mut();
            state.crons_stale = true;
            state.phase == PopoverPhase::Shown && state.active_tab == ActiveTab::Crons
        };
        if refresh_now {
            self.request_refresh_crons(false);
        }
    }

    fn popover_shown(&self) -> bool {
        self.ivars().state.borrow().phase == PopoverPhase::Shown
    }

    fn show_popover(&self) {
        let mtm = self.mtm();
        {
            let mut state = self.ivars().state.borrow_mut();
            state.notice = state.pending_closed_notice.take();
            state.starting_notice = None;
        }
        self.rebuild();
        let ui = self.ivars().ui.borrow();
        let Some(ui) = ui.as_ref() else {
            return;
        };
        let Some(button) = ui.status_item.button(mtm) else {
            return;
        };
        let app = NSApplication::sharedApplication(mtm);
        // SAFETY: respondsToSelector: is defined on every NSObject.
        let can_activate: bool = unsafe { msg_send![&*app, respondsToSelector: sel!(activate)] };
        if can_activate {
            app.activate();
        }
        if !app.isActive() {
            // A reveal from the terminal comes with no click, and from macOS
            // 14 activate() only asks; the popover still needs the keyboard.
            #[allow(
                deprecated,
                reason = "the cooperative activate() can't take focus here"
            )]
            app.activateIgnoringOtherApps(true);
        }
        ui.popover.showRelativeToRect_ofView_preferredEdge(
            button.bounds(),
            &button,
            NSRectEdge::MinY,
        );
        if let Some(window) = ui.view_controller.view().window() {
            window.makeKeyWindow();
        }
    }

    fn close_popover(&self) {
        if let Some(ui) = self.ivars().ui.borrow().as_ref() {
            ui.popover.close();
        }
    }

    fn request_refresh(&self) {
        let start = self.ivars().state.borrow_mut().refresh.request();
        if start {
            self.start_scan();
        }
        self.update_summary();
    }

    fn start_scan(&self) {
        if self.ivars().worker.send(WorkerRequest::Refresh).is_err() {
            self.ivars()
                .state
                .borrow_mut()
                .refresh
                .finished(Err("The background scan stopped.".to_string()));
            self.render();
        }
    }

    fn records_changed(&self) {
        self.keep_reachable();
        let has_live_tunnel = {
            let mut state = self.ivars().state.borrow_mut();
            state.refresh.changed();
            state.managed_tunnels.values().any(|(_, m)| m.is_live())
        };
        // Keep scanning even while the popover is closed if a managed tunnel is
        // live, so stopping or restarting `lpm dev` terminates its tunnel promptly.
        if self.popover_shown() || has_live_tunnel {
            self.request_refresh();
        }
    }

    /// Has the worker bind the control socket again if its file went away,
    /// so commands can still reach this menu, and quit the menu once its
    /// LPM home was replaced, which a menu started since may own.
    fn keep_reachable(&self) {
        let control = self
            .ivars()
            .control
            .borrow()
            .as_ref()
            .map(std::sync::Arc::downgrade);
        if let Some(control) = control {
            let _ = self
                .ivars()
                .worker
                .send(WorkerRequest::KeepReachable(control));
        }
    }

    /// Refreshes the contextual summary and Refresh button title without rebuilding the rows.
    fn update_summary(&self) {
        let ui = self.ivars().ui.borrow();
        let Some(ui) = ui.as_ref() else {
            return;
        };
        let state = self.ivars().state.borrow();
        if let Some(summary) = ui.summary.borrow().as_ref() {
            summary.setStringValue(&NSString::from_str(&tab_summary_text(&state)));
        }
        if let Some(button) = ui.refresh_button.borrow().as_ref() {
            button.setTitle(&NSString::from_str(tab_refresh_title(&state)));
        }
    }

    fn update_live_tunnel_metrics(
        &self,
        session_id: &DevSessionId,
        requests: u64,
        server_errors: u64,
        open_websockets: u64,
    ) {
        let ui = self.ivars().ui.borrow();
        let Some(ui) = ui.as_ref() else {
            return;
        };
        let widgets = ui.live_tunnels.borrow();
        let Some(entry) = widgets.get(session_id) else {
            return;
        };
        let req_text = format_request_count(requests);
        entry
            .requests
            .setStringValue(&NSString::from_str(&req_text));
        if server_errors > 0 {
            let err_text = format_error_count(server_errors);
            if let Some(button) = entry.error_button.as_ref() {
                button.setTitle(&NSString::from_str(&err_text));
            } else if let Some(field) = entry.error_label.as_ref() {
                field.setStringValue(&NSString::from_str(&err_text));
            }
        }
        if open_websockets > 0
            && let Some(ws_field) = entry.websockets.as_ref()
        {
            ws_field.setStringValue(&NSString::from_str(&format_ws_count(open_websockets)));
        }
    }

    fn receive(&self, message: MainMessage) {
        match message {
            MainMessage::Snapshot(result) => {
                let (finished, favicons_changed, update_changed, phone_invalidated, phone_refresh) = {
                    let mut state = self.ivars().state.borrow_mut();
                    let (snapshot_result, new_lpm_pids, new_favicons, new_update) = match result {
                        Ok(loaded) => (
                            Ok(loaded.snapshot),
                            Some(loaded.active_lpm_pids),
                            Some(loaded.favicons),
                            Some(loaded.update_available),
                        ),
                        Err(error) => (Err(error), None, None, None),
                    };
                    let mut update_changed = false;
                    if let Some(new_update) = new_update {
                        update_changed = apply_update_candidate(&mut state, new_update);
                    }
                    let finished = state.refresh.finished(
                        snapshot_result
                            .map_err(|error| lpm_common::sanitize_server_text(&error, 200)),
                    );
                    let mut favicons_changed = false;
                    if finished.accepted_snapshot
                        && let Some(favicons) = new_favicons
                        && state.favicons != favicons
                    {
                        state.favicons = favicons;
                        prune_favicon_image_cache(&state.favicons, &state.cron_favicons);
                        favicons_changed = true;
                    }
                    let mut phone_invalidated = false;
                    let mut tunnels_pruned = false;
                    let mut phone_refresh = None;
                    if state.refresh.error.is_some() && state.phone.is_some() {
                        state.close_phone(false);
                        state.notice = Some(
                            "Couldn't refresh sessions, so the phone QR view was closed."
                                .to_string(),
                        );
                        phone_invalidated = true;
                    } else if state.refresh.snapshot.is_some() {
                        if let Some(pids) = new_lpm_pids.as_ref()
                            && state.mark_active_relaunch_pids(pids)
                        {
                            tunnels_pruned = true;
                        }
                        let popover_shown = state.phase == PopoverPhase::Shown;
                        let ViewState {
                            refresh,
                            expanded,
                            relaunching_sessions,
                            active_relaunch_attempts,
                            stopping_sessions,
                            managed_tunnels,
                            stopping_tunnels,
                            expanded_tunnel_cards,
                            tunnel_prompt_for,
                            notice,
                            pending_closed_notice,
                            ..
                        } = &mut *state;
                        if let Some(snapshot) = refresh.snapshot.as_ref() {
                            if !relaunching_sessions.is_empty() {
                                let before = relaunching_sessions.len();
                                relaunching_sessions.retain(|(dir, is_script, script), pending| {
                                    let own_child_active = active_relaunch_attempts
                                        .get(&pending.attempt_id)
                                        .is_some_and(|a| a.ever_became_active);
                                    if own_child_active {
                                        return false;
                                    }
                                    let active_now = snapshot.sessions.iter().any(|s| {
                                        s.project_dir == *dir
                                            && if *is_script {
                                                s.is_passive_script && s.script == *script
                                            } else {
                                                !s.is_passive_script
                                            }
                                    });
                                    !active_now
                                        && pending.started_at.elapsed() < RELAUNCH_SAFETY_TIMEOUT
                                });
                                if relaunching_sessions.len() != before {
                                    tunnels_pruned = true;
                                }
                            }
                            if !stopping_sessions.is_empty() {
                                let before = stopping_sessions.len();
                                stopping_sessions.retain(|(pid, identity), pending| {
                                    let still_live = snapshot.sessions.iter().any(|s| {
                                        s.local_origin
                                            && s.lpm_pid == *pid
                                            && s.lpm_identity.as_ref() == Some(identity)
                                    });
                                    still_live && pending.started_at.elapsed() < STOP_SAFETY_TIMEOUT
                                });
                                if stopping_sessions.len() != before {
                                    tunnels_pruned = true;
                                }
                            }
                            if !expanded.is_empty() {
                                let current: HashSet<String> =
                                    snapshot.sessions.iter().map(session_key).collect();
                                expanded.retain(|key| current.contains(key));
                            }
                            if finished.accepted_snapshot {
                                let discovery_complete = snapshot.discovery.complete();
                                let mut dead_live: Vec<(DevSessionId, u64)> = Vec::new();
                                let mut stale_failed: Vec<DevSessionId> = Vec::new();
                                for (sid, (run_id, managed)) in managed_tunnels.iter() {
                                    let matching = snapshot
                                        .sessions
                                        .iter()
                                        .find(|s| s.id.as_ref() == Some(sid));
                                    let ended = match matching {
                                        Some(session) => {
                                            session.generation != Some(managed.generation)
                                        }
                                        None => discovery_complete,
                                    };
                                    if ended {
                                        if managed.is_live() {
                                            dead_live.push((sid.clone(), *run_id));
                                        } else {
                                            stale_failed.push(sid.clone());
                                        }
                                    }
                                }
                                if !dead_live.is_empty() {
                                    let mut supervisor = self.ivars().tunnels.borrow_mut();
                                    for (sid, run_id) in dead_live {
                                        supervisor.stop(&sid);
                                        if run_id != 0 {
                                            stopping_tunnels.insert((sid.clone(), run_id));
                                        }
                                        managed_tunnels.remove(&sid);
                                        expanded_tunnel_cards.remove(&sid);
                                    }
                                    let msg = "A dev session ended, so its tunnel was stopped."
                                        .to_string();
                                    if popover_shown {
                                        *notice = Some(msg);
                                    } else {
                                        *pending_closed_notice = Some(msg);
                                    }
                                    tunnels_pruned = true;
                                }
                                if !stale_failed.is_empty() {
                                    for sid in stale_failed {
                                        managed_tunnels.remove(&sid);
                                        expanded_tunnel_cards.remove(&sid);
                                    }
                                    tunnels_pruned = true;
                                }
                                if let Some((prompt_id, prompt_gen)) = tunnel_prompt_for.as_ref() {
                                    let still_valid = match snapshot
                                        .sessions
                                        .iter()
                                        .find(|s| s.id.as_ref() == Some(prompt_id))
                                    {
                                        Some(session) => session.generation == Some(*prompt_gen),
                                        None => !discovery_complete,
                                    };
                                    if !still_valid {
                                        *tunnel_prompt_for = None;
                                        tunnels_pruned = true;
                                    }
                                }
                            }
                        }
                        let phone_check =
                            match (state.phone.as_ref(), state.refresh.snapshot.as_ref()) {
                                (Some(active), Some(snapshot)) => {
                                    if active.still_matches(snapshot) {
                                        Some(Ok((
                                            active.plan.session_id.clone(),
                                            active.plan.generation,
                                            active.plan.title.clone(),
                                        )))
                                    } else {
                                        Some(Err(()))
                                    }
                                }
                                _ => None,
                            };
                        match phone_check {
                            Some(Err(())) => {
                                state.close_phone(false);
                                state.notice = Some(
                                    "The session changed, so the phone QR view was closed."
                                        .to_string(),
                                );
                                phone_invalidated = true;
                            }
                            Some(Ok((session_id, generation, title))) => {
                                state.phone_request_id = state.phone_request_id.wrapping_add(1);
                                phone_refresh =
                                    Some((session_id, generation, title, state.phone_request_id));
                            }
                            None => {}
                        }
                    }
                    (
                        finished,
                        favicons_changed || tunnels_pruned,
                        update_changed,
                        phone_invalidated,
                        phone_refresh,
                    )
                };
                if update_changed {
                    self.update_status_dot();
                }
                if let Some((id, generation, title, request_id)) = phone_refresh
                    && self.popover_shown()
                {
                    let _ = self.ivars().worker.send(WorkerRequest::ResolvePhone {
                        id,
                        generation,
                        title,
                        request_id,
                        is_refresh: true,
                    });
                }
                // A closed popover is built when it next opens.
                if self.popover_shown() {
                    let (expanded, showing_phone, showing_session_log, is_sessions_tab) = {
                        let state = self.ivars().state.borrow();
                        (
                            !state.expanded.is_empty(),
                            state.phone.is_some(),
                            state.session_log.is_some(),
                            state.active_tab == ActiveTab::Sessions,
                        )
                    };
                    if update_changed
                        || (is_sessions_tab
                            && (phone_invalidated
                                || (!showing_phone
                                    && !showing_session_log
                                    && (favicons_changed
                                        || rebuilds_after_scan(finished, expanded)))))
                    {
                        self.render();
                    } else if is_sessions_tab {
                        self.update_summary();
                    }
                }
                if finished.rescan {
                    self.start_scan();
                }
                self.sync_active_tunnel_count();
            }
            MainMessage::WorkerStopped => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    state
                        .refresh
                        .finished(Err("The background scan stopped.".to_string()));
                    state.crons_loading = false;
                    state.crons_show_loading = false;
                    state.crons_error = Some("The background scan stopped.".to_string());
                    state.cron_busy_ids.clear();
                }
                if self.popover_shown() {
                    self.render();
                }
            }
            MainMessage::UpdateChecked(update) => {
                let changed = {
                    let mut state = self.ivars().state.borrow_mut();
                    apply_update_candidate(&mut state, update)
                };
                if changed {
                    self.update_status_dot();
                    if self.popover_shown() {
                        self.render();
                    }
                }
            }
            MainMessage::SelfUpdateFinished(outcome, updated_cache) => {
                let mut should_relaunch_menu = false;
                {
                    let mut state = self.ivars().state.borrow_mut();
                    state.updating = false;
                    let msg = match outcome {
                        SelfUpdateOutcome::Updated { latest, message } => {
                            let installed = latest.or_else(|| {
                                state.update_available.as_ref().map(|u| u.latest.clone())
                            });
                            if let Some(ver) = installed {
                                state.installed_update_version = Some(ver);
                            }
                            apply_update_candidate(&mut state, updated_cache);
                            if live_managed_tunnel_count(&state) == 0 {
                                should_relaunch_menu = true;
                            }
                            message
                        }
                        SelfUpdateOutcome::UpToDate { current, message } => {
                            let upgraded_elsewhere = current
                                .as_deref()
                                .is_some_and(|ver| is_version_newer(ver, super::VERSION));
                            if let Some(ver) = current.filter(|_| upgraded_elsewhere) {
                                state.installed_update_version = Some(ver);
                            }
                            apply_update_candidate(&mut state, updated_cache);
                            if upgraded_elsewhere {
                                format!("{message} Reopen the menu to use the new version.")
                            } else {
                                message
                            }
                        }
                        SelfUpdateOutcome::ManualCommand { command, message } => {
                            let copied = copy_text(&command);
                            apply_update_candidate(&mut state, updated_cache);
                            if copied {
                                format!("{message} (command copied)")
                            } else {
                                message
                            }
                        }
                        SelfUpdateOutcome::Failed(err) => {
                            apply_update_candidate(&mut state, updated_cache);
                            err
                        }
                    };
                    if state.phase == PopoverPhase::Shown {
                        state.notice = Some(msg);
                    } else {
                        state.pending_closed_notice = Some(msg);
                    }
                }
                self.update_status_dot();
                if should_relaunch_menu {
                    spawn_detached_menu_handover(&self.ivars().root);
                }
                if self.popover_shown() {
                    self.render();
                }
            }
            MainMessage::CronsLoaded(result) => {
                let (update_changed, should_render, rescan) = {
                    let mut state = self.ivars().state.borrow_mut();
                    state.crons_loading = false;
                    state.crons_show_loading = false;
                    let mut update_changed = false;
                    let mut changed = false;
                    match result {
                        Ok(loaded) => {
                            update_changed =
                                apply_update_candidate(&mut state, loaded.update_available);
                            if state.crons_error.take().is_some() {
                                changed = true;
                            }
                            let recent_expanded = state.recent_crons_expanded;
                            let content_changed = state.crons.as_ref().is_none_or(|prev| {
                                !prev.same_visible_content_with_recent(
                                    &loaded.snapshot,
                                    recent_expanded,
                                )
                            });
                            state.crons = Some(loaded.snapshot);
                            if content_changed {
                                changed = true;
                            }
                            if state.cron_favicons != loaded.favicons {
                                state.cron_favicons = loaded.favicons;
                                prune_favicon_image_cache(&state.favicons, &state.cron_favicons);
                                changed = true;
                            }
                        }
                        Err(error) => {
                            let clean = lpm_common::sanitize_server_text(&error, 200);
                            if state.crons_error.as_deref() != Some(clean.as_str()) {
                                state.crons_error = Some(clean);
                                changed = true;
                            }
                        }
                    }
                    // Preserve `crons_stale` when the popover is closed or showing
                    // another tab so returning to Crons still picks up changes.
                    let can_rescan_now =
                        state.phase == PopoverPhase::Shown && state.active_tab == ActiveTab::Crons;
                    let rescan = if can_rescan_now {
                        std::mem::take(&mut state.crons_stale)
                    } else {
                        false
                    };
                    let should_render = update_changed
                        || (state.active_tab == ActiveTab::Crons
                            && state.cron_log.is_none()
                            && changed);
                    (update_changed, should_render, rescan)
                };
                if update_changed {
                    self.update_status_dot();
                }
                if self.popover_shown() {
                    if should_render {
                        self.render();
                    } else {
                        self.update_summary();
                    }
                }
                if rescan {
                    self.request_refresh_crons(false);
                }
            }
            MainMessage::CronActionFinished { job_id, result } => {
                let should_refresh = {
                    let mut state = self.ivars().state.borrow_mut();
                    state.cron_busy_ids.remove(&job_id);
                    if let Err(error) = result {
                        let msg = lpm_common::sanitize_server_text(&error, 200);
                        if state.phase == PopoverPhase::Shown {
                            state.notice = Some(msg);
                        } else {
                            state.pending_closed_notice = Some(msg);
                        }
                    }
                    state.crons_stale = true;
                    state.phase == PopoverPhase::Shown && state.active_tab == ActiveTab::Crons
                };
                if self.popover_shown() {
                    self.render();
                }
                if should_refresh {
                    self.request_refresh_crons(false);
                }
            }
            MainMessage::CronLogLoaded { request_id, result } => {
                if !self.popover_shown() {
                    return;
                }
                let mut opened_log = false;
                let mut state = self.ivars().state.borrow_mut();
                if state.cron_log_request_id != request_id || state.active_tab != ActiveTab::Crons {
                    return;
                }
                match result {
                    Ok(view) => {
                        state.notice = None;
                        state.cron_log = Some(view);
                        opened_log = true;
                    }
                    Err(error) => {
                        state.saved_scroll_origin = None;
                        state.notice = Some(lpm_common::sanitize_server_text(&error, 200));
                    }
                }
                drop(state);
                if opened_log && let Some(ui) = self.ivars().ui.borrow().as_ref() {
                    *ui.scroll.borrow_mut() = None;
                }
                self.render();
            }
            MainMessage::ProfileAccountInvalidated { request_id } => {
                let should_render = self
                    .ivars()
                    .state
                    .borrow_mut()
                    .apply_profile_account_invalidated(request_id);
                if should_render && self.popover_shown() {
                    self.render();
                }
            }
            MainMessage::ProfileCacheHint {
                request_id,
                snapshot,
            } => {
                let should_render = self
                    .ivars()
                    .state
                    .borrow_mut()
                    .apply_profile_cache_hint(request_id, snapshot);
                if should_render && self.popover_shown() {
                    self.render();
                }
            }
            MainMessage::ProfileSubprocessStarted { request_id } => {
                let became_loading = {
                    let mut state = self.ivars().state.borrow_mut();
                    if state.profile_request_id == request_id && !state.profile_loading {
                        state.profile_loading = true;
                        true
                    } else {
                        false
                    }
                };
                if became_loading && self.popover_shown() {
                    self.update_summary();
                }
            }
            MainMessage::ProfileValidationUnchanged { request_id } => {
                let outcome = self
                    .ivars()
                    .state
                    .borrow_mut()
                    .apply_profile_validation_unchanged(request_id);
                if outcome.retry_force {
                    self.request_refresh_profile(true);
                }
                if self.popover_shown() {
                    self.update_summary();
                }
            }
            MainMessage::ProfileLoaded {
                request_id,
                result,
                disk_cached,
            } => {
                let outcome = self.ivars().state.borrow_mut().apply_profile_loaded(
                    request_id,
                    result,
                    disk_cached,
                );
                if outcome.retry_force {
                    self.request_refresh_profile(true);
                }
                if self.popover_shown() {
                    if outcome.should_render {
                        self.render();
                    } else {
                        self.update_summary();
                    }
                }
            }
            MainMessage::ConnectionVerified {
                connection_id,
                verify_epoch,
                result,
            } => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    if state.profile_verify_epoch != verify_epoch {
                        return;
                    }
                    state.verifying_connections.remove(&connection_id);
                    match result {
                        Ok(verified) => {
                            if let Some(profile) = state.profile.as_mut()
                                && let Some(conn) = profile
                                    .connections
                                    .iter_mut()
                                    .find(|c| c.id.eq_ignore_ascii_case(&connection_id))
                            {
                                conn.status = verified.status.clone();
                                conn.severity = verified.severity;
                            }
                            let msg = format!("{}: {}", verified.id, verified.status);
                            if state.phase == PopoverPhase::Shown {
                                state.notice = Some(msg);
                            } else {
                                state.pending_closed_notice = Some(msg);
                            }
                        }
                        Err(error) => {
                            let msg = lpm_common::sanitize_server_text(&error, 200);
                            if state.phase == PopoverPhase::Shown {
                                state.notice = Some(msg);
                            } else {
                                state.pending_closed_notice = Some(msg);
                            }
                        }
                    }
                }
                if self.popover_shown() {
                    self.render();
                }
            }
            MainMessage::StorePruned(result) => {
                let refresh_now = self.ivars().state.borrow_mut().apply_store_pruned(result);
                if refresh_now {
                    self.request_refresh_profile(true);
                }
                if self.popover_shown() {
                    self.render();
                }
            }
            MainMessage::LogoutFinished(outcome) => {
                let refresh_now = self
                    .ivars()
                    .state
                    .borrow_mut()
                    .apply_logout_finished(outcome);
                if refresh_now {
                    self.request_refresh_profile(true);
                }
                if self.popover_shown() {
                    self.render();
                }
            }
            MainMessage::Resolved(result, then, checked) => {
                let result = still_fresh(result, checked.age(continuous_clock()));
                let acted = match (&result, then) {
                    (Ok(url), UrlUse::Open) => open_url(url),
                    (Ok(url), UrlUse::Copy) => copy_text(url),
                    (Err(_), _) => false,
                };
                let (notice, rescan) = after_resolution(result, then, acted);
                let notice_changed = {
                    let mut state = self.ivars().state.borrow_mut();
                    let changed = state.notice != notice;
                    state.notice = notice;
                    changed
                };
                if rescan {
                    self.request_refresh();
                }
                if notice_changed && self.popover_shown() {
                    self.render();
                }
            }
            MainMessage::PhoneResolved(result, checked, request_id, is_refresh) => {
                if !self.popover_shown() {
                    return;
                }
                let current_request = self.ivars().state.borrow().phone_request_id;
                if request_id != current_request {
                    return;
                }
                let elapsed = checked.elapsed_since_start(continuous_clock());
                let fresh = if elapsed > RESOLUTION_FRESH_FOR && result.is_ok() {
                    Err(PhoneResolveError::Transient(
                        "The session was checked too long ago. Try again.".to_string(),
                    ))
                } else {
                    result
                };
                match fresh {
                    Ok(plan) => {
                        let unchanged = {
                            let mut state = self.ivars().state.borrow_mut();
                            if state.phone_request_id != request_id {
                                return;
                            }
                            if is_refresh
                                && state.phone.as_ref().is_some_and(|prev| prev.plan == plan)
                            {
                                true
                            } else {
                                let prev_url = state.phone.as_ref().and_then(|prev| {
                                    prev.selected_url.clone().or_else(|| {
                                        prev.plan
                                            .destinations
                                            .get(prev.selected)
                                            .map(|d| d.url.clone())
                                    })
                                });
                                let selected = prev_url
                                    .as_deref()
                                    .and_then(|url| {
                                        plan.destinations.iter().position(|dest| dest.url == url)
                                    })
                                    .unwrap_or(0);
                                state.notice = None;
                                state.phone = Some(PhoneViewState {
                                    plan,
                                    selected,
                                    selected_url: prev_url,
                                });
                                false
                            }
                        };
                        if !unchanged {
                            self.render();
                        }
                    }
                    Err(error) => {
                        // On a background refresh, keep an active QR view visible only on
                        // transient errors (stale clock / unreadable listener table);
                        // definitive session invalidation always closes the view immediately.
                        if is_refresh && matches!(error, PhoneResolveError::Transient(_)) {
                            return;
                        }
                        let mut state = self.ivars().state.borrow_mut();
                        if state.phone_request_id != request_id {
                            return;
                        }
                        state.close_phone(false);
                        state.notice = Some(lpm_common::sanitize_server_text(error.message(), 200));
                        drop(state);
                        self.request_refresh();
                        self.render();
                    }
                }
            }
            MainMessage::TunnelEvent(session_id, run_id, event) => {
                enum TunnelUiUpdate {
                    None,
                    Rebuild,
                    InPlaceMetrics {
                        requests: u64,
                        server_errors: u64,
                        open_websockets: u64,
                    },
                }
                let is_stats = matches!(event, SessionTunnelEvent::Stats { .. });
                let update = {
                    let mut state = self.ivars().state.borrow_mut();
                    let matches_run = state
                        .managed_tunnels
                        .get(&session_id)
                        .is_some_and(|(active_run, _)| *active_run == run_id);
                    if !matches_run {
                        let stop_key = (session_id.clone(), run_id);
                        if state.stopping_tunnels.contains(&stop_key) {
                            match event {
                                SessionTunnelEvent::Error { message, .. } => {
                                    state.stopping_tunnels.remove(&stop_key);
                                    let msg = format!(
                                        "Tunnel stopped with cleanup warning: {}",
                                        lpm_common::sanitize_server_text(&message, 180)
                                    );
                                    if state.phase == PopoverPhase::Shown {
                                        state.notice = Some(msg);
                                        TunnelUiUpdate::Rebuild
                                    } else {
                                        state.pending_closed_notice = Some(msg);
                                        TunnelUiUpdate::None
                                    }
                                }
                                SessionTunnelEvent::Stopped => {
                                    state.stopping_tunnels.remove(&stop_key);
                                    TunnelUiUpdate::None
                                }
                                _ => TunnelUiUpdate::None,
                            }
                        } else {
                            TunnelUiUpdate::None
                        }
                    } else {
                        let outcome = state.managed_tunnels.get_mut(&session_id).map_or(
                            crate::tunnel::ApplyOutcome {
                                changed: false,
                                structural: false,
                                remove: false,
                                stop_child: false,
                            },
                            |(_, managed)| managed.apply(event),
                        );
                        let phone_for_session = state
                            .phone
                            .as_ref()
                            .is_some_and(|p| p.plan.session_id == session_id);
                        if outcome.remove {
                            state.managed_tunnels.remove(&session_id);
                            state.expanded_tunnel_cards.remove(&session_id);
                            if phone_for_session {
                                state.phone_reveal_token = false;
                                QR_IMAGE_CACHE.with(|cache| *cache.borrow_mut() = None);
                            }
                            self.ivars()
                                .tunnels
                                .borrow_mut()
                                .forget_if_run(&session_id, run_id);
                        } else if outcome.stop_child {
                            self.ivars().tunnels.borrow_mut().stop(&session_id);
                            state.expanded_tunnel_cards.insert(session_id.clone());
                            if phone_for_session {
                                state.phone_reveal_token = false;
                                QR_IMAGE_CACHE.with(|cache| *cache.borrow_mut() = None);
                            }
                        } else if let Some((_, managed)) = state.managed_tunnels.get(&session_id) {
                            match &managed.phase {
                                ManagedTunnelPhase::Failed(_) => {
                                    self.ivars()
                                        .tunnels
                                        .borrow_mut()
                                        .forget_if_run(&session_id, run_id);
                                    state.expanded_tunnel_cards.insert(session_id.clone());
                                    if phone_for_session {
                                        state.phone_reveal_token = false;
                                        QR_IMAGE_CACHE.with(|cache| *cache.borrow_mut() = None);
                                    }
                                }
                                ManagedTunnelPhase::Reconnecting(_) if phone_for_session => {
                                    state.phone_reveal_token = false;
                                    QR_IMAGE_CACHE.with(|cache| *cache.borrow_mut() = None);
                                }
                                _ => {}
                            }
                        }

                        if !outcome.changed {
                            TunnelUiUpdate::None
                        } else if state.phone.is_some() {
                            // Never rebuild or re-encode an open phone QR view for
                            // stats events or for a different session's tunnel.
                            if is_stats || !phone_for_session {
                                TunnelUiUpdate::None
                            } else {
                                TunnelUiUpdate::Rebuild
                            }
                        } else if is_stats {
                            if !state.expanded_tunnel_cards.contains(&session_id) {
                                TunnelUiUpdate::None
                            } else if outcome.structural {
                                TunnelUiUpdate::Rebuild
                            } else if let Some((_, managed)) =
                                state.managed_tunnels.get(&session_id)
                            {
                                TunnelUiUpdate::InPlaceMetrics {
                                    requests: managed.requests,
                                    server_errors: managed.server_errors,
                                    open_websockets: managed.open_websockets,
                                }
                            } else {
                                TunnelUiUpdate::None
                            }
                        } else if outcome.structural {
                            TunnelUiUpdate::Rebuild
                        } else {
                            TunnelUiUpdate::None
                        }
                    }
                };
                if self.popover_shown() {
                    match update {
                        TunnelUiUpdate::None => {}
                        TunnelUiUpdate::Rebuild => self.render(),
                        TunnelUiUpdate::InPlaceMetrics {
                            requests,
                            server_errors,
                            open_websockets,
                        } => self.update_live_tunnel_metrics(
                            &session_id,
                            requests,
                            server_errors,
                            open_websockets,
                        ),
                    }
                }
                self.sync_active_tunnel_count();
            }
            MainMessage::AutostartStateLoaded(enabled) => {
                let changed = {
                    let mut state = self.ivars().state.borrow_mut();
                    if state.autostart_busy {
                        false
                    } else {
                        let changed = state.autostart_enabled != enabled;
                        state.autostart_enabled = enabled;
                        changed
                    }
                };
                if changed
                    && self.popover_shown()
                    && self.ivars().state.borrow().active_tab == ActiveTab::Profile
                {
                    self.render();
                }
            }
            MainMessage::AutostartToggled { enabled, result } => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    state.autostart_busy = false;
                    state.autostart_enabled = enabled;
                    if let Err(err) = result {
                        state.notice = Some(err);
                    }
                }
                if self.popover_shown() {
                    self.render();
                }
            }
            MainMessage::SessionRelaunchFinished {
                key,
                attempt_id,
                title,
                result,
            } => {
                let (should_render, should_refresh) = self
                    .ivars()
                    .state
                    .borrow_mut()
                    .apply_relaunch_finished(&key, attempt_id, &title, result);
                if should_render && self.popover_shown() {
                    self.render();
                }
                if should_refresh {
                    self.request_refresh();
                }
            }
            MainMessage::SessionRelaunchExited {
                key,
                attempt_id,
                title,
                exit_code,
                log_path,
            } => {
                let changed = self.ivars().state.borrow_mut().apply_relaunch_exited(
                    &key,
                    attempt_id,
                    &title,
                    exit_code,
                    log_path.as_deref(),
                );
                if changed && self.popover_shown() {
                    self.render();
                }
                self.request_refresh();
            }
            MainMessage::SessionRelaunchTimeout { key, attempt_id } => {
                let changed = self
                    .ivars()
                    .state
                    .borrow_mut()
                    .apply_relaunch_timeout(&key, attempt_id);
                if changed && self.popover_shown() {
                    self.render();
                }
            }
            MainMessage::SessionStopFinished {
                target,
                attempt_id,
                title,
                result,
            } => {
                let controller_key = (target.expected_pid, target.expected_identity.clone());
                let action = self
                    .ivars()
                    .state
                    .borrow_mut()
                    .apply_session_stop_finished(&target, attempt_id, &title, result);
                if !action.stop_managed_tunnel_ids.is_empty() {
                    let mut supervisor = self.ivars().tunnels.borrow_mut();
                    for sid in &action.stop_managed_tunnel_ids {
                        supervisor.stop(sid);
                    }
                    drop(supervisor);
                    self.sync_active_tunnel_count();
                }
                if action.should_render && self.popover_shown() {
                    self.render();
                }
                if action.should_refresh {
                    self.request_refresh();
                }
                if action.schedule_followup {
                    let _ = std::thread::Builder::new()
                        .name("lpm-sessions-stop-followup".to_string())
                        .spawn(move || {
                            std::thread::sleep(std::time::Duration::from_millis(1500));
                            post(MainMessage::SessionStopFollowUp {
                                controller_key,
                                attempt_id,
                            });
                        });
                }
            }
            MainMessage::SessionStopFollowUp {
                controller_key,
                attempt_id,
            } => {
                let (still_stopping, has_live_tunnel) = {
                    let state = self.ivars().state.borrow();
                    let stopping = state
                        .stopping_sessions
                        .get(&controller_key)
                        .is_some_and(|pending| pending.attempt_id == attempt_id);
                    let live_tunnel = state.managed_tunnels.values().any(|(_, m)| m.is_live());
                    (stopping, live_tunnel)
                };
                if still_stopping && (self.popover_shown() || has_live_tunnel) {
                    self.request_refresh();
                }
            }
            MainMessage::SessionStopTimeout {
                controller_key,
                attempt_id,
                still_running,
            } => {
                let changed = self.ivars().state.borrow_mut().apply_session_stop_timeout(
                    &controller_key,
                    attempt_id,
                    still_running,
                );
                if changed && self.popover_shown() {
                    self.render();
                    self.request_refresh();
                }
            }
            MainMessage::SessionLogLoaded { request_id, result } => {
                if !self.popover_shown() {
                    return;
                }
                let mut opened_log = false;
                let mut state = self.ivars().state.borrow_mut();
                if state.session_log_request_id != request_id
                    || state.active_tab != ActiveTab::Sessions
                {
                    return;
                }
                match result {
                    Ok(view) => {
                        state.notice = None;
                        state.session_log = Some(view);
                        opened_log = true;
                    }
                    Err(error) => {
                        if state.session_log.is_none() {
                            state.saved_scroll_origin = None;
                        }
                        state.notice = Some(lpm_common::sanitize_server_text(&error, 200));
                    }
                }
                drop(state);
                if opened_log && let Some(ui) = self.ivars().ui.borrow().as_ref() {
                    *ui.scroll.borrow_mut() = None;
                }
                self.render();
            }
            MainMessage::PrepareQuitIfIdle(ticket) => {
                let mut state = self.ivars().state.borrow_mut();
                apply_prepare_quit_if_idle(&mut state, &ticket);
            }
            MainMessage::FolderChecked(Ok(path)) => reveal_in_finder(&path),
            MainMessage::FolderChecked(Err(error)) => {
                self.ivars().state.borrow_mut().notice = Some(error);
                if self.popover_shown() {
                    self.render();
                }
            }
            MainMessage::Reveal(ticket, reply_by) => {
                if take_reveal(&ticket, reply_by, continuous_clock()) {
                    let phase = self.ivars().state.borrow().phase;
                    if self.ivars().ui.borrow().is_none() {
                        self.ivars().state.borrow_mut().reveal_pending = true;
                    } else if phase == PopoverPhase::Closing {
                        self.ivars().state.borrow_mut().show_when_closed = true;
                    } else if phase == PopoverPhase::Closed {
                        self.show_popover();
                    }
                }
            }
            MainMessage::Quit(ticket) => {
                if ticket.take() {
                    NSApplication::sharedApplication(self.mtm()).terminate(None);
                }
            }
            MainMessage::RecordsChanged => self.records_changed(),
            MainMessage::CronsChanged => self.crons_changed(),
            MainMessage::HomeChanged => {
                let _ = self.ivars().worker.send(WorkerRequest::CheckUpdate);
            }
            MainMessage::Orphaned => {
                NSApplication::sharedApplication(self.mtm()).terminate(None);
            }
        }
    }

    fn perform(&self, index: usize) {
        let action = {
            let state = self.ivars().state.borrow();
            match state.actions.get(index) {
                Some(RowAction::SelectTab(tab)) => RowAction::SelectTab(*tab),
                Some(RowAction::RunSelfUpdate) => RowAction::RunSelfUpdate,
                Some(RowAction::ToggleCron { job_id, enable }) => RowAction::ToggleCron {
                    job_id: job_id.clone(),
                    enable: *enable,
                },
                Some(RowAction::RunCronNow { job_id }) => RowAction::RunCronNow {
                    job_id: job_id.clone(),
                },
                Some(RowAction::OpenCronLog {
                    job_id,
                    name,
                    log_file,
                    fallback_message,
                }) => RowAction::OpenCronLog {
                    job_id: job_id.clone(),
                    name: name.clone(),
                    log_file: log_file.clone(),
                    fallback_message: fallback_message.clone(),
                },
                Some(RowAction::CloseCronLog) => RowAction::CloseCronLog,
                Some(RowAction::ToggleRecentCrons) => RowAction::ToggleRecentCrons,
                Some(RowAction::RevealCronLog { job_id, log_file }) => RowAction::RevealCronLog {
                    job_id: job_id.clone(),
                    log_file: log_file.clone(),
                },
                Some(RowAction::ToggleStoreManage) => RowAction::ToggleStoreManage,
                Some(RowAction::RunStorePrune) => RowAction::RunStorePrune,
                Some(RowAction::VerifyConnection(id)) => RowAction::VerifyConnection(id.clone()),
                Some(RowAction::ToggleLogoutPrompt) => RowAction::ToggleLogoutPrompt,
                Some(RowAction::ConfirmLogout) => RowAction::ConfirmLogout,
                Some(RowAction::ToggleAutostart { enable }) => {
                    RowAction::ToggleAutostart { enable: *enable }
                }
                Some(RowAction::ToggleInactiveSessions) => RowAction::ToggleInactiveSessions,
                Some(RowAction::RelaunchSession {
                    project_dir,
                    relaunch,
                    title,
                }) => RowAction::RelaunchSession {
                    project_dir: project_dir.clone(),
                    relaunch: relaunch.clone(),
                    title: title.clone(),
                },
                Some(RowAction::StopSession { target, title }) => RowAction::StopSession {
                    target: target.clone(),
                    title: title.clone(),
                },
                Some(RowAction::OpenSessionLog { title, log_file }) => RowAction::OpenSessionLog {
                    title: title.clone(),
                    log_file: log_file.clone(),
                },
                Some(RowAction::RefreshSessionLog) => RowAction::RefreshSessionLog,
                Some(RowAction::CloseSessionLog) => RowAction::CloseSessionLog,
                Some(RowAction::RevealSessionLog { log_file }) => RowAction::RevealSessionLog {
                    log_file: log_file.clone(),
                },
                Some(RowAction::Resolve {
                    id,
                    generation,
                    then,
                }) => RowAction::Resolve {
                    id: id.clone(),
                    generation: *generation,
                    then: *then,
                },
                Some(RowAction::OpenPhone {
                    id,
                    generation,
                    title,
                }) => RowAction::OpenPhone {
                    id: id.clone(),
                    generation: *generation,
                    title: title.clone(),
                },
                Some(RowAction::ClosePhone) => RowAction::ClosePhone,
                Some(RowAction::SelectPhoneDestination { index, url }) => {
                    RowAction::SelectPhoneDestination {
                        index: *index,
                        url: url.clone(),
                    }
                }
                Some(RowAction::TogglePhoneTokenQr) => RowAction::TogglePhoneTokenQr,
                Some(RowAction::CopyDirect {
                    text,
                    notice,
                    secret,
                }) => RowAction::CopyDirect {
                    text: text.clone(),
                    notice: notice.clone(),
                    secret: *secret,
                },
                Some(RowAction::OpenExternalUrl(url)) => RowAction::OpenExternalUrl(url),
                Some(RowAction::OpenInspectorUrl(url)) => RowAction::OpenInspectorUrl(url.clone()),
                Some(RowAction::OpenLatestTunnelError(id)) => {
                    RowAction::OpenLatestTunnelError(id.clone())
                }
                Some(RowAction::ToggleTunnelPrompt { id, generation }) => {
                    RowAction::ToggleTunnelPrompt {
                        id: id.clone(),
                        generation: *generation,
                    }
                }
                Some(RowAction::StartManagedTunnel {
                    id,
                    generation,
                    public,
                }) => RowAction::StartManagedTunnel {
                    id: id.clone(),
                    generation: *generation,
                    public: *public,
                },
                Some(RowAction::StopManagedTunnel(id)) => RowAction::StopManagedTunnel(id.clone()),
                Some(RowAction::ToggleTunnelCard(id)) => RowAction::ToggleTunnelCard(id.clone()),
                Some(RowAction::DismissTunnelFailure(id)) => {
                    RowAction::DismissTunnelFailure(id.clone())
                }
                Some(RowAction::RevealFolder(path)) => RowAction::RevealFolder(path.clone()),
                Some(RowAction::ToggleDetails(key)) => RowAction::ToggleDetails(key.clone()),
                None => return,
            }
        };
        match action {
            RowAction::SelectTab(tab) => {
                let (changed, had_drilldown) = {
                    let mut state = self.ivars().state.borrow_mut();
                    let changed = state.active_tab != tab;
                    state.active_tab = tab;
                    let had_phone = state.close_phone(false);
                    let had_cron_log = state.close_cron_log(false);
                    let had_session_log = state.close_session_log(false);
                    let had_prompt = state.tunnel_prompt_for.take().is_some();
                    let had_store = std::mem::take(&mut state.store_manage_open);
                    let had_logout = std::mem::take(&mut state.logout_prompt_open);
                    let had_notice = state.notice.take().is_some();
                    let had_drilldown = had_phone
                        || had_cron_log
                        || had_session_log
                        || had_prompt
                        || had_store
                        || had_logout
                        || had_notice;
                    (changed, had_drilldown)
                };
                if changed || had_drilldown {
                    if let Some(ui) = self.ivars().ui.borrow().as_ref() {
                        *ui.scroll.borrow_mut() = None;
                    }
                    self.render();
                }
                if changed {
                    self.refresh_active_tab(false);
                }
            }
            RowAction::RunSelfUpdate => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    if state.updating {
                        return;
                    }
                    state.updating = true;
                    state.notice = Some("Updating LPM…".to_string());
                }
                self.render();
                let spawned = std::thread::Builder::new()
                    .name("lpm-sessions-self-update".to_string())
                    .spawn(|| {
                        let outcome = run_self_update();
                        let updated_cache = cached_update_for_current_version(super::VERSION);
                        post(MainMessage::SelfUpdateFinished(outcome, updated_cache));
                    });
                if spawned.is_err() {
                    let mut state = self.ivars().state.borrow_mut();
                    state.updating = false;
                    state.notice = Some(
                        "Could not start update thread. Run `lpm self-update` in your terminal."
                            .to_string(),
                    );
                    drop(state);
                    self.render();
                }
            }
            RowAction::ToggleCron { job_id, enable } => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    if !state.cron_busy_ids.insert(job_id.clone()) {
                        return;
                    }
                    state.notice = None;
                }
                self.render();
                let root = self.ivars().root.clone();
                let spawned = std::thread::Builder::new()
                    .name("lpm-sessions-cron-toggle".to_string())
                    .spawn({
                        let job_id = job_id.clone();
                        move || {
                            let result = toggle_cron_enabled(&root, &job_id, enable);
                            post(MainMessage::CronActionFinished { job_id, result });
                        }
                    });
                if spawned.is_err() {
                    let mut state = self.ivars().state.borrow_mut();
                    state.cron_busy_ids.remove(&job_id);
                    state.notice =
                        Some("Could not start background thread for cron toggle.".to_string());
                    drop(state);
                    self.render();
                }
            }
            RowAction::RunCronNow { job_id } => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    if !state.cron_busy_ids.insert(job_id.clone()) {
                        return;
                    }
                    state.notice = None;
                }
                self.render();
                let root = self.ivars().root.clone();
                let spawned = std::thread::Builder::new()
                    .name("lpm-sessions-cron-run".to_string())
                    .spawn({
                        let job_id = job_id.clone();
                        move || {
                            let result =
                                trigger_cron_run_detached(&root, &job_id, now_utc_secs(), || {
                                    post(MainMessage::CronsChanged)
                                });
                            if result.is_ok() {
                                // Brief settle window so immediate `.pid` creation
                                // or instant failure is visible on the next refresh
                                // and double-clicks cannot launch overlapping runs.
                                std::thread::sleep(std::time::Duration::from_millis(250));
                            }
                            post(MainMessage::CronActionFinished { job_id, result });
                        }
                    });
                if spawned.is_err() {
                    let mut state = self.ivars().state.borrow_mut();
                    state.cron_busy_ids.remove(&job_id);
                    state.notice =
                        Some("Could not start background thread for cron run.".to_string());
                    drop(state);
                    self.render();
                }
            }
            RowAction::OpenCronLog {
                job_id,
                name,
                log_file,
                fallback_message,
            } => {
                let request_id = {
                    let mut state = self.ivars().state.borrow_mut();
                    if let Some(ui) = self.ivars().ui.borrow().as_ref()
                        && let Some(scroll) = ui.scroll.borrow().as_ref()
                    {
                        state.saved_scroll_origin = Some(scroll.contentView().bounds().origin);
                    }
                    state.cron_log_request_id = state.cron_log_request_id.wrapping_add(1);
                    state.cron_log_request_id
                };
                if self
                    .ivars()
                    .worker
                    .send(WorkerRequest::OpenCronLog {
                        job_id,
                        name,
                        log_file,
                        fallback_message,
                        request_id,
                    })
                    .is_err()
                {
                    let mut state = self.ivars().state.borrow_mut();
                    state.saved_scroll_origin = None;
                    state.notice = Some("The background scan stopped.".to_string());
                    drop(state);
                    self.render();
                }
            }
            RowAction::CloseCronLog => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    state.close_cron_log(true);
                    state.notice = None;
                }
                if let Some(ui) = self.ivars().ui.borrow().as_ref() {
                    *ui.scroll.borrow_mut() = None;
                }
                self.render();
            }
            RowAction::ToggleRecentCrons => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    state.recent_crons_expanded = !state.recent_crons_expanded;
                    state.scroll_recent_crons_to_bottom = state.recent_crons_expanded;
                }
                self.render();
            }
            RowAction::RevealCronLog { job_id, log_file } => {
                if self
                    .ivars()
                    .worker
                    .send(WorkerRequest::RevealCronLog { job_id, log_file })
                    .is_err()
                {
                    self.ivars().state.borrow_mut().notice =
                        Some("The background scan stopped.".to_string());
                    self.render();
                }
            }
            RowAction::ToggleStoreManage => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    state.store_manage_open = !state.store_manage_open;
                    state.logout_prompt_open = false;
                }
                self.render();
            }
            RowAction::RunStorePrune => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    if state.store_pruning {
                        return;
                    }
                    state.store_pruning = true;
                    state.notice = Some("Cleaning unused local store files…".to_string());
                }
                self.render();
                let root = self.ivars().root.clone();
                let spawned = std::thread::Builder::new()
                    .name("lpm-sessions-store-prune".to_string())
                    .spawn(move || {
                        let result = run_store_prune(&root);
                        post(MainMessage::StorePruned(result));
                    });
                if spawned.is_err() {
                    let mut state = self.ivars().state.borrow_mut();
                    state.store_pruning = false;
                    state.notice =
                        Some("Could not start background thread for store cleanup.".to_string());
                    drop(state);
                    self.render();
                }
            }
            RowAction::VerifyConnection(connection_id) => {
                let verify_epoch = {
                    let mut state = self.ivars().state.borrow_mut();
                    if !state.verifying_connections.insert(connection_id.clone()) {
                        return;
                    }
                    state.notice = None;
                    state.profile_verify_epoch
                };
                self.render();
                let root = self.ivars().root.clone();
                let spawned = std::thread::Builder::new()
                    .name("lpm-sessions-verify-conn".to_string())
                    .spawn({
                        let connection_id = connection_id.clone();
                        move || {
                            let result = verify_connection(&root, &connection_id);
                            post(MainMessage::ConnectionVerified {
                                connection_id,
                                verify_epoch,
                                result,
                            });
                        }
                    });
                if spawned.is_err() {
                    let mut state = self.ivars().state.borrow_mut();
                    if state.profile_verify_epoch == verify_epoch {
                        state.verifying_connections.remove(&connection_id);
                    }
                    state.notice =
                        Some("Could not start background thread to verify connection.".to_string());
                    drop(state);
                    self.render();
                }
            }
            RowAction::ToggleLogoutPrompt => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    state.logout_prompt_open = !state.logout_prompt_open;
                    state.store_manage_open = false;
                }
                self.render();
            }
            RowAction::ConfirmLogout => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    if state.logging_out {
                        return;
                    }
                    state.logging_out = true;
                    state.logout_prompt_open = false;
                    state.notice = Some("Logging out…".to_string());
                }
                self.render();
                let root = self.ivars().root.clone();
                let spawned = std::thread::Builder::new()
                    .name("lpm-sessions-logout".to_string())
                    .spawn(move || {
                        let result = run_logout(&root);
                        post(MainMessage::LogoutFinished(result));
                    });
                if spawned.is_err() {
                    let mut state = self.ivars().state.borrow_mut();
                    state.logging_out = false;
                    state.notice =
                        Some("Could not start background thread to log out.".to_string());
                    drop(state);
                    self.render();
                }
            }
            RowAction::ToggleAutostart { enable } => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    if state.autostart_busy {
                        return;
                    }
                    state.autostart_busy = true;
                    state.notice = None;
                }
                self.render();
                let root = self.ivars().root.clone();
                let spawned = std::thread::Builder::new()
                    .name("lpm-sessions-autostart".to_string())
                    .spawn(move || {
                        let result = super::autostart::set_enabled(&root, enable)
                            .map(|status| status.enabled)
                            .map_err(|error| error.to_string());
                        let actual_enabled = match &result {
                            Ok(enabled) => *enabled,
                            Err(_) => super::autostart::is_enabled(&root),
                        };
                        post(MainMessage::AutostartToggled {
                            enabled: actual_enabled,
                            result: result.map(|_| ()),
                        });
                    });
                if spawned.is_err() {
                    let mut state = self.ivars().state.borrow_mut();
                    state.autostart_busy = false;
                    state.notice = Some(
                        "Could not start background thread to update Start at login.".to_string(),
                    );
                    drop(state);
                    let _ = self
                        .ivars()
                        .worker
                        .send(WorkerRequest::CheckAutostart { heal_plist: false });
                    self.render();
                }
            }
            RowAction::ToggleInactiveSessions => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    state.inactive_sessions_expanded = !state.inactive_sessions_expanded;
                    state.scroll_inactive_sessions_to_bottom = state.inactive_sessions_expanded;
                }
                self.render();
            }
            RowAction::RelaunchSession {
                project_dir,
                relaunch,
                title,
            } => {
                if !relaunch.can_relaunch() {
                    self.ivars().state.borrow_mut().notice = Some(
                        "Cannot restart from the menu because the original command had custom arguments."
                            .to_string(),
                    );
                    self.render();
                    return;
                }
                let key = relaunch_key(&project_dir, &relaunch);
                let attempt_id = {
                    let mut state = self.ivars().state.borrow_mut();
                    if state
                        .relaunching_sessions
                        .get(&key)
                        .is_some_and(|p| p.started_at.elapsed() < RELAUNCH_SAFETY_TIMEOUT)
                    {
                        return;
                    }
                    state.relaunch_attempt_seq = state.relaunch_attempt_seq.wrapping_add(1);
                    let id = state.relaunch_attempt_seq;
                    state.relaunching_sessions.insert(
                        key.clone(),
                        PendingRelaunch {
                            attempt_id: id,
                            started_at: std::time::Instant::now(),
                        },
                    );
                    state.active_relaunch_attempts.insert(
                        id,
                        ActiveRelaunchAttempt {
                            child_pid: None,
                            ever_became_active: false,
                            started_at_ms: now_ms(),
                        },
                    );
                    state.notice = None;
                    state.starting_notice = None;
                    id
                };
                self.render();
                let root = self.ivars().root.clone();
                let dir_for_thread = project_dir;
                let key_for_thread = key.clone();
                let title_for_reaper = title.clone();
                let key_for_reaper = key.clone();
                let key_for_timer = key.clone();
                let spawned = std::thread::Builder::new()
                    .name("lpm-sessions-relaunch".to_string())
                    .spawn(move || {
                        let result = crate::relaunch::spawn_session_detached(
                            &root,
                            &dir_for_thread,
                            &relaunch,
                            move |exit_code, log_path| {
                                post(MainMessage::SessionRelaunchExited {
                                    key: key_for_reaper,
                                    attempt_id,
                                    title: title_for_reaper,
                                    exit_code,
                                    log_path,
                                });
                            },
                        );
                        if matches!(
                            result,
                            Ok(crate::relaunch::RelaunchSpawnOutcome::Running { .. })
                        ) {
                            let _ = std::thread::Builder::new()
                                .name("lpm-sessions-relaunch-timeout".to_string())
                                .spawn(move || {
                                    std::thread::sleep(RELAUNCH_SAFETY_TIMEOUT);
                                    post(MainMessage::SessionRelaunchTimeout {
                                        key: key_for_timer,
                                        attempt_id,
                                    });
                                });
                        }
                        post(MainMessage::SessionRelaunchFinished {
                            key: key_for_thread,
                            attempt_id,
                            title,
                            result,
                        });
                    });
                if spawned.is_err() {
                    let mut state = self.ivars().state.borrow_mut();
                    state.relaunching_sessions.remove(&key);
                    state.active_relaunch_attempts.remove(&attempt_id);
                    state.notice =
                        Some("Could not start background thread to restart session.".to_string());
                    drop(state);
                    self.render();
                }
            }
            RowAction::StopSession { target, title } => {
                let controller_key = (target.expected_pid, target.expected_identity.clone());
                let attempt_id = {
                    let mut state = self.ivars().state.borrow_mut();
                    if state.is_stopping_controller(target.expected_pid, &target.expected_identity)
                    {
                        return;
                    }
                    state.stop_attempt_seq = state.stop_attempt_seq.wrapping_add(1);
                    let attempt_id = state.stop_attempt_seq;
                    state.stopping_sessions.insert(
                        controller_key.clone(),
                        PendingStop {
                            attempt_id,
                            started_at: std::time::Instant::now(),
                            title: title.clone(),
                        },
                    );
                    state.notice = None;
                    attempt_id
                };
                self.render();
                let root = self.ivars().root.clone();
                let target_for_thread = target;
                let title_for_thread = title;
                let timeout_key = controller_key.clone();
                let spawned = std::thread::Builder::new()
                    .name("lpm-sessions-stop".to_string())
                    .spawn(move || {
                        let result =
                            lpm_runner::dev_session::stop_dev_session(&root, &target_for_thread);
                        post(MainMessage::SessionStopFinished {
                            target: target_for_thread,
                            attempt_id,
                            title: title_for_thread,
                            result,
                        });
                    });
                if spawned.is_ok() {
                    let _ = std::thread::Builder::new()
                        .name("lpm-sessions-stop-timeout".to_string())
                        .spawn(move || {
                            std::thread::sleep(STOP_SAFETY_TIMEOUT);
                            let still_running =
                                lpm_runner::ports::process_identity_for_pid(timeout_key.0).as_ref()
                                    == Some(&timeout_key.1);
                            post(MainMessage::SessionStopTimeout {
                                controller_key: timeout_key,
                                attempt_id,
                                still_running,
                            });
                        });
                } else {
                    let mut state = self.ivars().state.borrow_mut();
                    if state
                        .stopping_sessions
                        .get(&controller_key)
                        .is_some_and(|pending| pending.attempt_id == attempt_id)
                    {
                        state.stopping_sessions.remove(&controller_key);
                    }
                    state.notice =
                        Some("Could not start background thread to stop session.".to_string());
                    drop(state);
                    self.render();
                }
            }
            RowAction::OpenSessionLog { title, log_file } => {
                let request_id = {
                    let mut state = self.ivars().state.borrow_mut();
                    state.close_phone(false);
                    if state.session_log.is_none()
                        && let Some(ui) = self.ivars().ui.borrow().as_ref()
                        && let Some(scroll) = ui.scroll.borrow().as_ref()
                    {
                        state.saved_scroll_origin = Some(scroll.contentView().bounds().origin);
                    }
                    state.session_log_request_id = state.session_log_request_id.wrapping_add(1);
                    state.session_log_request_id
                };
                if self
                    .ivars()
                    .worker
                    .send(WorkerRequest::OpenSessionLog {
                        title,
                        log_file,
                        request_id,
                    })
                    .is_err()
                {
                    let mut state = self.ivars().state.borrow_mut();
                    if state.session_log.is_none() {
                        state.saved_scroll_origin = None;
                    }
                    state.notice = Some("The background scan stopped.".to_string());
                    drop(state);
                    self.render();
                }
            }
            RowAction::RefreshSessionLog => {
                let next = {
                    let mut state = self.ivars().state.borrow_mut();
                    let Some(log) = state.session_log.as_ref() else {
                        return;
                    };
                    let title = log.title.clone();
                    let log_file = log.log_file.clone();
                    state.session_log_request_id = state.session_log_request_id.wrapping_add(1);
                    (title, log_file, state.session_log_request_id)
                };
                if self
                    .ivars()
                    .worker
                    .send(WorkerRequest::OpenSessionLog {
                        title: next.0,
                        log_file: next.1,
                        request_id: next.2,
                    })
                    .is_err()
                {
                    self.ivars().state.borrow_mut().notice =
                        Some("The background scan stopped.".to_string());
                    self.render();
                }
            }
            RowAction::CloseSessionLog => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    state.close_session_log(true);
                    state.notice = None;
                }
                if let Some(ui) = self.ivars().ui.borrow().as_ref() {
                    *ui.scroll.borrow_mut() = None;
                }
                self.render();
            }
            RowAction::RevealSessionLog { log_file } => {
                if self
                    .ivars()
                    .worker
                    .send(WorkerRequest::RevealSessionLog { log_file })
                    .is_err()
                {
                    self.ivars().state.borrow_mut().notice =
                        Some("The background scan stopped.".to_string());
                    self.render();
                }
            }
            RowAction::Resolve {
                id,
                generation,
                then,
            } => {
                let sent = self.ivars().worker.send(WorkerRequest::Resolve {
                    id,
                    generation,
                    then,
                });
                if sent.is_err() {
                    self.ivars().state.borrow_mut().notice =
                        Some("The background scan stopped.".to_string());
                    self.render();
                }
            }
            RowAction::OpenPhone {
                id,
                generation,
                title,
            } => {
                let request_id = {
                    let mut state = self.ivars().state.borrow_mut();
                    state.close_session_log(false);
                    if let Some(ui) = self.ivars().ui.borrow().as_ref()
                        && let Some(scroll) = ui.scroll.borrow().as_ref()
                    {
                        state.saved_scroll_origin = Some(scroll.contentView().bounds().origin);
                    }
                    state.phone_reveal_token = false;
                    state.phone_request_id = state.phone_request_id.wrapping_add(1);
                    state.phone_request_id
                };
                let sent = self.ivars().worker.send(WorkerRequest::ResolvePhone {
                    id,
                    generation,
                    title,
                    request_id,
                    is_refresh: false,
                });
                if sent.is_err() {
                    let mut state = self.ivars().state.borrow_mut();
                    state.saved_scroll_origin = None;
                    state.notice = Some("The background scan stopped.".to_string());
                    drop(state);
                    self.render();
                }
            }
            RowAction::ClosePhone => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    state.close_phone(true);
                    state.notice = None;
                }
                self.render();
            }
            RowAction::SelectPhoneDestination { index, url } => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    if let Some(phone) = state.phone.as_mut() {
                        phone.selected = index;
                        phone.selected_url = Some(url);
                        state.phone_reveal_token = false;
                        state.notice = None;
                    }
                }
                self.render();
            }
            RowAction::TogglePhoneTokenQr => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    state.phone_reveal_token = !state.phone_reveal_token;
                    if !state.phone_reveal_token {
                        QR_IMAGE_CACHE.with(|cache| *cache.borrow_mut() = None);
                    }
                }
                self.render();
            }
            RowAction::CopyDirect {
                text,
                notice: custom_notice,
                secret,
            } => {
                let copied = if secret {
                    copy_secret_text(&text)
                } else {
                    copy_text(&text)
                };
                let notice = if copied {
                    custom_notice.unwrap_or_else(|| {
                        if secret {
                            "Copied protected tunnel access link".to_string()
                        } else {
                            format!("Copied {text}")
                        }
                    })
                } else {
                    "macOS could not copy the link.".to_string()
                };
                self.ivars().state.borrow_mut().notice = Some(notice);
                self.render();
            }
            RowAction::OpenExternalUrl(url) => {
                if !open_url(url) {
                    self.ivars().state.borrow_mut().notice =
                        Some(format!("macOS could not open {url}."));
                    self.render();
                }
            }
            RowAction::OpenInspectorUrl(url) => {
                let valid = url.split_once("&request=").map_or_else(
                    || validate_loopback_inspector_url(&url).is_some(),
                    |(base, req)| crate::tunnel::inspector_error_url(base, req).is_some(),
                );
                if !valid || !open_url(&url) {
                    self.ivars().state.borrow_mut().notice =
                        Some("Could not open the local Inspector.".to_string());
                    self.render();
                }
            }
            RowAction::OpenLatestTunnelError(id) => {
                let url = self
                    .ivars()
                    .state
                    .borrow()
                    .managed_tunnels
                    .get(&id)
                    .and_then(|(_, managed)| managed.error_inspector_url());
                if !url.as_deref().is_some_and(open_url) {
                    self.ivars().state.borrow_mut().notice =
                        Some("Could not open the local Inspector.".to_string());
                    self.render();
                }
            }
            RowAction::ToggleTunnelPrompt { id, generation } => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    if state.tunnel_prompt_for.as_ref().map(|(pid, _)| pid) == Some(&id) {
                        state.tunnel_prompt_for = None;
                    } else {
                        state.tunnel_prompt_for = Some((id, generation));
                    }
                }
                self.render();
            }
            RowAction::StartManagedTunnel {
                id,
                generation,
                public,
            } => {
                if self.ivars().state.borrow().handover_closing {
                    return;
                }
                let started = self.ivars().tunnels.borrow_mut().start(
                    id.clone(),
                    generation,
                    public,
                    |sid, run_id, event| post(MainMessage::TunnelEvent(sid, run_id, event)),
                );
                {
                    let mut state = self.ivars().state.borrow_mut();
                    state.tunnel_prompt_for = None;
                    state.close_phone(true);
                    state.notice = None;
                    match started {
                        Ok(run_id) => {
                            state.managed_tunnels.insert(
                                id.clone(),
                                (
                                    run_id,
                                    ManagedTunnel::starting(id.clone(), generation, !public),
                                ),
                            );
                            state.expanded_tunnel_cards.insert(id);
                        }
                        Err(error) => {
                            let mut failed =
                                ManagedTunnel::starting(id.clone(), generation, !public);
                            failed.phase = ManagedTunnelPhase::Failed(TunnelFailure::Other {
                                message: lpm_common::sanitize_server_text(&error, 200),
                                retryable: true,
                            });
                            state.managed_tunnels.insert(id.clone(), (0, failed));
                            state.expanded_tunnel_cards.insert(id);
                        }
                    }
                }
                self.sync_active_tunnel_count();
                self.render();
            }
            RowAction::StopManagedTunnel(id) => {
                self.ivars().tunnels.borrow_mut().stop(&id);
                {
                    let mut state = self.ivars().state.borrow_mut();
                    if let Some((run_id, _)) = state.managed_tunnels.remove(&id)
                        && run_id != 0
                    {
                        state.stopping_tunnels.insert((id.clone(), run_id));
                    }
                    state.expanded_tunnel_cards.remove(&id);
                    state.phone_reveal_token = false;
                    QR_IMAGE_CACHE.with(|cache| *cache.borrow_mut() = None);
                }
                self.sync_active_tunnel_count();
                self.render();
            }
            RowAction::ToggleTunnelCard(id) => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    if !state.expanded_tunnel_cards.remove(&id) {
                        state.expanded_tunnel_cards.insert(id);
                    }
                }
                self.render();
            }
            RowAction::DismissTunnelFailure(id) => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    if state
                        .managed_tunnels
                        .get(&id)
                        .is_some_and(|(_, m)| matches!(m.phase, ManagedTunnelPhase::Failed(_)))
                    {
                        state.managed_tunnels.remove(&id);
                    }
                    state.expanded_tunnel_cards.remove(&id);
                }
                self.sync_active_tunnel_count();
                self.render();
            }
            RowAction::RevealFolder(path) => {
                if self
                    .ivars()
                    .worker
                    .send(WorkerRequest::RevealFolder(path))
                    .is_err()
                {
                    self.ivars().state.borrow_mut().notice =
                        Some("The background scan stopped.".to_string());
                    self.render();
                }
            }
            RowAction::ToggleDetails(key) => {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    if !state.expanded.remove(&key) {
                        state.expanded.insert(key);
                    }
                }
                self.render();
            }
        }
    }

    /// Rebuilds the popover's content if it is on screen; a closed or
    /// closing one is rebuilt when it next shows.
    fn render(&self) {
        let rebuilds = self.ivars().state.borrow().phase.rebuilds();
        if rebuilds {
            self.rebuild();
        }
    }

    fn rebuild(&self) {
        let mtm = self.mtm();
        let ui = self.ivars().ui.borrow();
        let Some(ui) = ui.as_ref() else {
            return;
        };
        let mut state = self.ivars().state.borrow_mut();
        state.actions.clear();
        state.epoch = state.epoch.wrapping_add(1);
        let scrolled_to = ui
            .scroll
            .borrow()
            .as_ref()
            .map(|scroll| scroll.contentView().bounds().origin)
            .or_else(|| {
                (state.phone.is_none() && state.cron_log.is_none() && state.session_log.is_none())
                    .then(|| state.saved_scroll_origin.take())
                    .flatten()
            });
        let scroll_log_to_bottom = state
            .cron_log
            .as_mut()
            .is_some_and(|log| std::mem::take(&mut log.scroll_to_bottom))
            || state
                .session_log
                .as_mut()
                .is_some_and(|log| std::mem::take(&mut log.scroll_to_bottom));
        let scroll_to_bottom = scroll_log_to_bottom
            || std::mem::take(&mut state.scroll_recent_crons_to_bottom)
            || std::mem::take(&mut state.scroll_inactive_sessions_to_bottom);
        let mut builder = ViewBuilder {
            mtm,
            target: self,
            actions: Vec::new(),
            epoch: state.epoch,
            summary: None,
            refresh_button: None,
            scroll: None,
            scroll_to_bottom,
            live_tunnels: HashMap::new(),
            scroller_style: NSScroller::preferredScrollerStyle(mtm),
            row_width: LINE_WIDTH,
        };
        let content = builder.content(&state);
        state.actions = std::mem::take(&mut builder.actions);
        // Released before AppKit runs anything that may call back into the
        // controller, which borrows the state again.
        drop(state);
        content.layoutSubtreeIfNeeded();
        let size = content.fittingSize();
        content.setFrame(NSRect::new(NSPoint::new(0.0, 0.0), size));
        let previous = ui.container.subviews();
        for index in 0..previous.count() {
            previous.objectAtIndex(index).removeFromSuperview();
        }
        ui.container.addSubview(&content);
        ui.container.setFrameSize(size);
        // At once: an animated resize slides the popover and clips the new
        // content while it runs.
        let animates = ui.popover.animates();
        ui.popover.setAnimates(false);
        ui.popover.setContentSize(size);
        ui.popover.setAnimates(animates);
        if let Some(scroll) = builder.scroll.as_ref()
            && (scrolled_to.is_some() || builder.scroll_to_bottom)
        {
            // The resize can invalidate the layout the clamp reads; a clean
            // layout makes this a no-op.
            content.layoutSubtreeIfNeeded();
            let clip = scroll.contentView();
            // Rows that got shorter or went away can't leave a gap below the
            // last one.
            let document_height = scroll
                .documentView()
                .map_or(0.0, |document| document.frame().size.height);
            let bottom = (document_height - clip.bounds().size.height).max(0.0);
            let mut origin = if builder.scroll_to_bottom {
                NSPoint::new(0.0, bottom)
            } else {
                scrolled_to.unwrap_or(NSPoint::new(0.0, 0.0))
            };
            origin.y = origin.y.clamp(0.0, bottom);
            clip.scrollToPoint(origin);
            scroll.reflectScrolledClipView(&clip);
        }
        *ui.summary.borrow_mut() = builder.summary;
        *ui.refresh_button.borrow_mut() = builder.refresh_button;
        *ui.scroll.borrow_mut() = builder.scroll;
        *ui.live_tunnels.borrow_mut() = builder.live_tunnels;
    }
}

/// Builds the popover's views for one state. Buttons carry the index of
/// their action in `actions`.
struct ViewBuilder<'a> {
    mtm: MainThreadMarker,
    target: &'a Controller,
    actions: Vec<RowAction>,
    epoch: u32,
    summary: Option<Retained<NSTextField>>,
    refresh_button: Option<Retained<NSButton>>,
    scroll: Option<Retained<NSScrollView>>,
    scroll_to_bottom: bool,
    live_tunnels: HashMap<DevSessionId, LiveTunnelWidgets>,
    /// How a scrolling list shows its scroller: an always-shown one takes
    /// its width from the rows.
    scroller_style: NSScrollerStyle,
    /// The width the session rows are built to.
    row_width: CGFloat,
}

impl ViewBuilder<'_> {
    fn content(&mut self, state: &ViewState) -> Retained<NSStackView> {
        let root = vertical(self.mtm, 10.0);
        root.setEdgeInsets(objc2_foundation::NSEdgeInsets {
            top: 14.0,
            left: 16.0,
            bottom: 12.0,
            right: 16.0,
        });
        root.setTranslatesAutoresizingMaskIntoConstraints(false);
        root.widthAnchor()
            .constraintEqualToConstant(CONTENT_WIDTH)
            .setActive(true);

        root.addArrangedSubview(&self.header(state));
        root.addArrangedSubview(&separator(self.mtm, LINE_WIDTH));
        if let Some(notice) = state.notice.as_deref() {
            root.addArrangedSubview(&wrapping(self.mtm, notice, Tone::Secondary));
        }
        match state.active_tab {
            ActiveTab::Sessions => {
                if let Some(phone) = state.phone.as_ref() {
                    root.addArrangedSubview(&self.phone_view(phone, state));
                    root.addArrangedSubview(&separator(self.mtm, LINE_WIDTH));
                    root.addArrangedSubview(&self.footer(state));
                    return root;
                }
                if let Some(log) = state.session_log.as_ref() {
                    root.addArrangedSubview(&self.session_log_view(log));
                    root.addArrangedSubview(&separator(self.mtm, LINE_WIDTH));
                    root.addArrangedSubview(&self.footer(state));
                    return root;
                }
                if let Some(error) = state.refresh.error.as_deref() {
                    let text = if state.refresh.snapshot.is_some() {
                        format!("Couldn't refresh; showing the last scan. {error}")
                    } else {
                        format!("Couldn't read the sessions. {error}")
                    };
                    root.addArrangedSubview(&wrapping(self.mtm, &text, Tone::Warning));
                }
                match state.refresh.snapshot.as_ref() {
                    None => {
                        root.addArrangedSubview(&label(
                            self.mtm,
                            "Checking sessions…",
                            Tone::Secondary,
                        ));
                    }
                    Some(snapshot)
                        if snapshot.sessions.is_empty() && snapshot.inactive.is_empty() =>
                    {
                        let (headline, hint) = empty_list_text(snapshot.discovery.complete());
                        root.addArrangedSubview(&label(self.mtm, headline, Tone::Primary));
                        if let Some(hint) = hint {
                            root.addArrangedSubview(&wrapping(self.mtm, hint, Tone::Secondary));
                        }
                    }
                    Some(snapshot) => {
                        let actions_before = self.actions.len();
                        let mut rows = self.rows(snapshot, state);
                        // Narrower rows are only ever taller, so this decides for both.
                        let scrolls = taller_than_the_list(&rows);
                        if scrolls && self.scroller_style == NSScrollerStyle::Legacy {
                            // Built again narrower, so the scroller fits beside them.
                            self.actions.truncate(actions_before);
                            self.live_tunnels.clear();
                            self.row_width = LINE_WIDTH
                                - NSScroller::scrollerWidthForControlSize_scrollerStyle(
                                    NSControlSize::Regular,
                                    NSScrollerStyle::Legacy,
                                    self.mtm,
                                );
                            rows = self.rows(snapshot, state);
                        }
                        root.addArrangedSubview(&self.scrolling(&rows, scrolls));
                    }
                }
                if state
                    .refresh
                    .snapshot
                    .as_ref()
                    .is_some_and(|snapshot| !snapshot.discovery.complete())
                {
                    root.addArrangedSubview(&wrapping(
                        self.mtm,
                        "Some session records could not be checked, so this list may be incomplete. Run lpm sessions list for details.",
                        Tone::Warning,
                    ));
                }
            }
            ActiveTab::Crons => {
                if let Some(log) = state.cron_log.as_ref() {
                    root.addArrangedSubview(&self.cron_log_view(log));
                } else {
                    self.append_crons_tab(&root, state);
                }
            }
            ActiveTab::Profile => {
                self.append_profile_tab(&root, state);
            }
        }
        root.addArrangedSubview(&separator(self.mtm, LINE_WIDTH));
        root.addArrangedSubview(&self.footer(state));
        root
    }

    fn header(&mut self, state: &ViewState) -> Retained<NSStackView> {
        let mtm = self.mtm;
        let brand = lpm_brand_icon(mtm);
        let title = label(mtm, "LPM CLI", Tone::Title);
        holds(&title);
        let version_short = format_header_version(super::VERSION);
        let version = label(mtm, &version_short, Tone::Secondary);
        version.setToolTip(Some(&NSString::from_str(&format!("v{}", super::VERSION))));
        gives_way(&version, VERSION_GIVES_WAY);

        let mut left_views: Vec<Retained<NSView>> = vec![brand, as_view(&title), as_view(&version)];
        if let Some(update) = state.update_available.as_ref() {
            if state.updating {
                let busy = label(mtm, "Updating…", Tone::Secondary);
                gives_way(&busy, VERSION_GIVES_WAY);
                left_views.push(as_view(&busy));
            } else {
                let tip = format!(
                    "Update available: v{} ({}). Click to run lpm self-update.",
                    update.latest, update.channel
                );
                let update_btn =
                    self.update_arrow_button(&tip, &format!("Update LPM to v{}", update.latest));
                left_views.push(as_view(&update_btn));
            }
        }
        let left_refs: Vec<&NSView> = left_views.iter().map(|v| &**v).collect();
        let left = horizontal(mtm, 6.0, &left_refs);

        let tabs = self.segmented_tabs(state.active_tab);
        full_width(horizontal(mtm, 8.0, &[&left, &spacer(mtm), &tabs]))
    }

    fn update_arrow_button(&mut self, tooltip: &str, accessibility: &str) -> Retained<NSButton> {
        let tag = self.register(RowAction::RunSelfUpdate);
        let button = match icon_image("arrow-up", 11.0, accessibility) {
            // SAFETY: the target implements rowAction: and outlives the button.
            Some(image) => unsafe {
                NSButton::buttonWithImage_target_action(
                    &image,
                    Some(self.target),
                    Some(sel!(rowAction:)),
                    self.mtm,
                )
            },
            // SAFETY: as above.
            None => unsafe {
                NSButton::buttonWithTitle_target_action(
                    &NSString::from_str("↑"),
                    Some(self.target),
                    Some(sel!(rowAction:)),
                    self.mtm,
                )
            },
        };
        button.setBezelStyle(NSBezelStyle::Circular);
        button.setControlSize(NSControlSize::Small);
        button.setBezelColor(Some(&NSColor::systemBlueColor()));
        button.setContentTintColor(Some(&NSColor::whiteColor()));
        button.setTag(tag);
        button.setToolTip(Some(&NSString::from_str(tooltip)));
        button.setAccessibilityLabel(Some(&NSString::from_str(accessibility)));
        holds(&button);
        button
    }

    fn segmented_tabs(&mut self, active: ActiveTab) -> Retained<NSView> {
        let mtm = self.mtm;
        let entries = [
            (ActiveTab::Sessions, "Sessions", "monitor"),
            (ActiveTab::Crons, "Crons", "clock"),
            (ActiveTab::Profile, "Profile", "user"),
        ];
        let mut items: Vec<Retained<NSView>> = Vec::with_capacity(entries.len());
        for (tab, title, sym) in entries {
            let selected = tab == active;
            let tag = self.register(RowAction::SelectTab(tab));
            // SAFETY: the target implements rowAction: and outlives the button.
            let button = unsafe {
                NSButton::buttonWithTitle_target_action(
                    &NSString::from_str(title),
                    Some(self.target),
                    Some(sel!(rowAction:)),
                    mtm,
                )
            };
            button.setTag(tag);
            button.setBordered(false);
            let tab_font = if selected {
                NSFont::boldSystemFontOfSize(12.0)
            } else {
                NSFont::systemFontOfSize(12.0)
            };
            button.setFont(Some(&tab_font));
            if let Some(image) = icon_image(sym, 13.0, title) {
                button.setImage(Some(&image));
                button.setImagePosition(objc2_app_kit::NSCellImagePosition::ImageLeading);
            }
            if selected {
                button.setContentTintColor(Some(&NSColor::labelColor()));
            } else {
                button.setContentTintColor(Some(&NSColor::secondaryLabelColor()));
            }
            button.setAccessibilityLabel(Some(&NSString::from_str(&format!("{title} tab"))));
            holds(&button);
            let btn_size = button.fittingSize();

            let tab_box = NSBox::new(mtm);
            tab_box.setBoxType(NSBoxType::Custom);
            tab_box.setCornerRadius(6.0);
            if selected {
                tab_box.setFillColor(&NSColor::windowBackgroundColor());
                tab_box.setBorderWidth(0.5);
                tab_box.setBorderColor(&NSColor::separatorColor());
            } else {
                tab_box.setFillColor(&NSColor::clearColor());
                tab_box.setBorderWidth(0.0);
            }
            let border_inset = if selected { 1.0 } else { 0.0 };
            tab_box.setContentViewMargins(NSSize::new(7.0, 3.0));
            tab_box.setContentView(Some(&button));
            tab_box.setTranslatesAutoresizingMaskIntoConstraints(false);
            tab_box
                .widthAnchor()
                .constraintEqualToConstant((btn_size.width + 14.0 + border_inset).ceil())
                .setActive(true);
            tab_box
                .heightAnchor()
                .constraintEqualToConstant((btn_size.height + 6.0 + border_inset).ceil())
                .setActive(true);
            holds(&tab_box);
            items.push(as_view(&tab_box));
        }
        let refs: Vec<&NSView> = items.iter().map(|v| &**v).collect();
        let row = horizontal(mtm, 2.0, &refs);
        row.layoutSubtreeIfNeeded();
        let row_size = row.fittingSize();

        let pill_box = NSBox::new(mtm);
        pill_box.setBoxType(NSBoxType::Custom);
        pill_box.setCornerRadius(8.0);
        pill_box.setBorderWidth(0.0);
        pill_box.setFillColor(&NSColor::quaternaryLabelColor());
        pill_box.setContentViewMargins(NSSize::new(3.0, 2.0));
        pill_box.setContentView(Some(&row));
        pill_box.setTranslatesAutoresizingMaskIntoConstraints(false);
        pill_box
            .widthAnchor()
            .constraintEqualToConstant((row_size.width + 6.0).ceil())
            .setActive(true);
        pill_box
            .heightAnchor()
            .constraintEqualToConstant((row_size.height + 4.0).ceil())
            .setActive(true);
        holds(&pill_box);
        as_view(&pill_box)
    }

    fn append_crons_tab(&mut self, root: &NSStackView, state: &ViewState) {
        if let Some(error) = state.crons_error.as_deref() {
            let text = if state.crons.is_some() {
                format!("Couldn't refresh cron jobs; showing the last scan. {error}")
            } else {
                format!("Couldn't read cron jobs. {error}")
            };
            root.addArrangedSubview(&wrapping(self.mtm, &text, Tone::Warning));
        }
        let Some(snapshot) = state.crons.as_ref() else {
            root.addArrangedSubview(&label(self.mtm, "Checking cron jobs…", Tone::Secondary));
            return;
        };
        if snapshot.dispatcher_stalled {
            root.addArrangedSubview(&wrapping(
                self.mtm,
                "The background cron dispatcher hasn't checked in recently. Run lpm cron doctor for details.",
                Tone::Warning,
            ));
        }
        if snapshot.jobs.is_empty() {
            root.addArrangedSubview(&label(self.mtm, "No scheduled cron jobs.", Tone::Primary));
            root.addArrangedSubview(&wrapping(
                self.mtm,
                "Run lpm cron add in a project to schedule a job.",
                Tone::Secondary,
            ));
            return;
        }
        let actions_before = self.actions.len();
        let mut rows = self.cron_rows(snapshot, state);
        let scrolls = taller_than_the_list(&rows);
        if scrolls && self.scroller_style == NSScrollerStyle::Legacy {
            self.actions.truncate(actions_before);
            self.row_width = LINE_WIDTH
                - NSScroller::scrollerWidthForControlSize_scrollerStyle(
                    NSControlSize::Regular,
                    NSScrollerStyle::Legacy,
                    self.mtm,
                );
            rows = self.cron_rows(snapshot, state);
        }
        root.addArrangedSubview(&self.scrolling(&rows, scrolls));
    }

    fn cron_rows(
        &mut self,
        snapshot: &CronTabSnapshot,
        state: &ViewState,
    ) -> Retained<NSStackView> {
        let rows = vertical(self.mtm, 12.0);
        for (index, job) in snapshot.jobs.iter().enumerate() {
            if index > 0 {
                rows.addArrangedSubview(&separator(self.mtm, self.row_width));
            }
            rows.addArrangedSubview(&self.cron_row(job, snapshot.observed_at_utc, state));
        }
        if !snapshot.recent_runs.is_empty() {
            rows.addArrangedSubview(&separator(self.mtm, self.row_width));
            rows.addArrangedSubview(
                &self.recent_crons_header(snapshot.recent_runs.len(), state.recent_crons_expanded),
            );
            if state.recent_crons_expanded {
                let recent_list = vertical(self.mtm, 8.0);
                for run in &snapshot.recent_runs {
                    recent_list
                        .addArrangedSubview(&self.recent_cron_row(run, snapshot.observed_at_utc));
                }
                rows.addArrangedSubview(&recent_list);
            }
        }
        rows
    }

    fn recent_crons_header(&mut self, count: usize, expanded: bool) -> Retained<NSStackView> {
        let mtm = self.mtm;
        let tag = self.register(RowAction::ToggleRecentCrons);
        let toggle_desc = if expanded {
            "Hide recent completed crons"
        } else {
            "Show recent completed crons"
        };
        // SAFETY: the target implements rowAction: and outlives the button.
        let button = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Recent completed crons"),
                Some(self.target),
                Some(sel!(rowAction:)),
                mtm,
            )
        };
        button.setBordered(false);
        button.setFont(Some(&NSFont::boldSystemFontOfSize(12.5)));
        button.setContentTintColor(Some(&NSColor::labelColor()));
        if let Some(caret) = icon_image(
            if expanded {
                "caret-down"
            } else {
                "caret-right"
            },
            11.0,
            toggle_desc,
        ) {
            button.setImage(Some(&caret));
            button.setImagePosition(objc2_app_kit::NSCellImagePosition::ImageLeading);
        }
        button.setTag(tag);
        button.setToolTip(Some(&NSString::from_str(toggle_desc)));
        button.setAccessibilityLabel(Some(&NSString::from_str(&format!(
            "{toggle_desc} ({count})"
        ))));
        holds(&button);

        let count_pill = static_cron_badge(
            mtm,
            &count.to_string(),
            None,
            NSColor::secondaryLabelColor(),
            NSColor::quaternaryLabelColor(),
        );
        fixed_width(
            horizontal(mtm, 6.0, &[&button, &count_pill, &spacer(mtm)]),
            self.row_width,
        )
    }

    fn recent_cron_row(
        &mut self,
        run: &RecentCronRun,
        observed_at_utc: i64,
    ) -> Retained<NSStackView> {
        let mtm = self.mtm;
        let (icon_name, status_desc, is_green, is_orange, is_red) =
            recent_run_icon_spec(run.status);
        let icon_color = if is_green {
            NSColor::systemGreenColor()
        } else if is_orange {
            NSColor::systemOrangeColor()
        } else if is_red {
            NSColor::systemRedColor()
        } else {
            NSColor::secondaryLabelColor()
        };

        let mut items: Vec<Retained<NSView>> = Vec::with_capacity(8);
        if let Some(sym) = icon_image(icon_name, 15.0, status_desc) {
            let iv = NSImageView::imageViewWithImage(&sym, mtm);
            iv.setContentTintColor(Some(&icon_color));
            iv.setTranslatesAutoresizingMaskIntoConstraints(false);
            iv.widthAnchor()
                .constraintEqualToConstant(15.0)
                .setActive(true);
            iv.heightAnchor()
                .constraintEqualToConstant(15.0)
                .setActive(true);
            holds(&iv);
            items.push(as_view(&iv));
        }

        let name = label(mtm, &run.job_name, Tone::Strong);
        gives_way(&name, NAME_GIVES_WAY);
        items.push(as_view(&name));

        let project = label(mtm, &run.project_label, Tone::Secondary);
        gives_way(&project, FOLDER_GIVES_WAY);
        items.push(as_view(&project));

        if run.trigger == RunTrigger::Manual {
            items.push(static_cron_badge(
                mtm,
                "Run manually",
                None,
                NSColor::secondaryLabelColor(),
                NSColor::quaternaryLabelColor(),
            ));
        } else if run.trigger == RunTrigger::CatchUp {
            items.push(static_cron_badge(
                mtm,
                "Catch-up",
                None,
                NSColor::secondaryLabelColor(),
                NSColor::quaternaryLabelColor(),
            ));
        }

        items.push(spacer(mtm));

        let duration_text = format_duration_compact(run.duration_ms);
        let duration = tabular_secondary_label(mtm, &duration_text);
        duration.setAlignment(NSTextAlignment::Right);
        holds(&duration);
        items.push(as_view(&duration));

        let age_text = format_past_relative(run.ended_at_utc, observed_at_utc);
        let age = tabular_secondary_label(mtm, &age_text);
        age.setAlignment(NSTextAlignment::Right);
        holds(&age);
        items.push(as_view(&age));

        let has_log = recent_run_has_log(run);
        let log_desc = if has_log {
            format!("View log for {} ({age_text}, {status_desc})", run.job_name)
        } else {
            format!("No log saved for {} ({age_text})", run.job_name)
        };
        let log_btn = self.symbol_or_icon_button(
            "doc.text",
            "clock",
            14.0,
            20.0,
            &log_desc,
            RowAction::OpenCronLog {
                job_id: run.job_id.clone(),
                name: format!("{} ({age_text})", run.job_name),
                log_file: run.log_file.clone(),
                fallback_message: run.message.clone(),
            },
        );
        log_btn.setEnabled(has_log);
        items.push(as_view(&log_btn));

        let refs: Vec<&NSView> = items.iter().map(|v| &**v).collect();
        fixed_width(horizontal(mtm, 8.0, &refs), self.row_width)
    }

    fn cron_row(
        &mut self,
        job: &CronJobItem,
        observed_at_utc: i64,
        state: &ViewState,
    ) -> Retained<NSStackView> {
        let mtm = self.mtm;
        let busy = state.cron_busy_ids.contains(&job.id);

        let favicon = job.project_dir.as_ref().and_then(|dir| {
            state
                .cron_favicons
                .get(dir)
                .or_else(|| state.favicons.get(dir))
        });
        let icon = cron_icon_tile(mtm, &job.project_label, job.project_dir.is_none(), favicon);

        let name = label(mtm, &job.name, Tone::Strong);
        gives_way(&name, NAME_GIVES_WAY);
        let project = label(mtm, &job.project_label, Tone::Secondary);
        gives_way(&project, FOLDER_GIVES_WAY);
        let line1 = horizontal(mtm, 6.0, &[&name, &project]);

        let schedule = label(mtm, &job.schedule_description, Tone::Secondary);
        gives_way(&schedule, ADDRESS_GIVES_WAY);
        let status_view = self.cron_status_badge(job, observed_at_utc);
        let line2 = match status_view {
            Some(badge) => horizontal(mtm, 6.0, &[&schedule, &badge]),
            None => horizontal(mtm, 6.0, &[&schedule]),
        };

        let middle = vertical(mtm, 3.0);
        middle.addArrangedSubview(&line1);
        middle.addArrangedSubview(&line2);

        let toggle = self.cron_switch(job, busy);
        let run_now = self.action_button(
            "Run now",
            RowAction::RunCronNow {
                job_id: job.id.clone(),
            },
            None,
        );
        if let Some(play) = icon_image("play", 10.0, "Run now") {
            run_now.setImage(Some(&play));
            run_now.setImagePosition(objc2_app_kit::NSCellImagePosition::ImageLeading);
        }
        run_now.setControlSize(NSControlSize::Small);
        run_now.setFont(Some(&NSFont::systemFontOfSize(12.0)));
        run_now.setEnabled(!busy && !job.is_running);
        run_now.setToolTip(Some(&NSString::from_str(&if job.is_running {
            format!("{} is currently running", job.name)
        } else {
            format!("Run {} now", job.name)
        })));
        run_now.setAccessibilityLabel(Some(&NSString::from_str(&format!("Run {} now", job.name))));

        let controls = horizontal(mtm, 8.0, &[&toggle, &run_now]);
        holds(&controls);

        fixed_width(
            horizontal(
                mtm,
                PROJECT_TILE_GAP,
                &[&icon, &middle, &spacer(mtm), &controls],
            ),
            self.row_width,
        )
    }

    fn cron_switch(&mut self, job: &CronJobItem, busy: bool) -> Retained<NSSwitch> {
        let tag = self.register(RowAction::ToggleCron {
            job_id: job.id.clone(),
            enable: !job.enabled,
        });
        let sw = NSSwitch::new(self.mtm);
        sw.setControlSize(NSControlSize::Mini);
        sw.setState(if job.enabled { 1 } else { 0 });
        sw.setEnabled(!busy);
        sw.setTag(tag);
        // SAFETY: the target implements rowAction: and outlives the switch.
        unsafe {
            sw.setTarget(Some(self.target));
            sw.setAction(Some(sel!(rowAction:)));
        }
        let desc = if job.enabled {
            format!("Pause {}", job.name)
        } else {
            format!("Resume {}", job.name)
        };
        sw.setToolTip(Some(&NSString::from_str(&desc)));
        sw.setAccessibilityLabel(Some(&NSString::from_str(&desc)));
        holds(&sw);
        sw
    }

    fn cron_status_badge(
        &mut self,
        job: &CronJobItem,
        observed_at_utc: i64,
    ) -> Option<Retained<NSView>> {
        let mtm = self.mtm;
        if job.is_running {
            return Some(static_cron_badge(
                mtm,
                "Running…",
                Some("arrows-clockwise"),
                NSColor::systemBlueColor(),
                NSColor::quaternaryLabelColor(),
            ));
        }
        if !job.enabled || job.state == JobHealthState::Paused {
            return Some(static_cron_badge(
                mtm,
                "Paused",
                Some("pause"),
                NSColor::secondaryLabelColor(),
                NSColor::quaternaryLabelColor(),
            ));
        }
        if job.state == JobHealthState::ProjectMissing {
            return Some(static_cron_badge(
                mtm,
                "Project missing",
                Some("warning"),
                NSColor::systemOrangeColor(),
                NSColor::quaternaryLabelColor(),
            ));
        }
        let failed_run = job.last_run.as_ref().filter(|run| {
            matches!(
                run.status,
                RunStatus::Failed
                    | RunStatus::TimedOut
                    | RunStatus::SpawnFailed
                    | RunStatus::SecretsLocked
                    | RunStatus::EnvUnresolvable
            )
        });
        if job.state == JobHealthState::Failing
            && let Some(run) = failed_run
        {
            let text = format!(
                "{} ↗",
                format_failed_relative(run.ended_at_utc, observed_at_utc)
            );
            let pill = self.pill(
                &text,
                &format!("View last failure log for {}", job.name),
                RowAction::OpenCronLog {
                    job_id: job.id.clone(),
                    name: job.name.clone(),
                    log_file: run.log_file.clone(),
                    fallback_message: run.message.clone(),
                },
            );
            pill.setContentTintColor(Some(&NSColor::systemRedColor()));
            return Some(as_view(&pill));
        }
        if job.state == JobHealthState::Stalled {
            return Some(static_cron_badge(
                mtm,
                "Stalled",
                Some("warning-circle"),
                NSColor::systemOrangeColor(),
                NSColor::quaternaryLabelColor(),
            ));
        }
        job.next_fire_utc.map(|next| {
            let text = format_future_relative(next, observed_at_utc);
            static_cron_badge(
                mtm,
                &text,
                Some("clock"),
                NSColor::secondaryLabelColor(),
                NSColor::quaternaryLabelColor(),
            )
        })
    }

    fn cron_log_view(&mut self, log: &CronLogViewState) -> Retained<NSStackView> {
        let mtm = self.mtm;
        let container = vertical(mtm, 10.0);

        let back = self.action_button("← Back", RowAction::CloseCronLog, Some("\u{1b}"));
        back.setAccessibilityLabel(Some(&NSString::from_str("Back to cron jobs")));
        let heading = label(mtm, &format!("{} · Run log", log.name), Tone::Strong);
        gives_way(&heading, NAME_GIVES_WAY);
        container.addArrangedSubview(&full_width(horizontal(
            mtm,
            8.0,
            &[&back, &heading, &spacer(mtm)],
        )));

        let scroller_w = if self.scroller_style == NSScrollerStyle::Legacy {
            NSScroller::scrollerWidthForControlSize_scrollerStyle(
                NSControlSize::Regular,
                NSScrollerStyle::Legacy,
                mtm,
            )
        } else {
            0.0
        };
        let log_width = (LINE_WIDTH - 28.0 - scroller_w).max(200.0);
        let text_field =
            NSTextField::wrappingLabelWithString(&NSString::from_str(&log.content), mtm);
        let mono_font = NSFont::userFixedPitchFontOfSize(11.0)
            .unwrap_or_else(|| NSFont::systemFontOfSize(11.0));
        text_field.setFont(Some(&mono_font));
        text_field.setTextColor(Some(&NSColor::labelColor()));
        text_field.setSelectable(true);
        text_field.setPreferredMaxLayoutWidth(log_width);

        let log_stack = vertical(mtm, 0.0);
        log_stack.addArrangedSubview(&text_field);
        log_stack.layoutSubtreeIfNeeded();
        let scroll_height = log_stack.fittingSize().height.clamp(80.0, 260.0);

        let scroll = NSScrollView::new(mtm);
        scroll.setScrollerStyle(self.scroller_style);
        scroll.setHasVerticalScroller(true);
        scroll.setDrawsBackground(false);
        scroll.setTranslatesAutoresizingMaskIntoConstraints(false);
        let document = FlippedView::new(mtm);
        document.setTranslatesAutoresizingMaskIntoConstraints(false);
        log_stack.setTranslatesAutoresizingMaskIntoConstraints(false);
        document.addSubview(&log_stack);
        log_stack
            .leadingAnchor()
            .constraintEqualToAnchor(&document.leadingAnchor())
            .setActive(true);
        log_stack
            .trailingAnchor()
            .constraintEqualToAnchor(&document.trailingAnchor())
            .setActive(true);
        log_stack
            .topAnchor()
            .constraintEqualToAnchor(&document.topAnchor())
            .setActive(true);
        log_stack
            .bottomAnchor()
            .constraintEqualToAnchor(&document.bottomAnchor())
            .setActive(true);
        scroll.setDocumentView(Some(&document));
        let clip = scroll.contentView();
        document
            .leadingAnchor()
            .constraintEqualToAnchor(&clip.leadingAnchor())
            .setActive(true);
        document
            .trailingAnchor()
            .constraintEqualToAnchor(&clip.trailingAnchor())
            .setActive(true);
        document
            .topAnchor()
            .constraintEqualToAnchor(&clip.topAnchor())
            .setActive(true);
        scroll
            .heightAnchor()
            .constraintEqualToConstant(scroll_height)
            .setActive(true);
        scroll
            .widthAnchor()
            .constraintEqualToConstant(LINE_WIDTH - 26.0)
            .setActive(true);
        self.scroll = Some(scroll.clone());

        let box_stack = vertical(mtm, 0.0);
        box_stack.addArrangedSubview(&scroll);
        container.addArrangedSubview(&card_box(mtm, &box_stack, LINE_WIDTH));

        let copy = self.action_button(
            "Copy log",
            RowAction::CopyDirect {
                text: log.content.clone(),
                notice: Some("Copied cron log".to_string()),
                secret: true,
            },
            None,
        );
        let mut actions_row: Vec<Retained<NSView>> = vec![as_view(&copy)];
        if let Some(log_file) = log.log_file.clone() {
            let reveal = self.action_button(
                "Reveal in Finder",
                RowAction::RevealCronLog {
                    job_id: log.job_id.clone(),
                    log_file,
                },
                None,
            );
            actions_row.push(as_view(&reveal));
        }
        actions_row.push(spacer(mtm));
        let refs: Vec<&NSView> = actions_row.iter().map(|v| &**v).collect();
        container.addArrangedSubview(&full_width(horizontal(mtm, 8.0, &refs)));
        container
    }

    fn session_log_view(&mut self, log: &SessionLogViewState) -> Retained<NSStackView> {
        let mtm = self.mtm;
        let container = vertical(mtm, 10.0);

        let back = self.action_button("← Back", RowAction::CloseSessionLog, Some("\u{1b}"));
        back.setAccessibilityLabel(Some(&NSString::from_str("Back to sessions")));
        let heading = label(mtm, &format!("{} · Log", log.title), Tone::Strong);
        gives_way(&heading, NAME_GIVES_WAY);
        let reload = self.symbol_or_icon_button(
            "arrow.clockwise",
            "arrows-clockwise",
            13.0,
            22.0,
            "Refresh session log",
            RowAction::RefreshSessionLog,
        );
        container.addArrangedSubview(&full_width(horizontal(
            mtm,
            8.0,
            &[&back, &heading, &spacer(mtm), &reload],
        )));

        let scroller_w = if self.scroller_style == NSScrollerStyle::Legacy {
            NSScroller::scrollerWidthForControlSize_scrollerStyle(
                NSControlSize::Regular,
                NSScrollerStyle::Legacy,
                mtm,
            )
        } else {
            0.0
        };
        let log_width = (LINE_WIDTH - 28.0 - scroller_w).max(200.0);
        let text_field =
            NSTextField::wrappingLabelWithString(&NSString::from_str(&log.content), mtm);
        let mono_font = NSFont::userFixedPitchFontOfSize(11.0)
            .unwrap_or_else(|| NSFont::systemFontOfSize(11.0));
        text_field.setFont(Some(&mono_font));
        text_field.setTextColor(Some(&NSColor::labelColor()));
        // Keep selection off so copying always goes through `Copy log`
        // (`copy_secret_text` with CurrentHostOnly / Concealed / Transient flags).
        text_field.setSelectable(false);
        text_field.setPreferredMaxLayoutWidth(log_width);

        let log_stack = vertical(mtm, 0.0);
        log_stack.addArrangedSubview(&text_field);
        log_stack.layoutSubtreeIfNeeded();
        let scroll_height = log_stack.fittingSize().height.clamp(80.0, 260.0);

        let scroll = NSScrollView::new(mtm);
        scroll.setScrollerStyle(self.scroller_style);
        scroll.setHasVerticalScroller(true);
        scroll.setDrawsBackground(false);
        scroll.setTranslatesAutoresizingMaskIntoConstraints(false);
        let document = FlippedView::new(mtm);
        document.setTranslatesAutoresizingMaskIntoConstraints(false);
        log_stack.setTranslatesAutoresizingMaskIntoConstraints(false);
        document.addSubview(&log_stack);
        log_stack
            .leadingAnchor()
            .constraintEqualToAnchor(&document.leadingAnchor())
            .setActive(true);
        log_stack
            .trailingAnchor()
            .constraintEqualToAnchor(&document.trailingAnchor())
            .setActive(true);
        log_stack
            .topAnchor()
            .constraintEqualToAnchor(&document.topAnchor())
            .setActive(true);
        log_stack
            .bottomAnchor()
            .constraintEqualToAnchor(&document.bottomAnchor())
            .setActive(true);
        scroll.setDocumentView(Some(&document));
        let clip = scroll.contentView();
        document
            .leadingAnchor()
            .constraintEqualToAnchor(&clip.leadingAnchor())
            .setActive(true);
        document
            .trailingAnchor()
            .constraintEqualToAnchor(&clip.trailingAnchor())
            .setActive(true);
        document
            .topAnchor()
            .constraintEqualToAnchor(&clip.topAnchor())
            .setActive(true);
        scroll
            .heightAnchor()
            .constraintEqualToConstant(scroll_height)
            .setActive(true);
        scroll
            .widthAnchor()
            .constraintEqualToConstant(LINE_WIDTH - 26.0)
            .setActive(true);
        self.scroll = Some(scroll.clone());

        let box_stack = vertical(mtm, 0.0);
        box_stack.addArrangedSubview(&scroll);
        container.addArrangedSubview(&card_box(mtm, &box_stack, LINE_WIDTH));

        let copy = self.action_button(
            "Copy log",
            RowAction::CopyDirect {
                text: log.content.clone(),
                notice: Some("Copied session log".to_string()),
                secret: true,
            },
            None,
        );
        let reveal = self.action_button(
            "Reveal in Finder",
            RowAction::RevealSessionLog {
                log_file: log.log_file.clone(),
            },
            None,
        );
        container.addArrangedSubview(&full_width(horizontal(
            mtm,
            8.0,
            &[&copy, &reveal, &spacer(mtm)],
        )));
        container
    }

    fn append_profile_tab(&mut self, root: &NSStackView, state: &ViewState) {
        if let Some(error) = state.profile_error.as_deref() {
            let text = if state.profile.is_some() {
                format!("Couldn't refresh profile; showing the last snapshot. {error}")
            } else {
                format!("Couldn't load profile. {error}")
            };
            root.addArrangedSubview(&wrapping(self.mtm, &text, Tone::Warning));
        }
        let Some(snapshot) = state.profile.as_ref() else {
            if state.profile_loading {
                root.addArrangedSubview(&label(self.mtm, "Loading profile…", Tone::Secondary));
            }
            root.addArrangedSubview(&separator(self.mtm, LINE_WIDTH));
            root.addArrangedSubview(&self.autostart_row(state, LINE_WIDTH));
            return;
        };
        let actions_before = self.actions.len();
        let mut body = self.profile_body(snapshot, state);
        let scrolls = taller_than_the_list(&body);
        if scrolls && self.scroller_style == NSScrollerStyle::Legacy {
            self.actions.truncate(actions_before);
            self.row_width = LINE_WIDTH
                - NSScroller::scrollerWidthForControlSize_scrollerStyle(
                    NSControlSize::Regular,
                    NSScrollerStyle::Legacy,
                    self.mtm,
                );
            body = self.profile_body(snapshot, state);
        }
        root.addArrangedSubview(&self.scrolling(&body, scrolls));
    }

    fn profile_body(
        &mut self,
        snapshot: &ProfileSnapshot,
        state: &ViewState,
    ) -> Retained<NSStackView> {
        let mtm = self.mtm;
        let width = self.row_width;
        let body = vertical(mtm, 12.0);

        // 1. Account header row
        if snapshot.logged_in {
            let handle = snapshot.username.as_deref().unwrap_or("account");
            let avatar = profile_avatar_circle(mtm, avatar_initial(handle));

            let name = label(mtm, handle, Tone::Title);
            gives_way(&name, NAME_GIVES_WAY);
            let mut line1_views: Vec<Retained<NSView>> = vec![as_view(&name)];
            if let Some(plan) = snapshot.plan.as_deref().filter(|p| !p.is_empty()) {
                line1_views.push(plan_badge_pill(mtm, plan));
            }
            let line1_refs: Vec<&NSView> = line1_views.iter().map(|v| &**v).collect();
            let line1 = horizontal(mtm, 6.0, &line1_refs);

            let identity_col = vertical(mtm, 2.0);
            identity_col.addArrangedSubview(&line1);
            if let Some(email) = snapshot.email_masked.as_deref() {
                let email_lbl = label(mtm, email, Tone::Secondary);
                gives_way(&email_lbl, ADDRESS_GIVES_WAY);
                identity_col.addArrangedSubview(&email_lbl);
            }

            let dashboard = self.action_button(
                "Dashboard ↗",
                RowAction::OpenExternalUrl(PROFILE_DASHBOARD_URL),
                None,
            );
            dashboard.setControlSize(NSControlSize::Small);
            let docs =
                self.action_button("Docs ↗", RowAction::OpenExternalUrl(PROFILE_DOCS_URL), None);
            docs.setControlSize(NSControlSize::Small);
            let logout = self.action_button(
                if state.logging_out {
                    "Logging out…"
                } else {
                    "Log out"
                },
                RowAction::ToggleLogoutPrompt,
                None,
            );
            logout.setBordered(false);
            logout.setContentTintColor(Some(&NSColor::systemRedColor()));
            logout.setEnabled(!state.logging_out);
            logout.setAccessibilityLabel(Some(&NSString::from_str("Log out of lpm.dev")));

            body.addArrangedSubview(&fixed_width(
                horizontal(
                    mtm,
                    8.0,
                    &[
                        &avatar,
                        &identity_col,
                        &spacer(mtm),
                        &dashboard,
                        &docs,
                        &logout,
                    ],
                ),
                width,
            ));

            if state.logout_prompt_open {
                let prompt = vertical(mtm, 6.0);
                prompt.addArrangedSubview(&wrapping_to(
                    mtm,
                    "Log out of lpm.dev on this Mac? Local dev servers and cron jobs keep running.",
                    Tone::Secondary,
                    (width - 26.0).max(200.0),
                ));
                let confirm = self.action_button("Confirm log out", RowAction::ConfirmLogout, None);
                confirm.setHasDestructiveAction(true);
                confirm.setControlSize(NSControlSize::Small);
                let cancel = self.action_button("Cancel", RowAction::ToggleLogoutPrompt, None);
                cancel.setControlSize(NSControlSize::Small);
                prompt.addArrangedSubview(&horizontal(
                    mtm,
                    8.0,
                    &[&confirm, &cancel, &spacer(mtm)],
                ));
                body.addArrangedSubview(&card_box(mtm, &prompt, width));
            }
        } else {
            let signed_out_text = vertical(mtm, 3.0);
            signed_out_text.addArrangedSubview(&label(
                mtm,
                "Not logged in to lpm.dev",
                Tone::Strong,
            ));
            signed_out_text.addArrangedSubview(&wrapping_to(
                mtm,
                "Run `lpm login` in your terminal to view plan usage and scopes.",
                Tone::Secondary,
                (width - 100.0).max(180.0),
            ));
            let docs =
                self.action_button("Docs ↗", RowAction::OpenExternalUrl(PROFILE_DOCS_URL), None);
            docs.setControlSize(NSControlSize::Small);
            body.addArrangedSubview(&fixed_width(
                horizontal(mtm, 8.0, &[&signed_out_text, &spacer(mtm), &docs]),
                width,
            ));
        }

        if let Some(err) = snapshot.error.as_deref() {
            body.addArrangedSubview(&wrapping_to(mtm, err, Tone::Warning, width));
        }

        // 2. Info strip card: Pool access | MFA | Secure storage
        let pool_val = match snapshot.pool_access {
            Some(true) => "Yes",
            Some(false) => "No",
            None => "—",
        };
        let mfa_val = match snapshot.mfa_enabled {
            Some(true) => "Yes",
            Some(false) => "No",
            None => "—",
        };
        let info_strip = profile_info_strip(
            mtm,
            width,
            pool_val,
            mfa_val,
            &snapshot.secure_storage,
            snapshot.storage_degraded,
        );
        body.addArrangedSubview(&info_strip);

        // 3. Usage 2×2 grid (when logged in)
        if snapshot.logged_in {
            let usage_title = label(mtm, "Usage", Tone::Secondary);
            body.addArrangedSubview(&usage_title);

            let col_w = ((width - 16.0) / 2.0).floor().max(140.0);
            let storage_val = match (
                snapshot.usage.storage_used_bytes,
                snapshot.usage.storage_limit_bytes,
            ) {
                (Some(used), Some(limit)) => {
                    format!(
                        "{} / {}",
                        format_binary_bytes(used),
                        format_binary_bytes(limit)
                    )
                }
                (Some(used), None) => format_binary_bytes(used),
                _ => "—".to_string(),
            };
            let storage_ratio = match (
                snapshot.usage.storage_used_bytes,
                snapshot.usage.storage_limit_bytes,
            ) {
                (Some(used), Some(limit)) => Some(usage_ratio(used, limit)),
                _ => None,
            };

            let cache_val = match (
                snapshot.usage.remote_cache_used_bytes,
                snapshot.usage.remote_cache_limit_bytes,
            ) {
                (Some(used), Some(limit)) => {
                    format!(
                        "{} / {}",
                        format_binary_bytes(used),
                        format_binary_bytes(limit)
                    )
                }
                (Some(used), None) => format_binary_bytes(used),
                (None, _) => snapshot
                    .usage
                    .remote_cache_status
                    .clone()
                    .unwrap_or_else(|| "—".to_string()),
            };
            let cache_ratio = match (
                snapshot.usage.remote_cache_used_bytes,
                snapshot.usage.remote_cache_limit_bytes,
            ) {
                (Some(used), Some(limit)) => Some(usage_ratio(used, limit)),
                _ => None,
            };

            let active_tunnels = active_tunnel_count(state);
            let tunnels_val = if active_tunnels == 1 {
                "1 active".to_string()
            } else {
                format!("{active_tunnels} active")
            };

            let pkgs_val = match (
                snapshot.usage.private_packages,
                snapshot.usage.private_packages_limit,
            ) {
                (Some(used), Some(limit)) => format!("{used} / {limit}"),
                (Some(used), None) => used.to_string(),
                _ => "—".to_string(),
            };

            let row1 = fixed_width(
                horizontal(
                    mtm,
                    16.0,
                    &[
                        &usage_metric_block(mtm, "Storage", &storage_val, storage_ratio, col_w),
                        &usage_metric_block(mtm, "Remote cache", &cache_val, cache_ratio, col_w),
                    ],
                ),
                width,
            );
            let row2 = fixed_width(
                horizontal(
                    mtm,
                    16.0,
                    &[
                        &usage_metric_block(mtm, "Tunnels", &tunnels_val, None, col_w),
                        &usage_metric_block(mtm, "Private packages", &pkgs_val, None, col_w),
                    ],
                ),
                width,
            );
            body.addArrangedSubview(&row1);
            body.addArrangedSubview(&row2);
        }

        // 4. Local store row + optional inline Manage review card
        body.addArrangedSubview(&separator(mtm, width));
        let mut store_left: Vec<Retained<NSView>> = Vec::with_capacity(3);
        if let Some(drive) = icon_image("hard-drives", 14.0, "Local store") {
            let iv = NSImageView::imageViewWithImage(&drive, mtm);
            iv.setContentTintColor(Some(&NSColor::secondaryLabelColor()));
            iv.setTranslatesAutoresizingMaskIntoConstraints(false);
            iv.widthAnchor()
                .constraintEqualToConstant(14.0)
                .setActive(true);
            iv.heightAnchor()
                .constraintEqualToConstant(14.0)
                .setActive(true);
            holds(&iv);
            store_left.push(as_view(&iv));
        }
        let store_total_text = if snapshot.local_store.truncated {
            format!(
                "Local store ≥ {}",
                format_decimal_bytes(snapshot.local_store.total_bytes)
            )
        } else {
            format!(
                "Local store {}",
                format_decimal_bytes(snapshot.local_store.total_bytes)
            )
        };
        let store_total = label(mtm, &store_total_text, Tone::Strong);
        holds(&store_total);
        store_left.push(as_view(&store_total));
        if let Some(unused) = snapshot.local_store.unused_bytes {
            let unused_text = if unused == 0
                && let Some(count) = snapshot.local_store.unused_packages.filter(|&c| c > 0)
            {
                format!(
                    "{count} pending cleanup {}",
                    if count == 1 { "item" } else { "items" }
                )
            } else {
                format!("{} unused", format_decimal_bytes(unused))
            };
            let unused_lbl = label(mtm, &unused_text, Tone::Secondary);
            gives_way(&unused_lbl, ADDRESS_GIVES_WAY);
            store_left.push(as_view(&unused_lbl));
        }
        let manage = self.action_button(
            if state.store_pruning {
                "Cleaning…"
            } else {
                "Manage…"
            },
            RowAction::ToggleStoreManage,
            None,
        );
        manage.setControlSize(NSControlSize::Small);
        manage.setEnabled(!state.store_pruning);
        let left_refs: Vec<&NSView> = store_left.iter().map(|v| &**v).collect();
        let left_stack = horizontal(mtm, 6.0, &left_refs);
        body.addArrangedSubview(&fixed_width(
            horizontal(mtm, 8.0, &[&left_stack, &spacer(mtm), &manage]),
            width,
        ));

        if state.store_manage_open {
            let card = vertical(mtm, 6.0);
            if let Some(warning) = snapshot.local_store.registry_warning.as_deref() {
                card.addArrangedSubview(&wrapping_to(
                    mtm,
                    warning,
                    Tone::Warning,
                    (width - 26.0).max(200.0),
                ));
            }
            let detail = match (
                snapshot.local_store.unused_bytes,
                snapshot.local_store.unused_packages,
            ) {
                (Some(0), Some(count)) if count > 0 => format!(
                    "{count} pending cleanup {} can be swept safely.",
                    if count == 1 { "item" } else { "items" }
                ),
                (Some(0), _) => "No unused entries are eligible for cleanup right now.".to_string(),
                (Some(bytes), Some(count)) if count > 0 => format!(
                    "{} across {} unused store entries can be freed safely.",
                    format_decimal_bytes(bytes),
                    count
                ),
                (Some(bytes), _) => format!(
                    "{} of unused store entries can be freed safely.",
                    format_decimal_bytes(bytes)
                ),
                (None, _) => {
                    "Run `lpm cache prune --apply` to clean unreferenced store entries.".to_string()
                }
            };
            card.addArrangedSubview(&wrapping_to(
                mtm,
                &detail,
                Tone::Secondary,
                (width - 26.0).max(200.0),
            ));
            let clean = self.action_button("Clean unused", RowAction::RunStorePrune, None);
            clean.setControlSize(NSControlSize::Small);
            let has_reclaimable = snapshot.local_store.unused_bytes.unwrap_or(0) > 0
                || snapshot.local_store.unused_packages.unwrap_or(0) > 0;
            clean.setEnabled(
                !state.store_pruning
                    && snapshot.local_store.registry_warning.is_none()
                    && has_reclaimable,
            );
            let reveal = self.action_button(
                "Reveal store",
                RowAction::RevealFolder(self.target.ivars().root.store_root()),
                None,
            );
            reveal.setControlSize(NSControlSize::Small);
            let cancel = self.action_button("Cancel", RowAction::ToggleStoreManage, None);
            cancel.setControlSize(NSControlSize::Small);
            card.addArrangedSubview(&horizontal(
                mtm,
                8.0,
                &[&clean, &reveal, &cancel, &spacer(mtm)],
            ));
            body.addArrangedSubview(&card_box(mtm, &card, width));
        }

        // 5. Scopes section (when any scopes exist)
        if !snapshot.scopes.is_empty() {
            body.addArrangedSubview(&separator(mtm, width));
            for (idx, scope) in snapshot.scopes.iter().enumerate() {
                let left_title = if idx == 0 {
                    label(mtm, "Scopes", Tone::Secondary)
                } else {
                    label(mtm, "", Tone::Secondary)
                };
                let kind = label(mtm, &scope.label, Tone::Secondary);
                gives_way(&kind, FOLDER_GIVES_WAY);
                let pill = scope_pattern_pill(mtm, &scope.pattern, (width * 0.56).min(240.0));
                body.addArrangedSubview(&fixed_width(
                    horizontal(mtm, 6.0, &[&left_title, &spacer(mtm), &kind, &pill]),
                    width,
                ));
            }
        }

        // 6. Connections section
        if !snapshot.connections.is_empty() {
            body.addArrangedSubview(&separator(mtm, width));
            body.addArrangedSubview(&label(mtm, "Connections", Tone::Secondary));
            for conn in &snapshot.connections {
                body.addArrangedSubview(&self.profile_connection_row(conn, state, width));
            }
        }

        // 7. Menu bar preference: Start at login
        body.addArrangedSubview(&separator(mtm, width));
        body.addArrangedSubview(&self.autostart_row(state, width));

        body
    }

    fn autostart_row(&mut self, state: &ViewState, width: CGFloat) -> Retained<NSStackView> {
        let mtm = self.mtm;
        let text_col = vertical(mtm, 2.0);
        text_col.addArrangedSubview(&label(mtm, "Start at login", Tone::Strong));
        text_col.addArrangedSubview(&wrapping_to(
            mtm,
            "Show LPM in the menu bar when you log in.",
            Tone::Secondary,
            (width - 52.0).max(180.0),
        ));

        let tag = self.register(RowAction::ToggleAutostart {
            enable: !state.autostart_enabled,
        });
        let sw = NSSwitch::new(mtm);
        sw.setControlSize(NSControlSize::Mini);
        sw.setState(if state.autostart_enabled { 1 } else { 0 });
        sw.setEnabled(!state.autostart_busy);
        sw.setTag(tag);
        // SAFETY: the target implements rowAction: and outlives the switch.
        unsafe {
            sw.setTarget(Some(self.target));
            sw.setAction(Some(sel!(rowAction:)));
        }
        let desc = if state.autostart_enabled {
            "Disable Start at login"
        } else {
            "Enable Start at login"
        };
        sw.setToolTip(Some(&NSString::from_str(desc)));
        sw.setAccessibilityLabel(Some(&NSString::from_str(desc)));
        holds(&sw);

        fixed_width(horizontal(mtm, 8.0, &[&text_col, &spacer(mtm), &sw]), width)
    }

    fn profile_connection_row(
        &mut self,
        conn: &ProfileConnection,
        state: &ViewState,
        width: CGFloat,
    ) -> Retained<NSStackView> {
        let mtm = self.mtm;
        let (sym_name, sym_color, status_tone) = match conn.severity {
            ConnectionSeverity::Ok => {
                ("check-circle", NSColor::systemGreenColor(), Tone::Secondary)
            }
            ConnectionSeverity::Warning => ("warning", NSColor::systemOrangeColor(), Tone::Warning),
            ConnectionSeverity::Error => ("x-circle", NSColor::systemRedColor(), Tone::Warning),
        };

        let mut views: Vec<Retained<NSView>> = Vec::with_capacity(5);
        if let Some(img) = icon_image(sym_name, 14.0, &conn.name) {
            let iv = NSImageView::imageViewWithImage(&img, mtm);
            iv.setContentTintColor(Some(&sym_color));
            iv.setTranslatesAutoresizingMaskIntoConstraints(false);
            iv.widthAnchor()
                .constraintEqualToConstant(14.0)
                .setActive(true);
            iv.heightAnchor()
                .constraintEqualToConstant(14.0)
                .setActive(true);
            holds(&iv);
            views.push(as_view(&iv));
        }
        let name_lbl = label(mtm, &conn.name, Tone::Strong);
        gives_way(&name_lbl, FOLDER_GIVES_WAY);
        views.push(as_view(&name_lbl));

        let status_lbl = label(mtm, &conn.status, status_tone);
        if conn.severity == ConnectionSeverity::Error {
            status_lbl.setTextColor(Some(&NSColor::systemRedColor()));
        }
        gives_way(&status_lbl, ADDRESS_GIVES_WAY);
        views.push(as_view(&status_lbl));
        views.push(spacer(mtm));

        if conn.verifiable {
            let busy = state.verifying_connections.contains(&conn.id);
            let verify = self.action_button(
                if busy { "Verifying…" } else { "Verify" },
                RowAction::VerifyConnection(conn.id.clone()),
                None,
            );
            verify.setControlSize(NSControlSize::Small);
            verify.setEnabled(!busy);
            verify.setAccessibilityLabel(Some(&NSString::from_str(&format!(
                "Verify {} connection",
                conn.name
            ))));
            views.push(as_view(&verify));
        }

        let refs: Vec<&NSView> = views.iter().map(|v| &**v).collect();
        fixed_width(horizontal(mtm, 8.0, &refs), width)
    }

    fn rows(&mut self, snapshot: &Snapshot, state: &ViewState) -> Retained<NSStackView> {
        let rows = vertical(self.mtm, 12.0);
        if snapshot.sessions.is_empty() {
            let (headline, hint) = empty_list_text(snapshot.discovery.complete());
            let empty_box = vertical(self.mtm, 4.0);
            empty_box.addArrangedSubview(&label(self.mtm, headline, Tone::Primary));
            if let Some(hint) = hint {
                empty_box.addArrangedSubview(&wrapping(self.mtm, hint, Tone::Secondary));
            }
            rows.addArrangedSubview(&fixed_width(empty_box, self.row_width));
        } else {
            let cache_badge_rows = snapshot.cache_badge_rows();
            for (index, (session, shows_cache)) in
                snapshot.sessions.iter().zip(cache_badge_rows).enumerate()
            {
                if index > 0 {
                    rows.addArrangedSubview(&separator(self.mtm, self.row_width));
                }
                rows.addArrangedSubview(&self.row(
                    session,
                    shows_cache,
                    snapshot.observed_at_ms,
                    state,
                ));
            }
        }
        if !snapshot.inactive.is_empty() {
            rows.addArrangedSubview(&separator(self.mtm, self.row_width));
            rows.addArrangedSubview(&self.inactive_sessions_header(
                snapshot.inactive.len(),
                state.inactive_sessions_expanded,
            ));
            if state.inactive_sessions_expanded {
                let inactive_list = vertical(self.mtm, 10.0);
                for (index, session) in snapshot.inactive.iter().enumerate() {
                    if index > 0 {
                        inactive_list.addArrangedSubview(&separator(self.mtm, self.row_width));
                    }
                    inactive_list.addArrangedSubview(&self.inactive_session_row(
                        session,
                        snapshot.observed_at_ms,
                        state,
                    ));
                }
                rows.addArrangedSubview(&inactive_list);
            }
        }
        rows
    }

    fn inactive_sessions_header(&mut self, count: usize, expanded: bool) -> Retained<NSStackView> {
        let mtm = self.mtm;
        let tag = self.register(RowAction::ToggleInactiveSessions);
        let toggle_desc = if expanded {
            "Hide inactive sessions"
        } else {
            "Show inactive sessions"
        };
        // SAFETY: the target implements rowAction: and outlives the button.
        let button = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Inactive sessions"),
                Some(self.target),
                Some(sel!(rowAction:)),
                mtm,
            )
        };
        button.setBordered(false);
        button.setFont(Some(&NSFont::boldSystemFontOfSize(12.5)));
        button.setContentTintColor(Some(&NSColor::labelColor()));
        if let Some(caret) = icon_image(
            if expanded {
                "caret-down"
            } else {
                "caret-right"
            },
            11.0,
            toggle_desc,
        ) {
            button.setImage(Some(&caret));
            button.setImagePosition(objc2_app_kit::NSCellImagePosition::ImageLeading);
        }
        button.setTag(tag);
        button.setToolTip(Some(&NSString::from_str(toggle_desc)));
        button.setAccessibilityLabel(Some(&NSString::from_str(&format!(
            "{toggle_desc} ({count})"
        ))));
        holds(&button);

        let count_pill = static_cron_badge(
            mtm,
            &count.to_string(),
            None,
            NSColor::secondaryLabelColor(),
            NSColor::quaternaryLabelColor(),
        );
        let window_label = label(mtm, "Last hour", Tone::Secondary);
        holds(&window_label);

        fixed_width(
            horizontal(
                mtm,
                6.0,
                &[&button, &count_pill, &spacer(mtm), &window_label],
            ),
            self.row_width,
        )
    }

    fn inactive_session_row(
        &mut self,
        session: &InactiveSessionView,
        observed_at_ms: u64,
        state: &ViewState,
    ) -> Retained<NSStackView> {
        let mtm = self.mtm;
        let is_failure = session.is_failure_exit();
        let dot_color = if is_failure {
            NSColor::systemRedColor()
        } else {
            NSColor::tertiaryLabelColor()
        };
        let status_label = if is_failure { "Exited" } else { "Stopped" };
        let icon = project_icon_tile_with_dot(
            mtm,
            &session.project.name,
            status_label,
            dot_color,
            state.favicons.get(&session.project_dir),
        );

        let mut heading = session.project.name.clone();
        if let Some(script) = session.script.as_deref() {
            heading.push_str(" · ");
            heading.push_str(script);
        }
        let name = label(mtm, &heading, Tone::Strong);
        gives_way(&name, NAME_GIVES_WAY);
        let mut line1_views: Vec<Retained<NSView>> = vec![as_view(&name)];
        if let Some(branch) = &session.project.branch {
            let branch_text = label(mtm, &branch.display(), Tone::Secondary);
            gives_way(&branch_text, BRANCH_GIVES_WAY);
            if let Some(branch_icon) = icon_image("git-branch", 12.0, "Git branch") {
                let iv = NSImageView::imageViewWithImage(&branch_icon, mtm);
                iv.setContentTintColor(Some(&NSColor::secondaryLabelColor()));
                iv.setTranslatesAutoresizingMaskIntoConstraints(false);
                iv.widthAnchor()
                    .constraintEqualToConstant(12.0)
                    .setActive(true);
                iv.heightAnchor()
                    .constraintEqualToConstant(12.0)
                    .setActive(true);
                holds(&iv);
                line1_views.push(as_view(&horizontal(mtm, 3.0, &[&iv, &branch_text])));
            } else {
                line1_views.push(as_view(&branch_text));
            }
        }
        if let Some(folder) = session.shown_folder() {
            let folder_label = label(mtm, &format!("({folder})"), Tone::Secondary);
            gives_way(&folder_label, FOLDER_GIVES_WAY);
            line1_views.push(as_view(&folder_label));
        }
        let line1_refs: Vec<&NSView> = line1_views.iter().map(|v| &**v).collect();
        let line1 = horizontal(mtm, 6.0, &line1_refs);

        let status_text = session.status_text(observed_at_ms);
        let line2 = NSTextField::labelWithString(&NSString::from_str(&status_text), mtm);
        line2.setFont(Some(&NSFont::systemFontOfSize(12.0)));
        line2.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
        if is_failure {
            line2.setTextColor(Some(&NSColor::systemRedColor()));
        } else {
            line2.setTextColor(Some(&NSColor::secondaryLabelColor()));
        }
        gives_way(&line2, ADDRESS_GIVES_WAY);

        let middle = vertical(mtm, 3.0);
        middle.addArrangedSubview(&line1);
        middle.addArrangedSubview(&line2);

        let open_folder = self.icon_button(
            "folder-simple",
            15.0,
            24.0,
            &format!("Open {} in Finder", session.project.name),
            RowAction::RevealFolder(session.project_dir.clone()),
        );

        let key = relaunch_key(&session.project_dir, &session.relaunch);
        let launching = state
            .relaunching_sessions
            .get(&key)
            .is_some_and(|p| p.started_at.elapsed() < RELAUNCH_SAFETY_TIMEOUT);
        let can_relaunch = session.relaunch.can_relaunch();
        let start_btn = self.action_button(
            if launching { "Starting…" } else { "Start" },
            RowAction::RelaunchSession {
                project_dir: session.project_dir.clone(),
                relaunch: session.relaunch.clone(),
                title: heading.clone(),
            },
            None,
        );
        if !launching && let Some(play) = icon_image("play", 10.0, "Start") {
            start_btn.setImage(Some(&play));
            start_btn.setImagePosition(objc2_app_kit::NSCellImagePosition::ImageLeading);
        }
        start_btn.setControlSize(NSControlSize::Small);
        start_btn.setFont(Some(&NSFont::systemFontOfSize(12.0)));
        start_btn.setEnabled(!launching && can_relaunch);
        let start_tip = if can_relaunch {
            format!("Start {heading}")
        } else {
            format!("Cannot restart {heading} from menu: original command had custom arguments")
        };
        start_btn.setToolTip(Some(&NSString::from_str(&start_tip)));
        start_btn.setAccessibilityLabel(Some(&NSString::from_str(&start_tip)));

        let mut control_views: Vec<Retained<NSView>> = Vec::with_capacity(3);
        if let Some(log_file) = select_inactive_session_log(session, state.relaunch_logs.get(&key))
        {
            let log_btn = self.symbol_or_icon_button(
                "doc.text",
                "clock",
                14.0,
                22.0,
                &format!("View log for {heading}"),
                RowAction::OpenSessionLog {
                    title: heading.clone(),
                    log_file: log_file.to_string(),
                },
            );
            control_views.push(as_view(&log_btn));
        }
        control_views.push(as_view(&open_folder));
        control_views.push(as_view(&start_btn));
        let control_refs: Vec<&NSView> = control_views.iter().map(|v| &**v).collect();
        let controls = horizontal(mtm, 8.0, &control_refs);
        holds(&controls);

        fixed_width(
            horizontal(
                mtm,
                PROJECT_TILE_GAP,
                &[&icon, &middle, &spacer(mtm), &controls],
            ),
            self.row_width,
        )
    }

    fn row(
        &mut self,
        session: &SessionView,
        shows_cache: bool,
        observed_at_ms: u64,
        state: &ViewState,
    ) -> Retained<NSStackView> {
        let mtm = self.mtm;
        let mut title = session.title();
        if let Some(service) = &session.service {
            title.push_str(" · ");
            title.push_str(service);
        }
        if let Some(script) = &session.script {
            title.push_str(" · ");
            title.push_str(script);
        }
        let key = session_key(session);
        let expanded = state.expanded.contains(&key);
        let row = vertical(mtm, 4.0);
        let text_width = (self.row_width - PROJECT_TILE_BOX - PROJECT_TILE_GAP).max(200.0);

        let mut heading = session.project.name.clone();
        if let Some(service) = session
            .service
            .as_deref()
            .filter(|service| *service != session.project.name)
        {
            heading.push_str(" · ");
            heading.push_str(service);
        }
        if let Some(script) = &session.script {
            heading.push_str(" · ");
            heading.push_str(script);
        }
        // Texts give way to the badges and buttons, the branch first and
        // the name last, since the folder may be all that tells two rows
        // apart.
        let name = label(mtm, &heading, Tone::Strong);
        gives_way(&name, NAME_GIVES_WAY);
        let mut first: Vec<Retained<NSView>> = vec![as_view(&name)];
        if let Some(branch) = &session.project.branch {
            let branch_text = label(mtm, &branch.display(), Tone::Secondary);
            gives_way(&branch_text, BRANCH_GIVES_WAY);
            if let Some(branch_icon) = icon_image("git-branch", 12.0, "Git branch") {
                let iv = NSImageView::imageViewWithImage(&branch_icon, mtm);
                iv.setContentTintColor(Some(&NSColor::secondaryLabelColor()));
                iv.setTranslatesAutoresizingMaskIntoConstraints(false);
                iv.widthAnchor()
                    .constraintEqualToConstant(12.0)
                    .setActive(true);
                iv.heightAnchor()
                    .constraintEqualToConstant(12.0)
                    .setActive(true);
                holds(&iv);
                first.push(as_view(&horizontal(mtm, 3.0, &[&iv, &branch_text])));
            } else {
                first.push(as_view(&branch_text));
            }
        }
        if let Some(folder) = session.shown_folder() {
            let folder = label(mtm, &format!("({folder})"), Tone::Secondary);
            gives_way(&folder, FOLDER_GIVES_WAY);
            first.push(as_view(&folder));
        }
        let disclosure = self.icon_button(
            if expanded {
                "caret-down"
            } else {
                "caret-right"
            },
            11.0,
            16.0,
            &format!(
                "{} details for {}",
                if expanded { "Hide" } else { "Show" },
                title
            ),
            RowAction::ToggleDetails(key.clone()),
        );
        first.push(as_view(&disclosure));
        first.push(spacer(mtm));
        let managed = session
            .id
            .as_ref()
            .and_then(|id| state.managed_tunnels.get(id))
            .map(|(_, tunnel)| tunnel);
        let can_manage_tunnel = session.verified_preview().is_some()
            && session.id.is_some()
            && session.generation.is_some();

        if session.verified_preview().is_some()
            && let (Some(id), Some(generation)) = (session.id.clone(), session.generation)
        {
            let open = self.icon_button(
                "arrow-square-out",
                15.0,
                22.0,
                &format!("Open the preview of {title}"),
                RowAction::Resolve {
                    id: id.clone(),
                    generation,
                    then: UrlUse::Open,
                },
            );
            let qr = self.icon_button(
                "qr-code",
                15.0,
                22.0,
                &format!("Test {title} on phone"),
                RowAction::OpenPhone {
                    id: id.clone(),
                    generation,
                    title: title.clone(),
                },
            );
            let copy = self.icon_button(
                "copy",
                15.0,
                22.0,
                &format!("Copy the preview URL of {title}"),
                RowAction::Resolve {
                    id,
                    generation,
                    then: UrlUse::Copy,
                },
            );
            first.push(as_view(&open));
            first.push(as_view(&qr));
            first.push(as_view(&copy));
        }
        let reveal = self.icon_button(
            "folder-simple",
            15.0,
            22.0,
            &format!("Show the checkout folder of {title}"),
            RowAction::RevealFolder(session.project_dir.clone()),
        );
        first.push(as_view(&reveal));

        if let Some(log_file) = session.log_file.as_deref() {
            let log_btn = self.symbol_or_icon_button(
                "doc.text",
                "clock",
                14.0,
                22.0,
                &format!("View log for {title}"),
                RowAction::OpenSessionLog {
                    title: title.clone(),
                    log_file: log_file.to_string(),
                },
            );
            first.push(as_view(&log_btn));
        }

        if let Some(managed_tunnel) = managed {
            let sid = managed_tunnel.session_id.clone();
            let (text, symbol_name, description, accent) = match &managed_tunnel.phase {
                ManagedTunnelPhase::Starting => (
                    "Connecting…",
                    "arrows-clockwise",
                    "Opening tunnel for this session".to_string(),
                    false,
                ),
                ManagedTunnelPhase::Active | ManagedTunnelPhase::Reconnecting(_) => {
                    let dom = managed_tunnel.domain.as_deref().unwrap_or("tunnel");
                    if managed_tunnel.protected {
                        (
                            "Protected",
                            "lock-simple",
                            format!("Protected tunnel at {dom}. Click to show tunnel controls."),
                            true,
                        )
                    } else {
                        (
                            "Public",
                            "globe",
                            format!("Public tunnel at {dom}. Click to show tunnel controls."),
                            true,
                        )
                    }
                }
                ManagedTunnelPhase::Failed(_) => (
                    "Tunnel…",
                    "link-simple",
                    format!("Tunnel failed for {title}. Click to view details."),
                    false,
                ),
            };
            let pill = self.pill(text, &description, RowAction::ToggleTunnelCard(sid));
            if let Some(image) = icon_image(symbol_name, 12.0, text) {
                pill.setImage(Some(&image));
                pill.setImagePosition(objc2_app_kit::NSCellImagePosition::ImageLeading);
            }
            if accent {
                pill.setBezelColor(Some(&NSColor::controlAccentColor()));
            }
            first.push(as_view(&pill));
        } else if let Some(tunnel) = &session.tunnel {
            let domain = tunnel.domain.as_deref().unwrap_or("an unreadable domain");
            let (text, symbol_name, description) = match tunnel.access {
                TunnelAccess::Protected => (
                    "Protected",
                    "lock-simple",
                    format!("Tunnel at {domain} that needs its access token"),
                ),
                TunnelAccess::Public => (
                    "Public",
                    "globe",
                    format!("Public tunnel at {domain} that anyone can open"),
                ),
                TunnelAccess::Unknown => (
                    "Tunnel",
                    "globe",
                    format!("Tunnel at {domain}, with access this LPM version can't describe"),
                ),
            };
            let pill = self.pill(text, &description, RowAction::ToggleDetails(key.clone()));
            if let Some(image) = icon_image(symbol_name, 12.0, text) {
                pill.setImage(Some(&image));
                pill.setImagePosition(objc2_app_kit::NSCellImagePosition::ImageLeading);
            }
            first.push(as_view(&pill));
        } else if can_manage_tunnel
            && let (Some(id), Some(generation)) = (session.id.clone(), session.generation)
        {
            let pill = self.pill(
                "Tunnel…",
                &format!("Start an LPM tunnel for {title}"),
                RowAction::ToggleTunnelPrompt { id, generation },
            );
            if let Some(image) = icon_image("link-simple", 12.0, "Tunnel") {
                pill.setImage(Some(&image));
                pill.setImagePosition(objc2_app_kit::NSCellImagePosition::ImageLeading);
            }
            first.push(as_view(&pill));
        }
        if session.local_origin
            && let (Some(id), Some(generation), Some(identity)) = (
                session.id.clone(),
                session.generation,
                session.lpm_identity.clone(),
            )
        {
            let is_stopping = state.is_stopping_controller(session.lpm_pid, &identity);
            let shared = session.shared_controller_sessions > 1;
            let stop_desc = match (is_stopping, shared) {
                (true, true) => {
                    format!(
                        "Stopping all {} sessions…",
                        session.shared_controller_sessions
                    )
                }
                (true, false) => format!("Stopping {title}…"),
                (false, true) => format!(
                    "Stop all {} sessions from this command",
                    session.shared_controller_sessions
                ),
                (false, false) => format!("Stop {title}"),
            };
            let stop = self.symbol_or_icon_button(
                "stop.fill",
                "x-circle",
                12.0,
                22.0,
                &stop_desc,
                RowAction::StopSession {
                    target: StopSessionTarget {
                        id,
                        generation,
                        expected_pid: session.lpm_pid,
                        expected_identity: identity,
                        expected_controller_sessions: session.shared_controller_sessions.max(1),
                    },
                    title: title.clone(),
                },
            );
            let stop_tint = if is_stopping {
                NSColor::tertiaryLabelColor()
            } else {
                NSColor::systemRedColor()
            };
            stop.setContentTintColor(Some(&stop_tint));
            stop.setEnabled(!is_stopping);
            first.push(as_view(&stop));
        }
        let first_refs: Vec<&NSView> = first.iter().map(|view| &**view).collect();

        let address = label(mtm, &session.display_address(), Tone::Secondary);
        gives_way(&address, ADDRESS_GIVES_WAY);
        let mut second: Vec<Retained<NSView>> = Vec::with_capacity(4);
        if session.state != SessionState::Ready {
            let state_label = label(mtm, session.state.label(), Tone::Warning);
            holds(&state_label);
            second.push(as_view(&state_label));
        }
        second.push(as_view(&address));
        for badge in row_badges(session, shows_cache).into_iter().take(2) {
            let pill = self.pill(
                &badge.text,
                &badge.description,
                RowAction::ToggleDetails(key.clone()),
            );
            second.push(as_view(&pill));
        }
        let second_refs: Vec<&NSView> = second.iter().map(|view| &**view).collect();

        let text_lines = vertical(mtm, 4.0);
        text_lines.addArrangedSubview(&fixed_width(horizontal(mtm, 6.0, &first_refs), text_width));
        text_lines.addArrangedSubview(&fixed_width(horizontal(mtm, 6.0, &second_refs), text_width));

        let icon = project_icon_tile(
            mtm,
            &session.project.name,
            session.state,
            state.favicons.get(&session.project_dir),
        );
        let summary = RowSummary::new(mtm, self.register(RowAction::ToggleDetails(key)));
        summary.addArrangedSubview(&fixed_width(
            horizontal(mtm, PROJECT_TILE_GAP, &[&icon, &text_lines]),
            self.row_width,
        ));
        row.addArrangedSubview(&summary);

        if let (Some(id), Some(generation)) = (session.id.as_ref(), session.generation) {
            if state
                .tunnel_prompt_for
                .as_ref()
                .is_some_and(|(pid, pgen)| pid == id && *pgen == generation)
                && managed.is_none()
            {
                row.addArrangedSubview(&self.tunnel_prompt_card(id, generation, &title));
            }
            if let Some(managed_tunnel) = managed
                && state.expanded_tunnel_cards.contains(id)
            {
                row.addArrangedSubview(&self.managed_tunnel_card(managed_tunnel, generation));
            }
        }

        if expanded {
            row.addArrangedSubview(&session_detail_card(
                mtm,
                session,
                observed_at_ms,
                self.row_width,
            ));
        }
        row
    }

    fn tunnel_prompt_card(
        &mut self,
        id: &DevSessionId,
        generation: u64,
        title: &str,
    ) -> Retained<NSView> {
        let mtm = self.mtm;
        let inner_width = (self.row_width - 26.0).max(200.0);
        let content = vertical(mtm, 8.0);
        content.addArrangedSubview(&label(
            mtm,
            &format!("Start tunnel for {title}"),
            Tone::Strong,
        ));
        content.addArrangedSubview(&wrapping_to(
            mtm,
            "Protected tunnels require a per-session access token. Captured requests (headers and bodies) are saved in this project's .lpm/inspector.db.",
            Tone::Secondary,
            inner_width,
        ));

        let start_protected = self.action_button(
            "Start Protected",
            RowAction::StartManagedTunnel {
                id: id.clone(),
                generation,
                public: false,
            },
            None,
        );
        start_protected.setBezelColor(Some(&NSColor::controlAccentColor()));
        let start_public = self.action_button(
            "Start Public",
            RowAction::StartManagedTunnel {
                id: id.clone(),
                generation,
                public: true,
            },
            None,
        );
        let cancel = self.action_button(
            "Cancel",
            RowAction::ToggleTunnelPrompt {
                id: id.clone(),
                generation,
            },
            None,
        );
        content.addArrangedSubview(&fixed_width(
            horizontal(
                mtm,
                6.0,
                &[&start_protected, &start_public, &spacer(mtm), &cancel],
            ),
            inner_width,
        ));

        card_box(mtm, &content, self.row_width)
    }

    fn managed_tunnel_card(
        &mut self,
        tunnel: &ManagedTunnel,
        session_generation: u64,
    ) -> Retained<NSView> {
        let mtm = self.mtm;
        let inner_width = (self.row_width - 26.0).max(200.0);
        let content = vertical(mtm, 8.0);

        match &tunnel.phase {
            ManagedTunnelPhase::Starting => {
                let heading = label(mtm, "Starting tunnel…", Tone::Strong);
                let cancel = self.action_button(
                    "Cancel",
                    RowAction::StopManagedTunnel(tunnel.session_id.clone()),
                    None,
                );
                content.addArrangedSubview(&fixed_width(
                    horizontal(mtm, 8.0, &[&heading, &spacer(mtm), &cancel]),
                    inner_width,
                ));
                content.addArrangedSubview(&wrapping_to(
                    mtm,
                    "Connecting to the LPM relay and starting the local Inspector…",
                    Tone::Secondary,
                    inner_width,
                ));
            }
            ManagedTunnelPhase::Active | ManagedTunnelPhase::Reconnecting(_) => {
                let is_reconnecting = matches!(tunnel.phase, ManagedTunnelPhase::Reconnecting(_));
                let domain_text = tunnel.domain.as_deref().unwrap_or(if is_reconnecting {
                    "Reconnecting tunnel…"
                } else {
                    "Tunnel active"
                });
                let domain_label = label(mtm, domain_text, Tone::Strong);
                gives_way(&domain_label, NAME_GIVES_WAY);
                let status_label = label(
                    mtm,
                    if is_reconnecting {
                        "Reconnecting…"
                    } else {
                        "Live"
                    },
                    if is_reconnecting {
                        Tone::Warning
                    } else {
                        Tone::Secondary
                    },
                );
                holds(&status_label);
                content.addArrangedSubview(&fixed_width(
                    horizontal(mtm, 8.0, &[&domain_label, &spacer(mtm), &status_label]),
                    inner_width,
                ));

                let req_field = label(mtm, &format_request_count(tunnel.requests), Tone::Secondary);
                let mut metrics: Vec<Retained<NSView>> = vec![as_view(&req_field)];
                let mut error_button: Option<Retained<NSButton>> = None;
                let mut error_label: Option<Retained<NSTextField>> = None;
                if tunnel.server_errors > 0 {
                    let err_text = format_error_count(tunnel.server_errors);
                    if tunnel.error_inspector_url().is_some() {
                        let err_btn = self.pill(
                            &err_text,
                            "Open the latest 5xx server error in the local Inspector",
                            RowAction::OpenLatestTunnelError(tunnel.session_id.clone()),
                        );
                        err_btn.setBezelColor(Some(&NSColor::systemRedColor()));
                        metrics.push(as_view(&err_btn));
                        error_button = Some(err_btn);
                    } else {
                        let field = label(mtm, &err_text, Tone::Warning);
                        metrics.push(as_view(&field));
                        error_label = Some(field);
                    }
                }
                let mut ws_field: Option<Retained<NSTextField>> = None;
                if tunnel.open_websockets > 0 {
                    let field = label(
                        mtm,
                        &format_ws_count(tunnel.open_websockets),
                        Tone::Secondary,
                    );
                    metrics.push(as_view(&field));
                    ws_field = Some(field);
                }
                metrics.push(spacer(mtm));
                let metric_refs: Vec<&NSView> = metrics.iter().map(|v| &**v).collect();
                content.addArrangedSubview(&fixed_width(
                    horizontal(mtm, 6.0, &metric_refs),
                    inner_width,
                ));
                self.live_tunnels.insert(
                    tunnel.session_id.clone(),
                    LiveTunnelWidgets {
                        requests: req_field,
                        error_button,
                        error_label,
                        websockets: ws_field,
                    },
                );

                let stop = self.action_button(
                    "Stop tunnel",
                    RowAction::StopManagedTunnel(tunnel.session_id.clone()),
                    None,
                );
                stop.setHasDestructiveAction(true);
                let mut actions: Vec<Retained<NSView>> = vec![as_view(&stop), spacer(mtm)];
                if !is_reconnecting && let Some(url) = tunnel.tunnel_url.as_ref() {
                    let copy = self.action_button(
                        "Copy URL",
                        RowAction::CopyDirect {
                            text: url.clone(),
                            notice: None,
                            secret: false,
                        },
                        None,
                    );
                    actions.push(as_view(&copy));
                }
                if let Some(inspector_url) = tunnel.inspector_url.as_ref() {
                    let open_inspector = self.action_button(
                        "Open Inspector ↗",
                        RowAction::OpenInspectorUrl(inspector_url.clone()),
                        None,
                    );
                    open_inspector
                        .setAccessibilityLabel(Some(&NSString::from_str("Open Inspector")));
                    open_inspector.setBezelColor(Some(&NSColor::controlAccentColor()));
                    actions.push(as_view(&open_inspector));
                }
                let action_refs: Vec<&NSView> = actions.iter().map(|v| &**v).collect();
                content.addArrangedSubview(&fixed_width(
                    horizontal(mtm, 6.0, &action_refs),
                    inner_width,
                ));

                if !is_reconnecting
                    && tunnel.protected
                    && let Some(access_url) = tunnel.access_url.as_ref()
                {
                    let note = label(mtm, "Protected · token required", Tone::Secondary);
                    gives_way(&note, NAME_GIVES_WAY);
                    let copy_access = self.action_button(
                        "Copy access link",
                        RowAction::CopyDirect {
                            text: access_url.clone(),
                            notice: Some("Copied protected tunnel access link".to_string()),
                            secret: true,
                        },
                        None,
                    );
                    content.addArrangedSubview(&fixed_width(
                        horizontal(mtm, 6.0, &[&note, &spacer(mtm), &copy_access]),
                        inner_width,
                    ));
                }

                for warning in &tunnel.capture_warnings {
                    content.addArrangedSubview(&wrapping_to(
                        mtm,
                        warning,
                        Tone::Warning,
                        inner_width,
                    ));
                }
            }
            ManagedTunnelPhase::Failed(failure) => {
                let heading = match failure {
                    TunnelFailure::UpgradeToPro { .. } => "Pro plan required for tunnels",
                    TunnelFailure::BillingInactive { .. } => "Billing subscription inactive",
                    TunnelFailure::AuthRequired { .. } => "Sign in required",
                    TunnelFailure::Other { .. } if tunnel.was_active => "Tunnel stopped",
                    TunnelFailure::Other { .. } => "Could not start tunnel",
                };
                content.addArrangedSubview(&label(mtm, heading, Tone::Strong));
                content.addArrangedSubview(&wrapping_to(
                    mtm,
                    failure.message(),
                    Tone::Secondary,
                    inner_width,
                ));

                let mut buttons: Vec<Retained<NSView>> = Vec::with_capacity(3);
                match failure {
                    TunnelFailure::UpgradeToPro { pricing_url, .. } => {
                        let upgrade = self.action_button(
                            "Upgrade to Pro ↗",
                            RowAction::OpenExternalUrl(pricing_url),
                            None,
                        );
                        upgrade.setAccessibilityLabel(Some(&NSString::from_str("Upgrade to Pro")));
                        upgrade.setBezelColor(Some(&NSColor::controlAccentColor()));
                        buttons.push(as_view(&upgrade));
                    }
                    TunnelFailure::BillingInactive { billing_url, .. } => {
                        let billing = self.action_button(
                            "Manage billing ↗",
                            RowAction::OpenExternalUrl(billing_url),
                            None,
                        );
                        billing.setAccessibilityLabel(Some(&NSString::from_str("Manage billing")));
                        billing.setBezelColor(Some(&NSColor::controlAccentColor()));
                        buttons.push(as_view(&billing));
                    }
                    TunnelFailure::AuthRequired { .. } => {
                        let copy_login = self.action_button(
                            "Copy lpm login",
                            RowAction::CopyDirect {
                                text: "lpm login".to_string(),
                                notice: None,
                                secret: false,
                            },
                            None,
                        );
                        buttons.push(as_view(&copy_login));
                    }
                    TunnelFailure::Other { .. } if failure.is_retryable() => {
                        let retry = self.action_button(
                            "Retry",
                            RowAction::StartManagedTunnel {
                                id: tunnel.session_id.clone(),
                                generation: session_generation,
                                public: !tunnel.protected,
                            },
                            None,
                        );
                        buttons.push(as_view(&retry));
                    }
                    TunnelFailure::Other { .. } => {}
                }
                buttons.push(spacer(mtm));
                let dismiss = self.action_button(
                    "Dismiss",
                    RowAction::DismissTunnelFailure(tunnel.session_id.clone()),
                    None,
                );
                buttons.push(as_view(&dismiss));
                let refs: Vec<&NSView> = buttons.iter().map(|v| &**v).collect();
                content.addArrangedSubview(&fixed_width(horizontal(mtm, 6.0, &refs), inner_width));
            }
        }

        card_box(mtm, &content, self.row_width)
    }

    fn phone_view(&mut self, phone: &PhoneViewState, state: &ViewState) -> Retained<NSStackView> {
        let mtm = self.mtm;
        let container = vertical(mtm, 10.0);

        let back = self.action_button("← Back", RowAction::ClosePhone, Some("\u{1b}"));
        back.setAccessibilityLabel(Some(&NSString::from_str("Back")));
        let heading = label(mtm, "Test on phone", Tone::Strong);
        container.addArrangedSubview(&full_width(horizontal(
            mtm,
            8.0,
            &[&back, &heading, &spacer(mtm)],
        )));
        container.addArrangedSubview(&wrapping(mtm, &phone.plan.title, Tone::Secondary));

        let managed_entry = state
            .managed_tunnels
            .get(&phone.plan.session_id)
            .map(|(_, t)| t);
        let active_managed_tunnel =
            managed_entry.filter(|t| matches!(t.phase, ManagedTunnelPhase::Active));

        let mut destinations = phone.plan.destinations.clone();
        if let Some(managed) = active_managed_tunnel
            && let (Some(domain), Some(tunnel_url)) =
                (managed.domain.as_ref(), managed.tunnel_url.as_ref())
            && !destinations.iter().any(|d| d.url == *tunnel_url)
        {
            let (label, access, requires_tunnel_token) = if managed.protected {
                (
                    "Protected tunnel".to_string(),
                    PhoneAccess::ProtectedTunnel {
                        domain: domain.clone(),
                    },
                    true,
                )
            } else {
                (
                    "Public tunnel".to_string(),
                    PhoneAccess::PublicTunnel {
                        domain: domain.clone(),
                    },
                    false,
                )
            };
            destinations.push(PhoneDestination {
                label,
                url: tunnel_url.clone(),
                access,
                https_trust_hint: HttpsTrustHint::None,
                requires_tunnel_token,
            });
        }

        if destinations.is_empty() {
            let headline = if phone.plan.loopback_only {
                "This server only listens on this Mac (localhost), so a phone can't reach it directly."
            } else {
                "No reachable local network address was found for this server right now."
            };
            container.addArrangedSubview(&wrapping(mtm, headline, Tone::Primary));

            match managed_entry.map(|t| (&t.phase, t.protected)) {
                Some((ManagedTunnelPhase::Starting, protected)) => {
                    let msg = if protected {
                        "Starting protected tunnel…"
                    } else {
                        "Starting public tunnel…"
                    };
                    let status = label(mtm, msg, Tone::Secondary);
                    let cancel = self.action_button(
                        "Cancel",
                        RowAction::StopManagedTunnel(phone.plan.session_id.clone()),
                        None,
                    );
                    container.addArrangedSubview(&full_width(horizontal(
                        mtm,
                        8.0,
                        &[&status, &spacer(mtm), &cancel],
                    )));
                }
                Some((ManagedTunnelPhase::Reconnecting(_), _)) => {
                    let status = label(mtm, "Tunnel is reconnecting…", Tone::Warning);
                    let stop = self.action_button(
                        "Stop tunnel",
                        RowAction::StopManagedTunnel(phone.plan.session_id.clone()),
                        None,
                    );
                    container.addArrangedSubview(&full_width(horizontal(
                        mtm,
                        8.0,
                        &[&status, &spacer(mtm), &stop],
                    )));
                }
                _ => {
                    let start_tunnel = self.action_button(
                        "Start Protected Tunnel",
                        RowAction::StartManagedTunnel {
                            id: phone.plan.session_id.clone(),
                            generation: phone.plan.generation,
                            public: false,
                        },
                        None,
                    );
                    start_tunnel.setBezelColor(Some(&NSColor::controlAccentColor()));
                    container.addArrangedSubview(&start_tunnel);
                }
            }

            if let Some(cmd) = phone.plan.network_hint_command.as_deref() {
                container.addArrangedSubview(&wrapping(
                    mtm,
                    "Or restart with local network access for same Wi-Fi:",
                    Tone::Secondary,
                ));
                let cmd_label = label(mtm, cmd, Tone::Strong);
                let copy = self.action_button(
                    "Copy command",
                    RowAction::CopyDirect {
                        text: cmd.to_string(),
                        notice: None,
                        secret: false,
                    },
                    None,
                );
                container.addArrangedSubview(&full_width(horizontal(
                    mtm,
                    8.0,
                    &[&cmd_label, &spacer(mtm), &copy],
                )));
            }
            return container;
        }

        let selected = phone
            .selected_url
            .as_deref()
            .and_then(|url| destinations.iter().position(|d| d.url == url))
            .unwrap_or_else(|| phone.selected.min(destinations.len().saturating_sub(1)));

        if destinations.len() > 1 {
            // Pack pills by measured intrinsic width against `LINE_WIDTH - PILL_GAP`
            // (reserving the trailing spacer's gap) and cap any single pill to `row_budget`.
            const PILL_GAP: CGFloat = 6.0;
            let row_budget = LINE_WIDTH - PILL_GAP;
            let mut current_row: Vec<Retained<NSView>> = Vec::new();
            let mut current_width: CGFloat = 0.0;
            for (idx, dest) in destinations.iter().enumerate() {
                let is_selected = idx == selected;
                let text = if is_selected {
                    format!("● {}", dest.label)
                } else {
                    dest.label.clone()
                };
                let description = if is_selected {
                    format!("Selected: {}, {}", dest.label, dest.url)
                } else {
                    format!("{}, {}", dest.label, dest.url)
                };
                let pill = self.pill(
                    &text,
                    &description,
                    RowAction::SelectPhoneDestination {
                        index: idx,
                        url: dest.url.clone(),
                    },
                );
                let measured_width = pill.intrinsicContentSize().width;
                let pill_width = measured_width.min(row_budget);
                if measured_width > row_budget {
                    pill.widthAnchor()
                        .constraintLessThanOrEqualToConstant(row_budget)
                        .setActive(true);
                }
                let needed = if current_row.is_empty() {
                    pill_width
                } else {
                    current_width + PILL_GAP + pill_width
                };
                if !current_row.is_empty() && needed > row_budget {
                    current_row.push(spacer(mtm));
                    let refs: Vec<&NSView> = current_row.iter().map(|v| &**v).collect();
                    container.addArrangedSubview(&full_width(horizontal(mtm, PILL_GAP, &refs)));
                    current_row.clear();
                    current_width = 0.0;
                }
                if !current_row.is_empty() {
                    current_width += PILL_GAP;
                }
                current_width += pill_width;
                current_row.push(as_view(&pill));
            }
            if !current_row.is_empty() {
                current_row.push(spacer(mtm));
                let refs: Vec<&NSView> = current_row.iter().map(|v| &**v).collect();
                container.addArrangedSubview(&full_width(horizontal(mtm, PILL_GAP, &refs)));
            }
        }

        if let Some(dest) = destinations.get(selected) {
            let owned_access_url = active_managed_tunnel
                .filter(|t| t.protected && t.tunnel_url.as_deref() == Some(dest.url.as_str()))
                .and_then(|t| t.access_url.as_deref());
            let (qr_target_url, qr_a11y_label, cacheable) = if state.phone_reveal_token
                && let Some(access_url) = owned_access_url
            {
                (
                    access_url,
                    "QR code for the protected tunnel access link".to_string(),
                    false,
                )
            } else {
                (dest.url.as_str(), format!("QR code for {}", dest.url), true)
            };

            if let Some(qr_view) = qr_image_view(mtm, qr_target_url, &qr_a11y_label, cacheable) {
                container.addArrangedSubview(&full_width(horizontal(
                    mtm,
                    0.0,
                    &[&spacer(mtm), &qr_view, &spacer(mtm)],
                )));
            } else {
                container.addArrangedSubview(&wrapping(
                    mtm,
                    "Could not render the QR code for this URL.",
                    Tone::Warning,
                ));
            }

            let url_label = label(mtm, &dest.url, Tone::Strong);
            gives_way(&url_label, NAME_GIVES_WAY);
            let copy = self.action_button(
                "Copy URL",
                RowAction::CopyDirect {
                    text: dest.url.clone(),
                    notice: None,
                    secret: false,
                },
                None,
            );
            container.addArrangedSubview(&full_width(horizontal(
                mtm,
                8.0,
                &[&url_label, &spacer(mtm), &copy],
            )));

            if owned_access_url.is_some() {
                let toggle_label = if state.phone_reveal_token {
                    "Hide access token in QR"
                } else {
                    "Include access token in QR"
                };
                let toggle = self.action_button(toggle_label, RowAction::TogglePhoneTokenQr, None);
                container.addArrangedSubview(&toggle);
                if state.phone_reveal_token {
                    container.addArrangedSubview(&wrapping(
                        mtm,
                        "Caution: anyone who scans this QR code gains access to your local server. It clears when you leave this view.",
                        Tone::Warning,
                    ));
                }
            }

            let access_summary = match &dest.access {
                PhoneAccess::PublicTunnel { domain } => {
                    format!("Public tunnel at {domain} · Works on any network.")
                }
                PhoneAccess::ProtectedTunnel { domain } => {
                    format!("Protected tunnel at {domain} · Requires the tunnel's access token.")
                }
                PhoneAccess::UnknownTunnel { domain } => {
                    format!(
                        "Tunnel at {domain} · Access mode could not be determined by this LPM version."
                    )
                }
                PhoneAccess::Lan {
                    interface_name,
                    interface_type,
                    ..
                } => format!(
                    "Local network via {interface_type} ({interface_name}) · Same Wi-Fi required."
                ),
            };
            container.addArrangedSubview(&wrapping(mtm, &access_summary, Tone::Secondary));

            if matches!(dest.access, PhoneAccess::UnknownTunnel { .. }) {
                container.addArrangedSubview(&wrapping(
                    mtm,
                    "This tunnel may be public or protected; update LPM to inspect its access policy.",
                    Tone::Warning,
                ));
            }
            if dest.requires_tunnel_token
                && !(state.phone_reveal_token && owned_access_url.is_some())
            {
                container.addArrangedSubview(&wrapping(
                    mtm,
                    "This QR opens the tunnel hostname only; visitors still need the tunnel's access token.",
                    Tone::Warning,
                ));
            }
            match dest.https_trust_hint {
                HttpsTrustHint::LpmCa => {
                    container.addArrangedSubview(&wrapping(
                        mtm,
                        "Phone trust unverified: your phone must trust LPM's local HTTPS certificate.",
                        Tone::Warning,
                    ));
                    let guide = self.action_button(
                        "HTTPS setup guide ↗",
                        RowAction::OpenExternalUrl(HTTPS_TRUST_DOCS_URL),
                        None,
                    );
                    guide.setAccessibilityLabel(Some(&NSString::from_str("HTTPS setup guide")));
                    container.addArrangedSubview(&guide);
                }
                HttpsTrustHint::CustomServer => {
                    container.addArrangedSubview(&wrapping(
                        mtm,
                        "Phone trust unverified: your phone must trust this server's HTTPS certificate.",
                        Tone::Warning,
                    ));
                }
                HttpsTrustHint::None => {}
            }
        }

        for warning in &phone.plan.warnings {
            container.addArrangedSubview(&wrapping(mtm, warning, Tone::Warning));
        }

        container
    }

    fn action_button(
        &mut self,
        title: &str,
        action: RowAction,
        key_equivalent: Option<&str>,
    ) -> Retained<NSButton> {
        let tag = self.register(action);
        // SAFETY: the target implements rowAction: and outlives the button.
        let button = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str(title),
                Some(self.target),
                Some(sel!(rowAction:)),
                self.mtm,
            )
        };
        button.setTag(tag);
        if let Some(key) = key_equivalent {
            button.setKeyEquivalent(&NSString::from_str(key));
            button.setKeyEquivalentModifierMask(NSEventModifierFlags::empty());
        }
        holds(&button);
        button
    }

    fn scrolling(&mut self, rows: &NSStackView, scrolls: bool) -> Retained<NSView> {
        if !scrolls {
            return as_view(rows);
        }
        let scroll = NSScrollView::new(self.mtm);
        scroll.setScrollerStyle(self.scroller_style);
        scroll.setHasVerticalScroller(true);
        scroll.setDrawsBackground(false);
        scroll.setTranslatesAutoresizingMaskIntoConstraints(false);
        let document = FlippedView::new(self.mtm);
        document.setTranslatesAutoresizingMaskIntoConstraints(false);
        rows.setTranslatesAutoresizingMaskIntoConstraints(false);
        document.addSubview(rows);
        for (row_edge, document_edge) in [
            (rows.leadingAnchor(), document.leadingAnchor()),
            (rows.trailingAnchor(), document.trailingAnchor()),
        ] {
            row_edge
                .constraintEqualToAnchor(&document_edge)
                .setActive(true);
        }
        rows.topAnchor()
            .constraintEqualToAnchor(&document.topAnchor())
            .setActive(true);
        rows.bottomAnchor()
            .constraintEqualToAnchor(&document.bottomAnchor())
            .setActive(true);
        scroll.setDocumentView(Some(&document));
        let clip = scroll.contentView();
        document
            .leadingAnchor()
            .constraintEqualToAnchor(&clip.leadingAnchor())
            .setActive(true);
        document
            .trailingAnchor()
            .constraintEqualToAnchor(&clip.trailingAnchor())
            .setActive(true);
        document
            .topAnchor()
            .constraintEqualToAnchor(&clip.topAnchor())
            .setActive(true);
        scroll
            .heightAnchor()
            .constraintEqualToConstant(MAX_ROWS_HEIGHT)
            .setActive(true);
        scroll
            .widthAnchor()
            .constraintEqualToConstant(LINE_WIDTH)
            .setActive(true);
        let view = as_view(&scroll);
        self.scroll = Some(scroll);
        view
    }

    fn footer(&mut self, state: &ViewState) -> Retained<NSStackView> {
        let summary_label = label(self.mtm, &tab_summary_text(state), Tone::Secondary);
        gives_way(&summary_label, ADDRESS_GIVES_WAY);
        self.summary = Some(summary_label.clone());
        let refresh = self.text_button(tab_refresh_title(state), sel!(refreshSessions:), "r");
        holds(&refresh);
        self.refresh_button = Some(refresh.clone());
        let quit = self.text_button("Quit", sel!(quitMenu:), "q");
        holds(&quit);
        full_width(horizontal(
            self.mtm,
            8.0,
            &[&summary_label, &spacer(self.mtm), &refresh, &quit],
        ))
    }

    fn register(&mut self, action: RowAction) -> isize {
        self.actions.push(action);
        action_tag(self.epoch, self.actions.len() - 1)
    }

    fn icon_button(
        &mut self,
        icon_name: &str,
        icon_size: CGFloat,
        button_size: CGFloat,
        description: &str,
        action: RowAction,
    ) -> Retained<NSButton> {
        let tag = self.register(action);
        let button = match icon_image(icon_name, icon_size, description) {
            // SAFETY: the target implements rowAction: and outlives the button.
            Some(image) => unsafe {
                NSButton::buttonWithImage_target_action(
                    &image,
                    Some(self.target),
                    Some(sel!(rowAction:)),
                    self.mtm,
                )
            },
            // SAFETY: as above.
            None => unsafe {
                NSButton::buttonWithTitle_target_action(
                    &NSString::from_str(description),
                    Some(self.target),
                    Some(sel!(rowAction:)),
                    self.mtm,
                )
            },
        };
        button.setBordered(false);
        button.setImageScaling(NSImageScaling::ScaleProportionallyDown);
        button.setContentTintColor(Some(&NSColor::secondaryLabelColor()));
        button.setTranslatesAutoresizingMaskIntoConstraints(false);
        button
            .widthAnchor()
            .constraintEqualToConstant(button_size)
            .setActive(true);
        button
            .heightAnchor()
            .constraintEqualToConstant(button_size)
            .setActive(true);
        button.setTag(tag);
        button.setToolTip(Some(&NSString::from_str(description)));
        button.setAccessibilityLabel(Some(&NSString::from_str(description)));
        holds(&button);
        button
    }

    fn symbol_or_icon_button(
        &mut self,
        sf_symbol: &str,
        fallback_icon: &str,
        icon_size: CGFloat,
        button_size: CGFloat,
        description: &str,
        action: RowAction,
    ) -> Retained<NSButton> {
        let tag = self.register(action);
        let image = cached_system_symbol(sf_symbol)
            .or_else(|| icon_image(fallback_icon, icon_size, description));
        let button = match image {
            // SAFETY: the target implements rowAction: and outlives the button.
            Some(img) => unsafe {
                NSButton::buttonWithImage_target_action(
                    &img,
                    Some(self.target),
                    Some(sel!(rowAction:)),
                    self.mtm,
                )
            },
            // SAFETY: as above.
            None => unsafe {
                NSButton::buttonWithTitle_target_action(
                    &NSString::from_str(description),
                    Some(self.target),
                    Some(sel!(rowAction:)),
                    self.mtm,
                )
            },
        };
        button.setBordered(false);
        button.setImageScaling(NSImageScaling::ScaleProportionallyDown);
        button.setContentTintColor(Some(&NSColor::secondaryLabelColor()));
        button.setTranslatesAutoresizingMaskIntoConstraints(false);
        button
            .widthAnchor()
            .constraintEqualToConstant(button_size)
            .setActive(true);
        button
            .heightAnchor()
            .constraintEqualToConstant(button_size)
            .setActive(true);
        button.setTag(tag);
        button.setToolTip(Some(&NSString::from_str(description)));
        button.setAccessibilityLabel(Some(&NSString::from_str(description)));
        holds(&button);
        button
    }

    fn pill(&mut self, text: &str, description: &str, action: RowAction) -> Retained<NSButton> {
        let tag = self.register(action);
        // SAFETY: the target implements rowAction: and outlives the button.
        let button = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str(text),
                Some(self.target),
                Some(sel!(rowAction:)),
                self.mtm,
            )
        };
        button.setBezelStyle(NSBezelStyle::Badge);
        button.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        button.setTag(tag);
        holds(&button);
        button.setToolTip(Some(&NSString::from_str(description)));
        button.setAccessibilityLabel(Some(&NSString::from_str(description)));
        button
    }

    fn text_button(
        &self,
        title: &str,
        action: objc2::runtime::Sel,
        key: &str,
    ) -> Retained<NSButton> {
        // SAFETY: the target implements the action and outlives the button.
        let button = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str(title),
                Some(self.target),
                Some(action),
                self.mtm,
            )
        };
        button.setKeyEquivalent(&NSString::from_str(key));
        button.setKeyEquivalentModifierMask(NSEventModifierFlags::Command);
        button
    }
}

struct Badge {
    text: String,
    description: String,
}

/// Up to two labels for the second line: network reach first, then the
/// cache, with a cache problem never dropped for a routine label.
fn row_badges(session: &SessionView, shows_cache: bool) -> Vec<Badge> {
    let mut badges = Vec::with_capacity(2);
    if let Some(lan) = session.lan {
        badges.push(Badge {
            text: "LAN".to_string(),
            description: match lan {
                LanAccess::Lpm { port, .. } => {
                    format!("LPM serves this session to the local network on port {port}")
                }
                LanAccess::Server => {
                    "The server listens on the network, so the local network can reach it"
                        .to_string()
                }
            },
        });
    }
    if let Some(cache) = session.cache.as_ref().filter(|_| shows_cache) {
        let badge = Badge {
            text: cache.label().to_string(),
            description: cache.explanation(),
        };
        if cache.needs_attention() {
            badges.insert(0, badge);
        } else {
            badges.push(badge);
        }
    }
    badges
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DetailValueStyle {
    Primary,
    Secondary,
    Monospace,
    Ready,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionDetailRow {
    label: &'static str,
    value: String,
    style: DetailValueStyle,
    tooltip: Option<String>,
}

fn session_detail_rows(session: &SessionView, observed_at_ms: u64) -> Vec<SessionDetailRow> {
    let now = now_ms();
    let scanned = ago(now, observed_at_ms);
    let mut rows = Vec::with_capacity(10);

    let (status_text, status_style) = match (session.state, session.readiness, session.ready_at_ms)
    {
        (SessionState::Ready, Some(ReadinessEvidence::ReadinessCheck), Some(at)) => (
            format!("Ready {} · verified {scanned}", ago(now, at)),
            DetailValueStyle::Ready,
        ),
        (SessionState::Ready, Some(ReadinessEvidence::Listener), Some(at)) => (
            format!("Listening since {} · verified {scanned}", ago(now, at)),
            DetailValueStyle::Ready,
        ),
        (SessionState::Ready, _, Some(at)) => (
            format!("Ready since {} · verified {scanned}", ago(now, at)),
            DetailValueStyle::Ready,
        ),
        (SessionState::Ready, _, None) => (
            format!("Ready · verified {scanned}"),
            DetailValueStyle::Ready,
        ),
        (SessionState::NotListening, _, _) => (
            format!("Port closed · dev process running ({scanned})"),
            DetailValueStyle::Warning,
        ),
        (SessionState::Unverified, _, _) => (
            format!("Unverified · listener table unreadable ({scanned})"),
            DetailValueStyle::Warning,
        ),
    };
    rows.push(SessionDetailRow {
        label: "Status",
        value: status_text,
        style: status_style,
        tooltip: None,
    });

    let folder = crate::label::sanitize_path_label(&session.project_dir);
    rows.push(SessionDetailRow {
        label: "Folder",
        value: folder.clone(),
        style: DetailValueStyle::Monospace,
        tooltip: Some(folder),
    });

    if session.state == SessionState::Ready
        && let Some(preview) = session.preview.as_ref()
        && preview.listening
        && session.display_address() != preview.url
    {
        rows.push(SessionDetailRow {
            label: "Preview",
            value: preview.url.clone(),
            style: DetailValueStyle::Monospace,
            tooltip: None,
        });
    }
    if !session.proxy_hosts.is_empty() {
        rows.push(SessionDetailRow {
            label: "Routes",
            value: session.proxy_hosts.join(", "),
            style: DetailValueStyle::Monospace,
            tooltip: None,
        });
    }
    if let Some(service) = &session.service {
        rows.push(SessionDetailRow {
            label: "Service",
            value: service.clone(),
            style: DetailValueStyle::Primary,
            tooltip: None,
        });
    }
    if let Some(script) = &session.script {
        rows.push(SessionDetailRow {
            label: "Script",
            value: script.clone(),
            style: DetailValueStyle::Monospace,
            tooltip: None,
        });
    }
    if let Some(environment) = &session.environment {
        rows.push(SessionDetailRow {
            label: "Env",
            value: environment.clone(),
            style: DetailValueStyle::Primary,
            tooltip: None,
        });
    }
    if let Some(started) = session.started_at_ms {
        rows.push(SessionDetailRow {
            label: "Started",
            value: ago(now, started),
            style: DetailValueStyle::Secondary,
            tooltip: None,
        });
    }
    match session.lan {
        Some(LanAccess::Lpm { scheme, port }) => rows.push(SessionDetailRow {
            label: "Network",
            value: format!("LAN via LPM ({scheme} :{port})"),
            style: DetailValueStyle::Primary,
            tooltip: None,
        }),
        Some(LanAccess::Server) => rows.push(SessionDetailRow {
            label: "Network",
            value: "LAN (server listening on network)".to_string(),
            style: DetailValueStyle::Primary,
            tooltip: None,
        }),
        None => {}
    }
    if let Some(tunnel) = &session.tunnel {
        let address = tunnel.domain.as_ref().map_or_else(
            || "unreadable domain".to_string(),
            |domain| format!("https://{domain}"),
        );
        let value = match tunnel.access {
            TunnelAccess::Protected => format!("Protected · {address}"),
            TunnelAccess::Public => format!("Public · {address}"),
            TunnelAccess::Unknown => format!("Tunnel · {address}"),
        };
        rows.push(SessionDetailRow {
            label: "Internet",
            value,
            style: DetailValueStyle::Primary,
            tooltip: None,
        });
    }
    if let Some(cache) = &session.cache {
        let mut text = cache.explanation();
        if let Some(checked) = cache_checked(cache) {
            text.push_str(&format!(" ({})", ago(now, checked)));
        }
        rows.push(SessionDetailRow {
            label: "Cache",
            value: text,
            style: if cache.needs_attention() {
                DetailValueStyle::Warning
            } else {
                DetailValueStyle::Secondary
            },
            tooltip: None,
        });
    }
    if let Some(id) = session.short_id() {
        rows.push(SessionDetailRow {
            label: "Session",
            value: format!("{id} · gen {}", session.generation.unwrap_or_default()),
            style: DetailValueStyle::Monospace,
            tooltip: None,
        });
    }
    rows
}

fn session_detail_card(
    mtm: MainThreadMarker,
    session: &SessionView,
    observed_at_ms: u64,
    width: CGFloat,
) -> Retained<NSView> {
    const KEY_WIDTH: CGFloat = 68.0;
    const COL_GAP: CGFloat = 10.0;
    let inner_width = (width - 26.0).max(200.0);
    let value_width = (inner_width - KEY_WIDTH - COL_GAP).max(120.0);

    let table = vertical(mtm, 5.0);
    let entries = session_detail_rows(session, observed_at_ms);

    for (idx, entry) in entries.iter().enumerate() {
        if idx > 0 && entry.label == "Session" {
            table.addArrangedSubview(&separator(mtm, inner_width));
        }

        let key = NSTextField::labelWithString(&NSString::from_str(entry.label), mtm);
        key.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        key.setTextColor(Some(&NSColor::secondaryLabelColor()));
        key.setTranslatesAutoresizingMaskIntoConstraints(false);
        key.widthAnchor()
            .constraintEqualToConstant(KEY_WIDTH)
            .setActive(true);
        holds(&key);

        let value_view: Retained<NSView> = match entry.style {
            DetailValueStyle::Ready | DetailValueStyle::Warning => {
                let dot = NSBox::new(mtm);
                dot.setBoxType(NSBoxType::Custom);
                dot.setCornerRadius(3.0);
                dot.setBorderWidth(0.0);
                let dot_color = if entry.style == DetailValueStyle::Ready {
                    NSColor::systemGreenColor()
                } else {
                    NSColor::systemOrangeColor()
                };
                dot.setFillColor(&dot_color);
                dot.setTranslatesAutoresizingMaskIntoConstraints(false);
                dot.widthAnchor()
                    .constraintEqualToConstant(6.0)
                    .setActive(true);
                dot.heightAnchor()
                    .constraintEqualToConstant(6.0)
                    .setActive(true);
                holds(&dot);

                let text =
                    NSTextField::wrappingLabelWithString(&NSString::from_str(&entry.value), mtm);
                text.setFont(Some(&NSFont::systemFontOfSize(11.0)));
                let text_color = if entry.style == DetailValueStyle::Ready {
                    NSColor::labelColor()
                } else {
                    NSColor::systemOrangeColor()
                };
                text.setTextColor(Some(&text_color));
                text.setSelectable(false);
                text.setPreferredMaxLayoutWidth((value_width - 12.0).max(100.0));
                as_view(&horizontal(mtm, 6.0, &[&dot, &text]))
            }
            DetailValueStyle::Monospace => {
                let text = NSTextField::labelWithString(&NSString::from_str(&entry.value), mtm);
                let mono = NSFont::userFixedPitchFontOfSize(11.0)
                    .unwrap_or_else(|| NSFont::systemFontOfSize(11.0));
                text.setFont(Some(&mono));
                text.setTextColor(Some(&NSColor::labelColor()));
                text.setLineBreakMode(NSLineBreakMode::ByTruncatingMiddle);
                if let Some(tip) = entry.tooltip.as_deref() {
                    text.setToolTip(Some(&NSString::from_str(tip)));
                }
                text.setTranslatesAutoresizingMaskIntoConstraints(false);
                text.widthAnchor()
                    .constraintLessThanOrEqualToConstant(value_width)
                    .setActive(true);
                gives_way(&text, ADDRESS_GIVES_WAY);
                as_view(&text)
            }
            DetailValueStyle::Primary | DetailValueStyle::Secondary => {
                let text =
                    NSTextField::wrappingLabelWithString(&NSString::from_str(&entry.value), mtm);
                text.setFont(Some(&NSFont::systemFontOfSize(11.0)));
                let text_color = if entry.style == DetailValueStyle::Primary {
                    NSColor::labelColor()
                } else {
                    NSColor::secondaryLabelColor()
                };
                text.setTextColor(Some(&text_color));
                text.setSelectable(false);
                text.setPreferredMaxLayoutWidth(value_width);
                as_view(&text)
            }
        };

        let key_view = as_view(&key);
        let row =
            NSStackView::stackViewWithViews(&NSArray::from_slice(&[&*key_view, &*value_view]), mtm);
        row.setOrientation(NSUserInterfaceLayoutOrientation::Horizontal);
        row.setAlignment(NSLayoutAttribute::Top);
        row.setSpacing(COL_GAP);
        table.addArrangedSubview(&fixed_width(row, inner_width));
    }

    card_box(mtm, &table, width)
}

#[cfg(test)]
fn detail_lines(session: &SessionView, observed_at_ms: u64) -> Vec<String> {
    let now = now_ms();
    let scanned = ago(now, observed_at_ms);
    let mut lines = Vec::with_capacity(10);
    lines.push(format!(
        "Folder: {}",
        crate::label::sanitize_path_label(&session.project_dir)
    ));
    if let Some(service) = &session.service {
        lines.push(format!("Service: {service}"));
    }
    if let Some(script) = &session.script {
        lines.push(format!("Script: {script}"));
    }
    if let Some(environment) = &session.environment {
        lines.push(format!("Environment: {environment}"));
    }
    if let Some(started) = session.started_at_ms {
        lines.push(format!("Started {}", ago(now, started)));
    }
    match (session.state, session.readiness, session.ready_at_ms) {
        (SessionState::Ready, Some(ReadinessEvidence::ReadinessCheck), Some(at)) => {
            lines.push(format!(
                "Ready: its readiness check passed {}; its listener was verified {scanned}",
                ago(now, at)
            ));
        }
        (SessionState::Ready, Some(ReadinessEvidence::Listener), Some(at)) => {
            lines.push(format!(
                "Ready: its server opened its listener {}; verified {scanned}",
                ago(now, at)
            ));
        }
        (SessionState::Ready, _, Some(at)) => lines.push(format!(
            "Ready since {}; its listener was verified {scanned}",
            ago(now, at)
        )),
        (SessionState::NotListening, _, _) => lines.push(format!(
            "Port closed: the dev process runs, but its server exited or closed its port (checked {scanned})"
        )),
        (SessionState::Unverified, _, _) => lines.push(format!(
            "Unverified: the process or listener table could not be checked (checked {scanned})"
        )),
        _ => {}
    }
    match session.lan {
        Some(LanAccess::Lpm { scheme, port }) => {
            lines.push(format!("Local network: LPM serves {scheme} on port {port}"))
        }
        Some(LanAccess::Server) => {
            lines.push("Local network: the server listens on the network".to_string());
        }
        None => {}
    }
    if let Some(tunnel) = &session.tunnel {
        let address = tunnel.domain.as_ref().map_or_else(
            || "a domain this LPM version can't read".to_string(),
            |domain| format!("https://{domain}"),
        );
        lines.push(match tunnel.access {
            TunnelAccess::Protected => {
                format!("Internet: {address} needs the tunnel's access token")
            }
            TunnelAccess::Public => format!("Internet: anyone can open {address}"),
            TunnelAccess::Unknown => format!("Internet: a tunnel forwards {address}"),
        });
    }
    if session.state == SessionState::Ready
        && let Some(preview) = session.preview.as_ref()
        && preview.listening
        && session.display_address() != preview.url
    {
        lines.push(format!("Preview: {}", preview.url));
    }
    for host in &session.proxy_hosts {
        lines.push(format!("Also routed at {host} by the LPM proxy"));
    }
    if let Some(cache) = &session.cache {
        let mut line = format!("Task cache: {}", cache.explanation());
        if let Some(checked) = cache_checked(cache) {
            line.push_str(&format!(" Checked {}.", ago(now, checked)));
        }
        lines.push(line);
    }
    if let Some(id) = session.short_id() {
        lines.push(format!(
            "Session {id} · generation {}",
            session.generation.unwrap_or_default()
        ));
    }
    lines
}

fn cache_checked(cache: &CacheBadge) -> Option<u64> {
    cache.checked_at_ms()
}

fn tab_refresh_title(state: &ViewState) -> &'static str {
    match state.active_tab {
        ActiveTab::Sessions => refresh_title(state),
        ActiveTab::Crons => {
            if state.crons_show_loading {
                "Refreshing…"
            } else {
                "Refresh"
            }
        }
        ActiveTab::Profile => {
            if state.profile_loading {
                "Refreshing…"
            } else {
                "Refresh"
            }
        }
    }
}

fn tab_summary_text(state: &ViewState) -> String {
    match state.active_tab {
        ActiveTab::Sessions => summary_text(state),
        ActiveTab::Crons => crons_summary_text(state),
        ActiveTab::Profile => profile_summary_text(state),
    }
}

fn profile_summary_text(state: &ViewState) -> String {
    let Some(snapshot) = state.profile.as_ref() else {
        return if state.profile_loading {
            "Loading…".to_string()
        } else {
            String::new()
        };
    };
    let mut text = match (
        snapshot.logged_in,
        snapshot.username.as_deref(),
        snapshot.plan.as_deref(),
    ) {
        (true, Some(user), Some(plan)) => format!("{user} · {plan}"),
        (true, Some(user), None) => user.to_string(),
        (true, None, _) => "Signed in".to_string(),
        (false, _, _) => "Not signed in".to_string(),
    };
    if state.profile_loading {
        text.push_str(" · refreshing");
    }
    text
}

/// Live tunnels owned by this menu bar process (killed if this menu quits).
fn live_managed_tunnel_count(state: &ViewState) -> usize {
    state
        .managed_tunnels
        .values()
        .filter(|(_, t)| t.is_live())
        .count()
}

/// Combined live tunnel count for the Profile tab display (menubar-managed plus
/// independent CLI-started tunnels).
fn active_tunnel_count(state: &ViewState) -> usize {
    let managed = live_managed_tunnel_count(state);
    let cli_tunnels = state.refresh.snapshot.as_ref().map_or(0, |snap| {
        snap.sessions
            .iter()
            .filter(|s| {
                s.tunnel.is_some()
                    && s.id
                        .as_ref()
                        .is_none_or(|id| !state.managed_tunnels.contains_key(id))
            })
            .count()
    });
    managed + cli_tunnels
}

/// Spawns `<live_exe> sessions start --json` detached in its own session so an
/// in-menu self-update hands over cleanly to the newly installed binary without
/// killing this menu before the new binary is validated and ready.
fn spawn_detached_menu_handover(root: &LpmRoot) {
    use std::os::unix::process::CommandExt as _;
    let Ok(exe) = crate::resolve_live_executable(Some(root)) else {
        return;
    };
    let mut cmd = std::process::Command::new(exe);
    cmd.args(["sessions", "start", "--json"])
        .current_dir("/")
        .env("LPM_HOME", root.root())
        .env_remove("LPM_SESSIONS_READY_FD")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // SAFETY: `setsid` is async-signal-safe and detaches the handover process
    // from this menu's session so it survives when `QuitIfIdle` exits this menu.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    if let Ok(mut child) = cmd.spawn() {
        let _ = std::thread::Builder::new()
            .name("lpm-sessions-handover-reap".to_string())
            .spawn(move || {
                let _ = child.wait();
            });
    }
}

fn crons_summary_text(state: &ViewState) -> String {
    let Some(snapshot) = state.crons.as_ref() else {
        return String::new();
    };
    let total = snapshot.jobs.len();
    let active = snapshot.active_count();
    let mut text = if total == 1 {
        format!("1 job · {active} active")
    } else {
        format!("{total} jobs · {active} active")
    };
    if state.crons_show_loading {
        text.push_str(" · refreshing");
    }
    text
}

/// The header's count: running sessions, and whether a scan is due.
fn refresh_title(state: &ViewState) -> &'static str {
    if state.refresh.running {
        "Refreshing…"
    } else {
        "Refresh"
    }
}

fn summary_text(state: &ViewState) -> String {
    let Some(snapshot) = state.refresh.snapshot.as_ref() else {
        return String::new();
    };
    let mut text = snapshot.summary();
    if state.refresh.running || state.refresh.stale {
        text.push_str(" · refreshing");
    }
    text
}

/// What keeps a row expanded across refreshes: its launch with its checkout
/// and service, so a copied record's row never expands with the original.
fn session_key(session: &SessionView) -> String {
    format!(
        "{}\0{}\0{}\0{}",
        session.id.as_ref().map_or("", |id| id.as_str()),
        session.project_dir.display(),
        session.service.as_deref().unwrap_or_default(),
        session.script.as_deref().unwrap_or_default(),
    )
}

#[derive(Clone, Copy)]
enum Tone {
    Title,
    Strong,
    Primary,
    Secondary,
    Warning,
}

fn styled(field: &NSTextField, tone: Tone) {
    let (font, color) = match tone {
        Tone::Title => (NSFont::boldSystemFontOfSize(14.0), NSColor::labelColor()),
        Tone::Strong => (NSFont::boldSystemFontOfSize(13.0), NSColor::labelColor()),
        Tone::Primary => (NSFont::systemFontOfSize(13.0), NSColor::labelColor()),
        Tone::Secondary => (
            NSFont::systemFontOfSize(12.0),
            NSColor::secondaryLabelColor(),
        ),
        Tone::Warning => (NSFont::systemFontOfSize(12.0), NSColor::systemOrangeColor()),
    };
    field.setFont(Some(&font));
    field.setTextColor(Some(&color));
}

fn label(mtm: MainThreadMarker, text: &str, tone: Tone) -> Retained<NSTextField> {
    let field = NSTextField::labelWithString(&NSString::from_str(text), mtm);
    styled(&field, tone);
    field.setLineBreakMode(NSLineBreakMode::ByTruncatingMiddle);
    field
}

fn wrapping(mtm: MainThreadMarker, text: &str, tone: Tone) -> Retained<NSTextField> {
    wrapping_to(mtm, text, tone, LINE_WIDTH)
}

fn wrapping_to(
    mtm: MainThreadMarker,
    text: &str,
    tone: Tone,
    width: CGFloat,
) -> Retained<NSTextField> {
    let field = NSTextField::wrappingLabelWithString(&NSString::from_str(text), mtm);
    styled(&field, tone);
    field.setSelectable(false);
    field.setPreferredMaxLayoutWidth(width);
    field
}

type IconImageCache = HashMap<(String, u16), Option<Retained<NSImage>>>;
type FaviconImageCache = HashMap<(usize, usize), Option<Retained<NSImage>>>;

thread_local! {
    static SYMBOLS: RefCell<IconImageCache> = RefCell::new(HashMap::new());
    static BRAND_ICON: RefCell<Option<Option<Retained<NSImage>>>> = const { RefCell::new(None) };
    static FAVICON_IMAGES: RefCell<FaviconImageCache> = RefCell::new(HashMap::new());
    static QR_IMAGE_CACHE: RefCell<Option<(String, Retained<NSImage>)>> = const { RefCell::new(None) };
}

fn prune_favicon_image_cache(
    sessions: &HashMap<PathBuf, Arc<[u8]>>,
    crons: &HashMap<PathBuf, Arc<[u8]>>,
) {
    let live: HashSet<(usize, usize)> = sessions
        .values()
        .chain(crons.values())
        .map(|bytes| (Arc::as_ptr(bytes) as *const u8 as usize, bytes.len()))
        .collect();
    FAVICON_IMAGES.with(|cache| {
        cache.borrow_mut().retain(|key, _| live.contains(key));
    });
}

fn cached_favicon_image(bytes: &Arc<[u8]>) -> Option<Retained<NSImage>> {
    let key = (Arc::as_ptr(bytes) as *const u8 as usize, bytes.len());
    FAVICON_IMAGES.with(|cache| {
        let mut cache = cache.borrow_mut();
        if let Some(entry) = cache.get(&key) {
            return entry.clone();
        }
        let decoded = NSImage::initWithData(NSImage::alloc(), &NSData::with_bytes(bytes))
            .filter(|image| image.isValid() && !image.representations().is_empty());
        cache.insert(key, decoded.clone());
        decoded
    })
}

/// The LPM mark, an 18 pt template image the menu bar tints.
const MENU_ICON_PDF: &[u8] = include_bytes!("../../assets/lpm-menu-icon.pdf");
/// The official blue LPM brand icon (`#2376E3`), vector PDF.
const BRAND_ICON_PDF: &[u8] = include_bytes!("../../assets/lpm-brand-icon.pdf");

fn menu_icon() -> Option<Retained<NSImage>> {
    let image = NSImage::initWithData(NSImage::alloc(), &NSData::with_bytes(MENU_ICON_PDF))?;
    image.setAccessibilityDescription(Some(&NSString::from_str("LPM Sessions")));
    Some(image)
}

fn brand_icon_image() -> Option<Retained<NSImage>> {
    BRAND_ICON.with(|slot| {
        let mut slot = slot.borrow_mut();
        if let Some(cached) = slot.as_ref() {
            return cached.clone();
        }
        let decoded = NSImage::initWithData(NSImage::alloc(), &NSData::with_bytes(BRAND_ICON_PDF))
            .inspect(|img| {
                img.setTemplate(false);
                img.setSize(NSSize::new(22.0, 22.0));
                img.setAccessibilityDescription(Some(&NSString::from_str("LPM")));
            });
        *slot = Some(decoded.clone());
        decoded
    })
}

fn phosphor_pdf_bytes(name: &str) -> Option<&'static [u8]> {
    Some(match name {
        "arrow-square-out" => include_bytes!("../../assets/icons/arrow-square-out.pdf"),
        "arrow-up" => include_bytes!("../../assets/icons/arrow-up.pdf"),
        "arrows-clockwise" => include_bytes!("../../assets/icons/arrows-clockwise.pdf"),
        "caret-down" => include_bytes!("../../assets/icons/caret-down.pdf"),
        "caret-right" => include_bytes!("../../assets/icons/caret-right.pdf"),
        "check-circle" => include_bytes!("../../assets/icons/check-circle.pdf"),
        "clock" => include_bytes!("../../assets/icons/clock.pdf"),
        "copy" => include_bytes!("../../assets/icons/copy.pdf"),
        "folder-simple" => include_bytes!("../../assets/icons/folder-simple.pdf"),
        "git-branch" => include_bytes!("../../assets/icons/git-branch.pdf"),
        "globe" => include_bytes!("../../assets/icons/globe.pdf"),
        "hard-drives" => include_bytes!("../../assets/icons/hard-drives.pdf"),
        "link-simple" => include_bytes!("../../assets/icons/link-simple.pdf"),
        "lock-simple" => include_bytes!("../../assets/icons/lock-simple.pdf"),
        "monitor" => include_bytes!("../../assets/icons/monitor.pdf"),
        "pause" => include_bytes!("../../assets/icons/pause.pdf"),
        "play" => include_bytes!("../../assets/icons/play.pdf"),
        "qr-code" => include_bytes!("../../assets/icons/qr-code.pdf"),
        "user" => include_bytes!("../../assets/icons/user.pdf"),
        "warning" => include_bytes!("../../assets/icons/warning.pdf"),
        "warning-circle" => include_bytes!("../../assets/icons/warning-circle.pdf"),
        "x-circle" => include_bytes!("../../assets/icons/x-circle.pdf"),
        _ => return None,
    })
}

/// Loads a uniform-size Phosphor vector template icon from embedded PDF assets,
/// cached by `(name, size_half_pt)`.
fn icon_image(name: &str, size_pt: CGFloat, description: &str) -> Option<Retained<NSImage>> {
    let key = (name.to_owned(), (size_pt * 2.0).round() as u16);
    SYMBOLS.with(|symbols| {
        symbols
            .borrow_mut()
            .entry(key)
            .or_insert_with(|| {
                let bytes = phosphor_pdf_bytes(name)?;
                let image = NSImage::initWithData(NSImage::alloc(), &NSData::with_bytes(bytes))?;
                image.setTemplate(true);
                image.setSize(NSSize::new(size_pt, size_pt));
                image.setAccessibilityDescription(Some(&NSString::from_str(description)));
                Some(image)
            })
            .clone()
    })
}

fn status_bar_update_dot(mtm: MainThreadMarker, button: &NSView) -> Retained<NSView> {
    let dot = NSBox::new(mtm);
    dot.setBoxType(NSBoxType::Custom);
    dot.setCornerRadius(3.0);
    dot.setBorderWidth(1.0);
    dot.setBorderColor(&NSColor::windowBackgroundColor());
    dot.setFillColor(&NSColor::systemBlueColor());
    dot.setTranslatesAutoresizingMaskIntoConstraints(false);
    button.addSubview(&dot);
    dot.trailingAnchor()
        .constraintEqualToAnchor_constant(&button.trailingAnchor(), -2.0)
        .setActive(true);
    dot.topAnchor()
        .constraintEqualToAnchor_constant(&button.topAnchor(), 2.0)
        .setActive(true);
    dot.widthAnchor()
        .constraintEqualToConstant(6.0)
        .setActive(true);
    dot.heightAnchor()
        .constraintEqualToConstant(6.0)
        .setActive(true);
    as_view(&dot)
}

fn lpm_brand_icon(mtm: MainThreadMarker) -> Retained<NSView> {
    if let Some(image) = brand_icon_image() {
        let iv = NSImageView::imageViewWithImage(&image, mtm);
        iv.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
        iv.setTranslatesAutoresizingMaskIntoConstraints(false);
        iv.widthAnchor()
            .constraintEqualToConstant(22.0)
            .setActive(true);
        iv.heightAnchor()
            .constraintEqualToConstant(22.0)
            .setActive(true);
        holds(&iv);
        return as_view(&iv);
    }
    let fallback = NSBox::new(mtm);
    fallback.setBoxType(NSBoxType::Custom);
    fallback.setCornerRadius(5.5);
    fallback.setBorderWidth(0.0);
    fallback.setFillColor(&NSColor::systemBlueColor());
    fallback.setTranslatesAutoresizingMaskIntoConstraints(false);
    fallback
        .widthAnchor()
        .constraintEqualToConstant(22.0)
        .setActive(true);
    fallback
        .heightAnchor()
        .constraintEqualToConstant(22.0)
        .setActive(true);
    holds(&fallback);
    as_view(&fallback)
}

fn cron_icon_tile(
    mtm: MainThreadMarker,
    project_name: &str,
    is_global: bool,
    favicon_bytes: Option<&Arc<[u8]>>,
) -> Retained<NSView> {
    let tile = NSBox::new(mtm);
    tile.setBoxType(NSBoxType::Custom);
    tile.setBorderWidth(0.0);
    tile.setCornerRadius(7.0);
    tile.setContentViewMargins(NSSize::new(0.0, 0.0));
    tile.setTranslatesAutoresizingMaskIntoConstraints(false);
    tile.setWantsLayer(true);
    // SAFETY: `layer` is an optional CALayer on an NSView with `wantsLayer = true`.
    unsafe {
        let layer: Option<Retained<AnyObject>> = msg_send![&*tile, layer];
        if let Some(layer) = layer {
            let _: () = msg_send![&*layer, setCornerRadius: 7.0 as CGFloat];
            let _: () = msg_send![&*layer, setMasksToBounds: true];
        }
    }
    tile.widthAnchor()
        .constraintEqualToConstant(PROJECT_ICON_SIZE)
        .setActive(true);
    tile.heightAnchor()
        .constraintEqualToConstant(PROJECT_ICON_SIZE)
        .setActive(true);
    holds(&tile);

    if let Some(image) = favicon_bytes.and_then(cached_favicon_image) {
        tile.setFillColor(&NSColor::controlBackgroundColor());
        let image_view = NSImageView::imageViewWithImage(&image, mtm);
        image_view.setAccessibilityElement(false);
        image_view.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
        image_view.setTranslatesAutoresizingMaskIntoConstraints(false);
        let tile_content = NSView::new(mtm);
        tile_content.addSubview(&image_view);
        image_view
            .leadingAnchor()
            .constraintEqualToAnchor(&tile_content.leadingAnchor())
            .setActive(true);
        image_view
            .trailingAnchor()
            .constraintEqualToAnchor(&tile_content.trailingAnchor())
            .setActive(true);
        image_view
            .topAnchor()
            .constraintEqualToAnchor(&tile_content.topAnchor())
            .setActive(true);
        image_view
            .bottomAnchor()
            .constraintEqualToAnchor(&tile_content.bottomAnchor())
            .setActive(true);
        tile.setContentView(Some(&tile_content));
    } else if is_global {
        tile.setFillColor(&NSColor::quaternaryLabelColor());
        let tile_content = NSView::new(mtm);
        if let Some(sym) = icon_image("clock", 15.0, "Global cron") {
            let iv = NSImageView::imageViewWithImage(&sym, mtm);
            iv.setContentTintColor(Some(&NSColor::secondaryLabelColor()));
            iv.setTranslatesAutoresizingMaskIntoConstraints(false);
            iv.widthAnchor()
                .constraintEqualToConstant(15.0)
                .setActive(true);
            iv.heightAnchor()
                .constraintEqualToConstant(15.0)
                .setActive(true);
            tile_content.addSubview(&iv);
            iv.centerXAnchor()
                .constraintEqualToAnchor(&tile_content.centerXAnchor())
                .setActive(true);
            iv.centerYAnchor()
                .constraintEqualToAnchor(&tile_content.centerYAnchor())
                .setActive(true);
        }
        tile.setContentView(Some(&tile_content));
    } else {
        let (initial, (r, g, b)) = project_monogram(project_name);
        tile.setFillColor(&NSColor::colorWithSRGBRed_green_blue_alpha(r, g, b, 1.0));
        let letter = NSTextField::labelWithString(&NSString::from_str(&initial.to_string()), mtm);
        letter.setAccessibilityElement(false);
        letter.setFont(Some(&NSFont::boldSystemFontOfSize(14.0)));
        letter.setTextColor(Some(&NSColor::whiteColor()));
        letter.setAlignment(NSTextAlignment::Center);
        letter.setTranslatesAutoresizingMaskIntoConstraints(false);
        let tile_content = NSView::new(mtm);
        tile_content.addSubview(&letter);
        letter
            .centerXAnchor()
            .constraintEqualToAnchor(&tile_content.centerXAnchor())
            .setActive(true);
        letter
            .centerYAnchor()
            .constraintEqualToAnchor(&tile_content.centerYAnchor())
            .setActive(true);
        tile.setContentView(Some(&tile_content));
    }
    as_view(&tile)
}

fn cached_system_symbol(sf_symbol: &str) -> Option<Retained<NSImage>> {
    let key = (format!("sf:{sf_symbol}"), 0u16);
    SYMBOLS.with(|symbols| {
        symbols
            .borrow_mut()
            .entry(key)
            .or_insert_with(|| {
                let image = NSImage::imageWithSystemSymbolName_accessibilityDescription(
                    &NSString::from_str(sf_symbol),
                    None,
                )?;
                image.setTemplate(true);
                Some(image)
            })
            .clone()
    })
}

fn recent_run_icon_spec(status: RunStatus) -> (&'static str, &'static str, bool, bool, bool) {
    match status {
        RunStatus::Succeeded => ("check-circle", "Succeeded", true, false, false),
        RunStatus::TimedOut => ("warning-circle", "Timed out", false, true, false),
        RunStatus::Replaced => ("arrows-clockwise", "Replaced", false, false, false),
        RunStatus::Cancelled => ("x-circle", "Cancelled", false, false, false),
        RunStatus::SecretsLocked => ("x-circle", "Secrets locked", false, false, true),
        RunStatus::EnvUnresolvable => ("x-circle", "Environment error", false, false, true),
        RunStatus::SpawnFailed => ("x-circle", "Failed to start", false, false, true),
        RunStatus::Failed => ("x-circle", "Failed", false, false, true),
        RunStatus::SkippedOverlap
        | RunStatus::SkippedProjectMissing
        | RunStatus::SkippedNeedsApproval => ("clock", "Skipped", false, false, false),
    }
}

fn recent_run_has_log(run: &RecentCronRun) -> bool {
    run.log_file.is_some() || run.message.is_some()
}

fn tabular_secondary_label(mtm: MainThreadMarker, text: &str) -> Retained<NSTextField> {
    let field = NSTextField::labelWithString(&NSString::from_str(text), mtm);
    // Numeric weight `0.0` equals `NSFontWeightRegular` without linking an
    // extern AppKit symbol, preserving `-dead_strip_dylibs`.
    field.setFont(Some(&NSFont::monospacedDigitSystemFontOfSize_weight(
        12.0, 0.0,
    )));
    field.setTextColor(Some(&NSColor::secondaryLabelColor()));
    field.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
    field
}

fn static_cron_badge(
    mtm: MainThreadMarker,
    text: &str,
    symbol_name: Option<&str>,
    fg: Retained<NSColor>,
    bg: Retained<NSColor>,
) -> Retained<NSView> {
    let field = NSTextField::labelWithString(&NSString::from_str(text), mtm);
    field.setFont(Some(&NSFont::systemFontOfSize(11.0)));
    field.setTextColor(Some(&fg));
    holds(&field);

    let inner = if let Some(sym_name) = symbol_name
        && let Some(sym) = icon_image(sym_name, 11.0, text)
    {
        let iv = NSImageView::imageViewWithImage(&sym, mtm);
        iv.setContentTintColor(Some(&fg));
        iv.setTranslatesAutoresizingMaskIntoConstraints(false);
        iv.widthAnchor()
            .constraintEqualToConstant(11.0)
            .setActive(true);
        iv.heightAnchor()
            .constraintEqualToConstant(11.0)
            .setActive(true);
        horizontal(mtm, 3.0, &[&iv, &field])
    } else {
        horizontal(mtm, 0.0, &[&field])
    };

    inner.layoutSubtreeIfNeeded();
    let inner_size = inner.fittingSize();

    let pill = NSBox::new(mtm);
    pill.setBoxType(NSBoxType::Custom);
    pill.setCornerRadius(5.0);
    pill.setBorderWidth(0.0);
    pill.setFillColor(&bg);
    pill.setContentViewMargins(NSSize::new(5.0, 2.0));
    pill.setContentView(Some(&inner));
    pill.setTranslatesAutoresizingMaskIntoConstraints(false);
    pill.widthAnchor()
        .constraintEqualToConstant((inner_size.width + 10.0).ceil())
        .setActive(true);
    pill.heightAnchor()
        .constraintEqualToConstant((inner_size.height + 4.0).ceil())
        .setActive(true);
    holds(&pill);
    as_view(&pill)
}

fn profile_avatar_circle(mtm: MainThreadMarker, initial: char) -> Retained<NSView> {
    let circle = NSBox::new(mtm);
    circle.setBoxType(NSBoxType::Custom);
    circle.setCornerRadius(18.0);
    circle.setBorderWidth(0.0);
    circle.setFillColor(&NSColor::systemBlueColor().colorWithAlphaComponent(0.14));
    circle.setContentViewMargins(NSSize::new(0.0, 0.0));
    circle.setTranslatesAutoresizingMaskIntoConstraints(false);
    circle
        .widthAnchor()
        .constraintEqualToConstant(36.0)
        .setActive(true);
    circle
        .heightAnchor()
        .constraintEqualToConstant(36.0)
        .setActive(true);

    let letter = NSTextField::labelWithString(&NSString::from_str(&initial.to_string()), mtm);
    letter.setFont(Some(&NSFont::boldSystemFontOfSize(15.0)));
    letter.setTextColor(Some(&NSColor::systemBlueColor()));
    letter.setAlignment(NSTextAlignment::Center);
    letter.setTranslatesAutoresizingMaskIntoConstraints(false);
    let content = NSView::new(mtm);
    content.addSubview(&letter);
    letter
        .centerXAnchor()
        .constraintEqualToAnchor(&content.centerXAnchor())
        .setActive(true);
    letter
        .centerYAnchor()
        .constraintEqualToAnchor(&content.centerYAnchor())
        .setActive(true);
    circle.setContentView(Some(&content));
    holds(&circle);
    as_view(&circle)
}

fn plan_badge_pill(mtm: MainThreadMarker, plan: &str) -> Retained<NSView> {
    let field = NSTextField::labelWithString(&NSString::from_str(plan), mtm);
    field.setFont(Some(&NSFont::boldSystemFontOfSize(11.0)));
    field.setTextColor(Some(&NSColor::windowBackgroundColor()));
    holds(&field);
    let size = field.fittingSize();

    let pill = NSBox::new(mtm);
    pill.setBoxType(NSBoxType::Custom);
    pill.setCornerRadius(4.0);
    pill.setBorderWidth(0.0);
    pill.setFillColor(&NSColor::labelColor());
    pill.setContentViewMargins(NSSize::new(6.0, 1.5));
    pill.setContentView(Some(&field));
    pill.setTranslatesAutoresizingMaskIntoConstraints(false);
    pill.widthAnchor()
        .constraintEqualToConstant((size.width + 12.0).ceil())
        .setActive(true);
    pill.heightAnchor()
        .constraintEqualToConstant((size.height + 3.0).ceil())
        .setActive(true);
    holds(&pill);
    as_view(&pill)
}

fn profile_info_strip(
    mtm: MainThreadMarker,
    width: CGFloat,
    pool: &str,
    mfa: &str,
    storage: &str,
    storage_degraded: bool,
) -> Retained<NSView> {
    let inner_w = (width - 24.0).max(200.0);
    let col_w = (inner_w / 3.0).floor();
    let make_col = |caption: &str, value: &str, warning: bool| -> Retained<NSStackView> {
        let col = vertical(mtm, 2.0);
        let cap = NSTextField::labelWithString(&NSString::from_str(caption), mtm);
        cap.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        cap.setTextColor(Some(&NSColor::secondaryLabelColor()));
        let val = NSTextField::labelWithString(&NSString::from_str(value), mtm);
        val.setFont(Some(&NSFont::boldSystemFontOfSize(12.0)));
        let val_color = if warning {
            NSColor::systemOrangeColor()
        } else {
            NSColor::labelColor()
        };
        val.setTextColor(Some(&val_color));
        val.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
        col.addArrangedSubview(&cap);
        col.addArrangedSubview(&val);
        col.setTranslatesAutoresizingMaskIntoConstraints(false);
        col.widthAnchor()
            .constraintEqualToConstant(col_w)
            .setActive(true);
        col
    };
    let c1 = make_col("Pool access", pool, false);
    let c2 = make_col("MFA", mfa, false);
    let c3 = make_col("Secure storage", storage, storage_degraded);
    let row = horizontal(mtm, 0.0, &[&c1, &c2, &c3]);
    row.layoutSubtreeIfNeeded();
    let row_h = row.fittingSize().height;

    let strip = NSBox::new(mtm);
    strip.setBoxType(NSBoxType::Custom);
    strip.setCornerRadius(8.0);
    strip.setBorderWidth(0.0);
    strip.setFillColor(&NSColor::quaternaryLabelColor());
    strip.setContentViewMargins(NSSize::new(12.0, 8.0));
    strip.setContentView(Some(&row));
    strip.setTranslatesAutoresizingMaskIntoConstraints(false);
    strip
        .widthAnchor()
        .constraintEqualToConstant(width)
        .setActive(true);
    strip
        .heightAnchor()
        .constraintEqualToConstant((row_h + 16.0).ceil())
        .setActive(true);
    as_view(&strip)
}

fn usage_metric_block(
    mtm: MainThreadMarker,
    title: &str,
    value: &str,
    ratio: Option<f64>,
    width: CGFloat,
) -> Retained<NSStackView> {
    let stack = vertical(mtm, 4.0);
    let name = NSTextField::labelWithString(&NSString::from_str(title), mtm);
    name.setFont(Some(&NSFont::boldSystemFontOfSize(12.0)));
    name.setTextColor(Some(&NSColor::labelColor()));
    holds(&name);
    let val = NSTextField::labelWithString(&NSString::from_str(value), mtm);
    val.setFont(Some(&NSFont::systemFontOfSize(11.0)));
    val.setTextColor(Some(&NSColor::secondaryLabelColor()));
    val.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
    gives_way(&val, VERSION_GIVES_WAY);

    stack.addArrangedSubview(&fixed_width(
        horizontal(mtm, 4.0, &[&name, &spacer(mtm), &val]),
        width,
    ));

    if let Some(ratio) = ratio {
        let track = NSBox::new(mtm);
        track.setBoxType(NSBoxType::Custom);
        track.setCornerRadius(2.5);
        track.setBorderWidth(0.0);
        track.setFillColor(&NSColor::quaternaryLabelColor());
        track.setContentViewMargins(NSSize::new(0.0, 0.0));
        track.setTranslatesAutoresizingMaskIntoConstraints(false);
        track
            .widthAnchor()
            .constraintEqualToConstant(width)
            .setActive(true);
        track
            .heightAnchor()
            .constraintEqualToConstant(5.0)
            .setActive(true);

        let fill_w = if ratio > 0.0 {
            (width * ratio).clamp(6.0, width)
        } else {
            0.0
        };
        if fill_w > 0.0 {
            let fill = NSBox::new(mtm);
            fill.setBoxType(NSBoxType::Custom);
            fill.setCornerRadius(2.5);
            fill.setBorderWidth(0.0);
            let fill_color = if ratio >= 0.95 {
                NSColor::systemRedColor()
            } else if ratio >= 0.8 {
                NSColor::systemOrangeColor()
            } else {
                NSColor::systemBlueColor()
            };
            fill.setFillColor(&fill_color);
            fill.setTranslatesAutoresizingMaskIntoConstraints(false);
            let host = NSView::new(mtm);
            host.addSubview(&fill);
            fill.leadingAnchor()
                .constraintEqualToAnchor(&host.leadingAnchor())
                .setActive(true);
            fill.topAnchor()
                .constraintEqualToAnchor(&host.topAnchor())
                .setActive(true);
            fill.bottomAnchor()
                .constraintEqualToAnchor(&host.bottomAnchor())
                .setActive(true);
            fill.widthAnchor()
                .constraintEqualToConstant(fill_w)
                .setActive(true);
            track.setContentView(Some(&host));
        }
        stack.addArrangedSubview(&track);
    }

    stack.setTranslatesAutoresizingMaskIntoConstraints(false);
    stack
        .widthAnchor()
        .constraintEqualToConstant(width)
        .setActive(true);
    stack
}

fn scope_pattern_pill(
    mtm: MainThreadMarker,
    pattern: &str,
    max_width: CGFloat,
) -> Retained<NSView> {
    let field = NSTextField::labelWithString(&NSString::from_str(pattern), mtm);
    let mono =
        NSFont::userFixedPitchFontOfSize(11.0).unwrap_or_else(|| NSFont::systemFontOfSize(11.0));
    field.setFont(Some(&mono));
    field.setTextColor(Some(&NSColor::labelColor()));
    field.setLineBreakMode(NSLineBreakMode::ByTruncatingMiddle);
    field.setToolTip(Some(&NSString::from_str(pattern)));
    let size = field.fittingSize();
    let pill_w = (size.width + 14.0).ceil().min(max_width.max(60.0));

    let pill = NSBox::new(mtm);
    pill.setBoxType(NSBoxType::Custom);
    pill.setCornerRadius(5.0);
    pill.setBorderWidth(0.0);
    pill.setFillColor(&NSColor::quaternaryLabelColor());
    pill.setContentViewMargins(NSSize::new(7.0, 2.0));
    pill.setContentView(Some(&field));
    pill.setTranslatesAutoresizingMaskIntoConstraints(false);
    pill.widthAnchor()
        .constraintEqualToConstant(pill_w)
        .setActive(true);
    pill.heightAnchor()
        .constraintEqualToConstant((size.height + 4.0).ceil())
        .setActive(true);
    holds(&pill);
    as_view(&pill)
}

fn project_icon_tile(
    mtm: MainThreadMarker,
    project_name: &str,
    state: SessionState,
    favicon_bytes: Option<&Arc<[u8]>>,
) -> Retained<NSView> {
    let dot_color = match state {
        SessionState::Ready => NSColor::systemGreenColor(),
        SessionState::NotListening | SessionState::Unverified => NSColor::systemOrangeColor(),
    };
    project_icon_tile_with_dot(mtm, project_name, state.label(), dot_color, favicon_bytes)
}

fn project_icon_tile_with_dot(
    mtm: MainThreadMarker,
    project_name: &str,
    status_label: &str,
    dot_color: Retained<NSColor>,
    favicon_bytes: Option<&Arc<[u8]>>,
) -> Retained<NSView> {
    let container = NSView::new(mtm);
    container.setTranslatesAutoresizingMaskIntoConstraints(false);
    container
        .widthAnchor()
        .constraintEqualToConstant(PROJECT_TILE_BOX)
        .setActive(true);
    container
        .heightAnchor()
        .constraintEqualToConstant(PROJECT_TILE_BOX)
        .setActive(true);
    holds(&container);
    container.setAccessibilityElement(true);
    // SAFETY: `setAccessibilityRole:` is part of `NSAccessibilityElement` on `NSView`
    // and accepts an `NSAccessibilityRole` string such as `"AXImage"`.
    unsafe {
        let _: () = msg_send![&*container, setAccessibilityRole: &*NSString::from_str("AXImage")];
    }
    container.setAccessibilityLabel(Some(&NSString::from_str(&format!(
        "{project_name}, {status_label}"
    ))));

    let tile = NSBox::new(mtm);
    tile.setBoxType(NSBoxType::Custom);
    tile.setBorderWidth(0.0);
    tile.setCornerRadius(7.0);
    tile.setContentViewMargins(NSSize::new(0.0, 0.0));
    tile.setTranslatesAutoresizingMaskIntoConstraints(false);
    tile.setWantsLayer(true);
    // SAFETY: `layer` is an optional CALayer on an NSView with `wantsLayer = true`;
    // setting `cornerRadius` and `masksToBounds` clips opaque favicons cleanly.
    unsafe {
        let layer: Option<Retained<AnyObject>> = msg_send![&*tile, layer];
        if let Some(layer) = layer {
            let _: () = msg_send![&*layer, setCornerRadius: 7.0 as CGFloat];
            let _: () = msg_send![&*layer, setMasksToBounds: true];
        }
    }

    let favicon_image = favicon_bytes.and_then(cached_favicon_image);
    if let Some(image) = favicon_image {
        tile.setFillColor(&NSColor::controlBackgroundColor());
        let image_view = NSImageView::imageViewWithImage(&image, mtm);
        image_view.setAccessibilityElement(false);
        image_view.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
        image_view.setTranslatesAutoresizingMaskIntoConstraints(false);
        let tile_content = NSView::new(mtm);
        tile_content.addSubview(&image_view);
        image_view
            .leadingAnchor()
            .constraintEqualToAnchor(&tile_content.leadingAnchor())
            .setActive(true);
        image_view
            .trailingAnchor()
            .constraintEqualToAnchor(&tile_content.trailingAnchor())
            .setActive(true);
        image_view
            .topAnchor()
            .constraintEqualToAnchor(&tile_content.topAnchor())
            .setActive(true);
        image_view
            .bottomAnchor()
            .constraintEqualToAnchor(&tile_content.bottomAnchor())
            .setActive(true);
        tile.setContentView(Some(&tile_content));
    } else {
        let (initial, (r, g, b)) = project_monogram(project_name);
        tile.setFillColor(&NSColor::colorWithSRGBRed_green_blue_alpha(r, g, b, 1.0));
        let letter = NSTextField::labelWithString(&NSString::from_str(&initial.to_string()), mtm);
        letter.setAccessibilityElement(false);
        letter.setFont(Some(&NSFont::boldSystemFontOfSize(14.0)));
        letter.setTextColor(Some(&NSColor::whiteColor()));
        letter.setAlignment(NSTextAlignment::Center);
        letter.setTranslatesAutoresizingMaskIntoConstraints(false);
        let tile_content = NSView::new(mtm);
        tile_content.addSubview(&letter);
        letter
            .centerXAnchor()
            .constraintEqualToAnchor(&tile_content.centerXAnchor())
            .setActive(true);
        letter
            .centerYAnchor()
            .constraintEqualToAnchor(&tile_content.centerYAnchor())
            .setActive(true);
        tile.setContentView(Some(&tile_content));
    }

    container.addSubview(&tile);
    tile.leadingAnchor()
        .constraintEqualToAnchor(&container.leadingAnchor())
        .setActive(true);
    tile.topAnchor()
        .constraintEqualToAnchor(&container.topAnchor())
        .setActive(true);
    tile.widthAnchor()
        .constraintEqualToConstant(PROJECT_ICON_SIZE)
        .setActive(true);
    tile.heightAnchor()
        .constraintEqualToConstant(PROJECT_ICON_SIZE)
        .setActive(true);

    let dot = NSBox::new(mtm);
    dot.setBoxType(NSBoxType::Custom);
    dot.setCornerRadius(4.5);
    dot.setBorderWidth(1.5);
    dot.setBorderColor(&NSColor::windowBackgroundColor());
    dot.setFillColor(&dot_color);
    dot.setTranslatesAutoresizingMaskIntoConstraints(false);
    container.addSubview(&dot);
    dot.trailingAnchor()
        .constraintEqualToAnchor(&container.trailingAnchor())
        .setActive(true);
    dot.bottomAnchor()
        .constraintEqualToAnchor(&container.bottomAnchor())
        .setActive(true);
    dot.widthAnchor()
        .constraintEqualToConstant(9.0)
        .setActive(true);
    dot.heightAnchor()
        .constraintEqualToConstant(9.0)
        .setActive(true);

    container
}

fn format_request_count(requests: u64) -> String {
    if requests == 1 {
        "1 request".to_string()
    } else {
        format!("{requests} requests")
    }
}

fn format_error_count(server_errors: u64) -> String {
    if server_errors == 1 {
        "1 server error ↗".to_string()
    } else {
        format!("{server_errors} server errors ↗")
    }
}

fn format_ws_count(open_websockets: u64) -> String {
    if open_websockets == 1 {
        "· 1 WebSocket".to_string()
    } else {
        format!("· {open_websockets} WebSockets")
    }
}

fn qr_image_view(
    mtm: MainThreadMarker,
    url: &str,
    accessibility_label: &str,
    cacheable: bool,
) -> Option<Retained<NSView>> {
    let build = || -> Option<Retained<NSImage>> {
        let matrix = lpm_network::qr::encode_qr_matrix(url).ok()?;
        let module_px = recommended_qr_module_px(matrix.width, 4, (QR_IMAGE_SIZE as u32) * 2);
        let bmp = encode_qr_bmp(&matrix, module_px, 4)?;
        let decoded = NSImage::initWithData(NSImage::alloc(), &NSData::with_bytes(&bmp))
            .filter(|img| img.isValid() && !img.representations().is_empty())?;
        decoded.setSize(NSSize::new(QR_IMAGE_SIZE, QR_IMAGE_SIZE));
        decoded.setAccessibilityDescription(Some(&NSString::from_str(accessibility_label)));
        Some(decoded)
    };
    let image = if cacheable {
        QR_IMAGE_CACHE.with(|cache| {
            if let Some((cached_url, cached_image)) = cache.borrow().as_ref()
                && cached_url == url
            {
                return Some(cached_image.clone());
            }
            let decoded = build()?;
            *cache.borrow_mut() = Some((url.to_owned(), decoded.clone()));
            Some(decoded)
        })?
    } else {
        build()?
    };
    let view = NSImageView::imageViewWithImage(&image, mtm);
    view.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
    view.setTranslatesAutoresizingMaskIntoConstraints(false);
    view.widthAnchor()
        .constraintEqualToConstant(QR_IMAGE_SIZE)
        .setActive(true);
    view.heightAnchor()
        .constraintEqualToConstant(QR_IMAGE_SIZE)
        .setActive(true);
    Some(as_view(&view))
}

fn vertical(mtm: MainThreadMarker, spacing: CGFloat) -> Retained<NSStackView> {
    let stack = NSStackView::new(mtm);
    stack.setOrientation(NSUserInterfaceLayoutOrientation::Vertical);
    stack.setAlignment(NSLayoutAttribute::Leading);
    stack.setSpacing(spacing);
    stack
}

fn horizontal(mtm: MainThreadMarker, spacing: CGFloat, views: &[&NSView]) -> Retained<NSStackView> {
    let stack = NSStackView::stackViewWithViews(&NSArray::from_slice(views), mtm);
    stack.setOrientation(NSUserInterfaceLayoutOrientation::Horizontal);
    stack.setAlignment(NSLayoutAttribute::CenterY);
    stack.setSpacing(spacing);
    stack
}

/// Stretches a line across the popover, so its spacer pushes the trailing
/// controls to the right edge.
fn full_width(stack: Retained<NSStackView>) -> Retained<NSStackView> {
    fixed_width(stack, LINE_WIDTH)
}

/// Gives a line `width`, so its spacer pushes the trailing controls to its
/// right edge.
fn fixed_width(stack: Retained<NSStackView>, width: CGFloat) -> Retained<NSStackView> {
    stack.setTranslatesAutoresizingMaskIntoConstraints(false);
    stack
        .widthAnchor()
        .constraintEqualToConstant(width)
        .setActive(true);
    stack
}

/// Whether `rows` are taller than the list shows without scrolling.
fn taller_than_the_list(rows: &NSStackView) -> bool {
    rows.layoutSubtreeIfNeeded();
    rows.fittingSize().height > MAX_ROWS_HEIGHT
}

/// How a row text gives way to what [`holds`]: the lowest `resistance`
/// truncates first, and in a row too narrow for every text's `min_width`
/// the lowest `min_priority` gives up its minimum first.
#[derive(Debug, Clone, Copy)]
struct GivesWay {
    resistance: f32,
    min_width: CGFloat,
    min_priority: f32,
}

const NAME_GIVES_WAY: GivesWay = GivesWay {
    resistance: 300.0,
    min_width: 96.0,
    min_priority: 998.0,
};
/// The folder outlasts the branch: it may be all that tells two rows apart.
const FOLDER_GIVES_WAY: GivesWay = GivesWay {
    resistance: 260.0,
    min_width: 48.0,
    min_priority: 997.0,
};
const BRANCH_GIVES_WAY: GivesWay = GivesWay {
    resistance: 250.0,
    min_width: 64.0,
    min_priority: 996.0,
};
const ADDRESS_GIVES_WAY: GivesWay = GivesWay {
    resistance: 250.0,
    min_width: 96.0,
    min_priority: 998.0,
};
const VERSION_GIVES_WAY: GivesWay = GivesWay {
    resistance: 200.0,
    min_width: 36.0,
    min_priority: 995.0,
};

/// Updates `state.update_available` from a freshly checked cache entry while
/// suppressing versions already installed in this process lifetime.
fn apply_update_candidate(state: &mut ViewState, candidate: Option<UpdateAvailable>) -> bool {
    let effective = candidate.filter(|update| {
        state
            .installed_update_version
            .as_deref()
            .is_none_or(|installed| is_version_newer(&update.latest, installed))
    });
    if state.update_available != effective {
        state.update_available = effective;
        true
    } else {
        false
    }
}

/// What keeps a badge, button or state from being squeezed: above every
/// text's minimum, so a crowded row truncates texts instead.
const HOLD_PRIORITY: f32 = 999.0;

/// A text that a crowded row truncates before anything that [`holds`],
/// keeping its minimum width, or all of it when shorter, while the row has
/// room for that.
fn gives_way(field: &NSTextField, way: GivesWay) {
    field.setContentCompressionResistancePriority_forOrientation(
        way.resistance,
        objc2_app_kit::NSLayoutConstraintOrientation::Horizontal,
    );
    let minimum = field.widthAnchor().constraintGreaterThanOrEqualToConstant(
        field.intrinsicContentSize().width.min(way.min_width),
    );
    minimum.setPriority(way.min_priority);
    minimum.setActive(true);
}

/// A badge, button or state that a crowded row never squeezes.
fn holds(view: &NSView) {
    view.setContentCompressionResistancePriority_forOrientation(
        HOLD_PRIORITY,
        objc2_app_kit::NSLayoutConstraintOrientation::Horizontal,
    );
}

fn spacer(mtm: MainThreadMarker) -> Retained<NSView> {
    let view = NSView::new(mtm);
    view.setContentHuggingPriority_forOrientation(
        1.0,
        objc2_app_kit::NSLayoutConstraintOrientation::Horizontal,
    );
    view
}

fn card_box(mtm: MainThreadMarker, content: &NSStackView, width: CGFloat) -> Retained<NSView> {
    let box_view = NSBox::new(mtm);
    box_view.setBoxType(NSBoxType::Custom);
    box_view.setCornerRadius(8.0);
    box_view.setBorderWidth(1.0);
    box_view.setBorderColor(&NSColor::separatorColor());
    box_view.setFillColor(&NSColor::controlBackgroundColor());
    box_view.setContentViewMargins(NSSize::new(12.0, 10.0));
    box_view.setTranslatesAutoresizingMaskIntoConstraints(false);
    box_view
        .widthAnchor()
        .constraintEqualToConstant(width)
        .setActive(true);
    box_view.setContentView(Some(content));
    as_view(&box_view)
}

fn separator(mtm: MainThreadMarker, width: CGFloat) -> Retained<NSView> {
    let line = NSBox::new(mtm);
    line.setBoxType(NSBoxType::Separator);
    line.setTranslatesAutoresizingMaskIntoConstraints(false);
    line.widthAnchor()
        .constraintEqualToConstant(width)
        .setActive(true);
    as_view(&line)
}

/// Any view as a plain `NSView`, for stacks of mixed controls.
fn as_view(view: &impl AsRef<NSView>) -> Retained<NSView> {
    view.as_ref().retain()
}

fn open_url(url: &str) -> bool {
    NSURL::URLWithString(&NSString::from_str(url))
        .is_some_and(|url| NSWorkspace::sharedWorkspace().openURL(&url))
}

/// Whether the pasteboard took `text`.
fn copy_text(text: &str) -> bool {
    let pasteboard = NSPasteboard::generalPasteboard();
    pasteboard.clearContents();
    pasteboard.setString_forType(
        &NSString::from_str(text),
        &NSString::from_str(PASTEBOARD_STRING_TYPE),
    )
}

/// Copies a secret link restricted to this Mac (`CurrentHostOnly` prevents
/// Universal Clipboard sync) and publishes `org.nspasteboard.ConcealedType`
/// and `org.nspasteboard.TransientType` atomically on one `NSPasteboardItem`
/// so clipboard managers avoid persisting it.
fn copy_secret_text(text: &str) -> bool {
    let pasteboard = NSPasteboard::generalPasteboard();
    pasteboard.prepareForNewContentsWithOptions(NSPasteboardContentsOptions::CurrentHostOnly);
    let item = NSPasteboardItem::new();
    let ok = item.setString_forType(
        &NSString::from_str(text),
        &NSString::from_str(PASTEBOARD_STRING_TYPE),
    );
    if !ok {
        return false;
    }
    let empty = NSData::new();
    let concealed_ok = item.setData_forType(
        &empty,
        &NSString::from_str("org.nspasteboard.ConcealedType"),
    );
    let transient_ok = item.setData_forType(
        &empty,
        &NSString::from_str("org.nspasteboard.TransientType"),
    );
    if !concealed_ok || !transient_ok {
        return false;
    }
    let objects: Retained<NSArray<ProtocolObject<dyn objc2_app_kit::NSPasteboardWriting>>> =
        NSArray::from_slice(&[ProtocolObject::from_ref(&*item)]);
    pasteboard.writeObjects(&objects)
}

fn reveal_in_finder(path: &std::path::Path) {
    let url = NSURL::fileURLWithPath(&NSString::from_str(&path.to_string_lossy()));
    NSWorkspace::sharedWorkspace()
        .activateFileViewerSelectingURLs(&NSArray::from_retained_slice(&[url]));
}

/// Renders the popover for `snapshot` to a PNG, with the given sessions'
/// details expanded, for design review.
#[cfg(feature = "menu-preview")]
pub(super) fn render_png(
    mtm: MainThreadMarker,
    snapshot: Snapshot,
    expanded: &[usize],
    dark: bool,
    legacy_scrollers: bool,
    path: &std::path::Path,
) -> Result<(), String> {
    use objc2_app_kit::{NSAppearance, NSAppearanceCustomization, NSBitmapImageFileType};

    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    let (worker, _requests) = mpsc::channel();
    let controller = Controller::new(
        mtm,
        worker,
        LpmRoot::from_dir("/tmp"),
        std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0)),
        ReadySignal::none(),
    );
    let expanded = expanded
        .iter()
        .filter_map(|index| snapshot.sessions.get(*index))
        .map(session_key)
        .collect();
    let state = ViewState {
        refresh: RefreshState::showing(snapshot),
        expanded,
        ..ViewState::default()
    };
    let mut builder = ViewBuilder {
        mtm,
        target: &controller,
        actions: Vec::new(),
        epoch: 0,
        summary: None,
        refresh_button: None,
        scroll: None,
        scroll_to_bottom: false,
        live_tunnels: HashMap::new(),
        scroller_style: if legacy_scrollers {
            NSScrollerStyle::Legacy
        } else {
            NSScrollerStyle::Overlay
        },
        row_width: LINE_WIDTH,
    };
    let content = builder.content(&state);
    let backdrop = NSBox::new(mtm);
    backdrop.setBoxType(NSBoxType::Custom);
    backdrop.setBorderWidth(0.0);
    backdrop.setFillColor(&NSColor::windowBackgroundColor());
    backdrop.setContentViewMargins(objc2_foundation::NSSize::new(0.0, 0.0));
    backdrop.setContentView(Some(&content));
    let appearance_name = if dark {
        "NSAppearanceNameDarkAqua"
    } else {
        "NSAppearanceNameAqua"
    };
    if let Some(appearance) = NSAppearance::appearanceNamed(&NSString::from_str(appearance_name)) {
        backdrop.setAppearance(Some(&appearance));
    }
    content.layoutSubtreeIfNeeded();
    let size = content.fittingSize();
    backdrop.setFrameSize(size);
    backdrop.layoutSubtreeIfNeeded();
    let bounds = backdrop.bounds();
    let image = backdrop
        .bitmapImageRepForCachingDisplayInRect(bounds)
        .ok_or("no bitmap for the popover")?;
    backdrop.cacheDisplayInRect_toBitmapImageRep(bounds, &image);
    // SAFETY: an empty property dictionary is valid for PNG output.
    let png = unsafe {
        image.representationUsingType_properties(
            NSBitmapImageFileType::PNG,
            &objc2_foundation::NSDictionary::new(),
        )
    }
    .ok_or("PNG encoding failed")?;
    std::fs::write(path, png.to_vec()).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unchanged_scan_rebuilds_only_while_details_with_ages_are_expanded() {
        let unchanged = super::super::refresh::Finished {
            rescan: false,
            changed: false,
            accepted_snapshot: true,
        };
        let changed = super::super::refresh::Finished {
            changed: true,
            ..unchanged
        };

        assert!(!rebuilds_after_scan(unchanged, false));
        assert!(rebuilds_after_scan(unchanged, true));
        assert!(rebuilds_after_scan(changed, false));
    }

    #[test]
    fn the_click_that_closed_the_popover_does_not_open_it_again() {
        let now = std::time::Instant::now();

        assert!(closed_by_this_click(
            Some(now),
            now + std::time::Duration::from_millis(80)
        ));
        assert!(!closed_by_this_click(
            Some(now),
            now + std::time::Duration::from_secs(1)
        ));
        assert!(!closed_by_this_click(None, now));
    }

    #[test]
    fn only_a_failed_preview_check_scans_the_list_again() {
        let url = || Ok("http://localhost:3000/".to_string());

        assert_eq!(after_resolution(url(), UrlUse::Open, true), (None, false));
        assert_eq!(
            after_resolution(url(), UrlUse::Copy, true),
            (Some("Copied http://localhost:3000/".to_string()), false)
        );
        assert_eq!(
            after_resolution(url(), UrlUse::Copy, false),
            (
                Some("macOS could not copy http://localhost:3000/.".to_string()),
                false
            ),
            "a copy the pasteboard refused was reported as copied"
        );
        assert!(!after_resolution(url(), UrlUse::Open, false).1);
        assert_eq!(
            after_resolution(Err("the session changed".to_string()), UrlUse::Copy, false),
            (Some("the session changed".to_string()), true)
        );
    }

    fn plain_row(state: crate::model::SessionState) -> crate::model::SessionView {
        crate::model::SessionView {
            id: None,
            generation: None,
            project_dir: PathBuf::from("/code/shop"),
            project: crate::label::ProjectLabel {
                name: "shop".to_string(),
                branch: None,
                folder: "shop".to_string(),
                worktree: false,
            },
            show_folder: false,
            distinct_folder: None,
            service: None,
            services: Vec::new(),
            script: None,
            is_passive_script: false,
            worktree_root: None,
            state,
            readiness: None,
            started_at_ms: None,
            ready_at_ms: None,
            preview: None,
            proxy_hosts: Vec::new(),
            environment: None,
            lan: None,
            tunnel: None,
            cache: Some(crate::model::CacheBadge::LocalOnly {
                provider: "LPM.dev".to_string(),
            }),
            log_file: None,
            lpm_pid: 0,
            lpm_identity: None,
            local_origin: true,
            shared_controller_sessions: 1,
        }
    }

    #[test]
    fn the_menu_header_counts_each_state_like_the_list() {
        use crate::model::SessionState;

        let state = ViewState {
            refresh: super::super::refresh::RefreshState::showing(Snapshot {
                sessions: vec![
                    plain_row(SessionState::NotListening),
                    plain_row(SessionState::Unverified),
                    plain_row(SessionState::Unverified),
                ],
                inactive: Vec::new(),
                discovery: crate::model::Discovery::default(),
                observed_at_ms: 0,
            }),
            ..ViewState::default()
        };

        assert_eq!(
            summary_text(&state),
            "0 running, 1 port closed, 2 not verified"
        );
    }

    #[test]
    fn a_row_leaves_out_a_cache_badge_its_checkout_shows_already() {
        let row = plain_row(crate::model::SessionState::Ready);

        assert_eq!(row_badges(&row, true).len(), 1);
        assert!(
            row_badges(&row, false).is_empty(),
            "a second launch in one checkout repeated the cache badge"
        );
    }

    #[test]
    fn rows_that_carry_one_id_expand_on_their_own() {
        let row = |project_dir: &str| crate::model::SessionView {
            id: lpm_runner::dev_session::DevSessionId::try_from("a".repeat(32)).ok(),
            generation: Some(1),
            project_dir: PathBuf::from(project_dir),
            project: crate::label::ProjectLabel {
                name: "shop".to_string(),
                branch: None,
                folder: "shop".to_string(),
                worktree: false,
            },
            show_folder: true,
            distinct_folder: None,
            service: None,
            services: Vec::new(),
            script: None,
            is_passive_script: false,
            worktree_root: None,
            state: crate::model::SessionState::Ready,
            readiness: None,
            started_at_ms: None,
            ready_at_ms: None,
            preview: None,
            proxy_hosts: Vec::new(),
            environment: None,
            lan: None,
            tunnel: None,
            cache: None,
            log_file: None,
            lpm_pid: 0,
            lpm_identity: None,
            local_origin: true,
            shared_controller_sessions: 1,
        };

        assert_ne!(
            session_key(&row("/code/shop")),
            session_key(&row("/copy/shop"))
        );
        assert_eq!(
            session_key(&row("/code/shop")),
            session_key(&row("/code/shop"))
        );
    }

    #[test]
    fn a_url_checked_too_long_before_it_is_used_is_not_used() {
        let url = || Ok("http://localhost:3000/".to_string());

        assert_eq!(
            still_fresh(url(), std::time::Duration::from_millis(100)),
            url()
        );
        assert!(
            still_fresh(url(), std::time::Duration::from_secs(5)).is_err(),
            "a URL checked long ago was still opened"
        );
    }

    #[test]
    fn a_crowded_row_truncates_its_texts_before_it_squeezes_a_control() {
        let texts = [
            NAME_GIVES_WAY,
            FOLDER_GIVES_WAY,
            BRANCH_GIVES_WAY,
            ADDRESS_GIVES_WAY,
        ];
        for text in texts {
            assert!(text.min_priority < HOLD_PRIORITY, "{text:?}");
            assert!(text.resistance < text.min_priority, "{text:?}");
        }
        const {
            assert!(BRANCH_GIVES_WAY.min_priority < FOLDER_GIVES_WAY.min_priority);
            assert!(FOLDER_GIVES_WAY.min_priority < NAME_GIVES_WAY.min_priority);
        }
    }

    #[test]
    fn a_check_the_mac_slept_through_is_too_old_to_use() {
        let url = || Ok("http://localhost:3000/".to_string());
        let second = std::time::Duration::from_secs(1);
        let checked = CheckedAt {
            began: Some(10 * second),
            ran: second,
        };

        assert_eq!(still_fresh(url(), checked.age(Some(12 * second))), url());
        assert!(
            still_fresh(url(), checked.age(Some(3_600 * second))).is_err(),
            "a URL checked before a sleep was opened after it"
        );
        // Asleep for an hour while the check ran: it finished half a second
        // ago, yet what it saw first is an hour old.
        let finished_after_the_sleep = 3_611 * second + second / 2;
        assert!(still_fresh(url(), checked.age(Some(finished_after_the_sleep))).is_err());
        assert!(still_fresh(url(), checked.age(None)).is_err());
        let now = continuous_clock().expect("the continuous clock reads");
        assert!(continuous_clock().unwrap() >= now);
    }

    #[test]
    fn a_reveal_the_requester_stopped_waiting_for_is_never_shown() {
        let held = std::cell::RefCell::new(Vec::new());
        let stuck = post_and_wait(
            |ticket| held.borrow_mut().push(ticket),
            std::time::Duration::from_millis(50),
        );
        assert!(stuck.is_err());

        let late = held.borrow_mut().pop().unwrap();
        assert!(
            !take_reveal(&late, None, None),
            "a reveal reported as unanswered was shown later"
        );

        let second = std::time::Duration::from_secs(1);
        let held = std::cell::RefCell::new(Vec::new());
        let _ = post_and_wait(|ticket| held.borrow_mut().push(ticket), second / 1000);
        let ticket = held.borrow_mut().pop().unwrap();
        assert!(
            !take_reveal(
                &Ticket::new().0,
                Some(10 * second),
                Some(10 * second - second / 10)
            ),
            "a reveal taken after its client stopped waiting was shown"
        );
        let (fresh, _woken) = Ticket::new();
        assert!(take_reveal(&fresh, Some(10 * second), Some(9 * second)));
        assert!(!fresh.take(), "one reveal was taken twice");
        let (older_client, _woken) = Ticket::new();
        assert!(
            take_reveal(&older_client, None, None),
            "an older client's reveal was refused"
        );
        assert!(!take_reveal(&ticket, None, None));
    }

    #[test]
    fn a_reveal_waits_while_its_client_does_but_never_longer_than_any_client() {
        let now = std::time::Duration::from_secs(100);
        let second = std::time::Duration::from_secs(1);

        assert_eq!(reveal_wait(None, Some(now)), REVEAL_WAIT);
        assert_eq!(reveal_wait(Some(now + second), None), REVEAL_WAIT);
        assert_eq!(
            reveal_wait(Some(now + second), Some(now)),
            second - REPLY_MARGIN
        );
        assert_eq!(reveal_wait(Some(now), Some(now)), std::time::Duration::ZERO);
        assert_eq!(
            reveal_wait(Some(now + 3_600 * second), Some(now)),
            crate::control::IO_TIMEOUT,
            "a far-off deadline held the control thread"
        );
    }

    #[test]
    fn the_worker_tells_the_menu_to_quit_once_its_home_was_replaced() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = crate::control::MenuPaths {
            lock: temp.path().join("home").join("menu.lock"),
            socket: temp.path().join("short").join("menu.sock"),
        };
        let served = std::sync::Arc::new(
            crate::control::ControlServer::bind(&paths)
                .unwrap()
                .unwrap()
                .serve(crate::control::MenuIdentity::new("1", None), |_| Ok(()))
                .unwrap(),
        );
        let control = std::sync::Arc::downgrade(&served);
        assert!(keep_reachable_off_main(&control).is_none());

        std::fs::rename(temp.path().join("home"), temp.path().join("home.old")).unwrap();

        assert!(matches!(
            keep_reachable_off_main(&control),
            Some(MainMessage::Orphaned)
        ));
        drop(served);
        assert!(
            keep_reachable_off_main(&control).is_none(),
            "a check outlived the menu's control"
        );
    }

    #[test]
    fn an_empty_list_from_a_partial_scan_never_says_nothing_runs() {
        let (complete, hint) = empty_list_text(true);
        assert_eq!(complete, "No sessions are running.");
        assert!(hint.is_some());

        let (partial, hint) = empty_list_text(false);
        assert!(!partial.contains("running"), "{partial}");
        assert_eq!(hint, None, "the partial-scan warning explains it");
    }

    #[test]
    fn a_quit_the_main_thread_never_takes_ends_the_menu_anyway() {
        let exited = std::cell::Cell::new(false);
        quit_or_exit(
            |ticket| {
                assert!(ticket.take());
            },
            std::time::Duration::from_secs(1),
            || exited.set(true),
        );
        assert!(
            !exited.get(),
            "a quit the main thread took exited the process"
        );

        let held = std::cell::RefCell::new(Vec::new());
        quit_or_exit(
            |ticket| held.borrow_mut().push(ticket),
            std::time::Duration::from_millis(50),
            || exited.set(true),
        );
        assert!(exited.get(), "a stuck main thread kept the menu running");
        assert!(
            !held.borrow()[0].take(),
            "the main thread could still act on a quit given up on"
        );
    }

    #[test]
    fn a_click_while_the_popover_closes_opens_it_once_closed_unless_it_closed_it() {
        let now = std::time::Instant::now();
        let just_now = now - std::time::Duration::from_millis(50);
        let a_while_ago = now - std::time::Duration::from_secs(5);

        assert_eq!(toggle_for(PopoverPhase::Shown, None, now), Toggle::Close);
        assert_eq!(
            toggle_for(PopoverPhase::Closing, Some(just_now), now),
            Toggle::Nothing,
            "the click that closed the popover opened it again"
        );
        assert_eq!(
            toggle_for(PopoverPhase::Closing, Some(a_while_ago), now),
            Toggle::ShowWhenClosed
        );
        assert_eq!(
            toggle_for(PopoverPhase::Closed, Some(just_now), now),
            Toggle::Nothing
        );
        assert_eq!(
            toggle_for(PopoverPhase::Closed, Some(a_while_ago), now),
            Toggle::Show
        );
        assert_eq!(toggle_for(PopoverPhase::Closed, None, now), Toggle::Show);
    }

    #[test]
    fn only_a_popover_on_screen_has_its_content_rebuilt() {
        assert!(PopoverPhase::Shown.rebuilds());
        assert!(
            !PopoverPhase::Closing.rebuilds(),
            "content was swapped while the popover closed"
        );
        assert!(!PopoverPhase::Closed.rebuilds());
    }

    #[test]
    fn the_menu_bar_icon_is_an_18_point_pdf_whose_index_points_at_its_objects() {
        let pdf = MENU_ICON_PDF;
        assert!(pdf.starts_with(b"%PDF-1."));
        let text = String::from_utf8_lossy(pdf);
        assert!(text.contains("/MediaBox [0 0 18 18]"), "{text}");
        let xref = text.rfind("startxref").unwrap();
        let offset: usize = text[xref + "startxref".len()..]
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert!(text[offset..].starts_with("xref"));
        for (number, line) in text[offset..].lines().skip(3).take(5).enumerate() {
            let at: usize = line.split_whitespace().next().unwrap().parse().unwrap();
            assert!(
                text[at..].starts_with(&format!("{} 0 obj", number + 1)),
                "object {} is not where the index says",
                number + 1
            );
        }
    }

    #[test]
    fn a_reveal_taken_just_as_the_wait_ends_counts_as_shown() {
        // Taken before its waiter decides: whichever comes first wins, so
        // the client never hears "did not respond" for a menu that showed.
        let taken = post_and_wait(
            |ticket| {
                assert!(ticket.take());
            },
            std::time::Duration::ZERO,
        );
        assert_eq!(taken, Ok(()));
    }

    #[test]
    fn a_reveal_succeeds_only_once_the_main_thread_takes_it() {
        let taken = post_and_wait(
            |ticket| {
                let _ = ticket.take();
            },
            std::time::Duration::from_secs(1),
        );
        assert_eq!(taken, Ok(()));

        let held = std::cell::RefCell::new(Vec::new());
        let stuck = post_and_wait(
            |ticket| held.borrow_mut().push(ticket),
            std::time::Duration::from_millis(100),
        );
        assert!(
            stuck.is_err(),
            "a stuck main thread passed for a shown menu"
        );
    }

    #[test]
    fn a_worker_that_panics_closes_its_channel_before_it_reports() {
        let (sender, receiver) = mpsc::channel::<u8>();
        let closed_first = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = std::sync::Arc::clone(&closed_first);

        let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            run_guarded(
                receiver,
                move || {
                    observed.store(sender.send(1).is_err(), std::sync::atomic::Ordering::SeqCst);
                },
                |_| panic!("scan failed"),
            );
        }));

        assert!(ended.is_err());
        assert!(
            closed_first.load(std::sync::atomic::Ordering::SeqCst),
            "the menu could still send to the worker it was told had stopped"
        );
    }

    #[test]
    fn a_worker_that_panics_reports_it_and_one_that_returns_does_not() {
        let reported = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = || {
            let reported = std::sync::Arc::clone(&reported);
            move || {
                reported.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        };

        drop(OnPanic(count()));
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = OnPanic(count());
            panic!("scan failed");
        }));

        assert!(panicked.is_err());
        assert_eq!(reported.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn a_button_tag_carries_the_render_that_made_it() {
        for (epoch, index) in [
            (0, 0),
            (1, 7),
            (u32::MAX, 4_000),
            (12, usize::from(u16::MAX)),
        ] {
            assert_eq!(split_action_tag(action_tag(epoch, index)), (epoch, index));
        }
        assert_ne!(action_tag(1, 3), action_tag(2, 3));
    }

    #[test]
    fn detail_lines_and_session_key_surface_and_separate_script_labels() {
        let mut start = plain_row(crate::model::SessionState::Ready);
        start.script = Some("start".to_string());
        let mut preview = start.clone();
        preview.script = Some("preview".to_string());

        let lines = detail_lines(&start, 0);
        assert!(
            lines.iter().any(|line| line == "Script: start"),
            "missing script detail line: {lines:?}"
        );
        assert_ne!(session_key(&start), session_key(&preview));
    }

    #[test]
    fn phone_view_invalidates_when_session_changes_generation_or_stops_listening() {
        let id = DevSessionId::try_from("b".repeat(32)).unwrap();
        let mut session = plain_row(SessionState::Ready);
        session.id = Some(id.clone());
        session.generation = Some(2);
        session.preview = Some(crate::model::Preview {
            url: "http://localhost:3000/".to_string(),
            host: "localhost".to_string(),
            scheme: lpm_common::LocalScheme::Http,
            port: 3000,
            base_path: "/".to_string(),
            listening: true,
            listeners: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)],
            owners: vec![42],
        });
        session.lan = Some(LanAccess::Server);

        let phone = PhoneViewState {
            plan: PhonePlan {
                session_id: id,
                generation: 2,
                title: "shop".to_string(),
                destinations: vec![crate::qr::PhoneDestination {
                    label: "Wi-Fi (en0)".to_string(),
                    url: "http://192.168.1.42:3000/".to_string(),
                    access: PhoneAccess::Lan {
                        interface_name: "en0".to_string(),
                        interface_type: "Wi-Fi".to_string(),
                        ip: "192.168.1.42".to_string(),
                        scheme: lpm_common::LocalScheme::Http,
                        port: 3000,
                    },
                    https_trust_hint: HttpsTrustHint::None,
                    requires_tunnel_token: false,
                }],
                warnings: Vec::new(),
                loopback_only: false,
                network_hint_command: None,
            },
            selected: 0,
            selected_url: None,
        };

        let make_snapshot = |s: SessionView| Snapshot {
            sessions: vec![s],
            inactive: Vec::new(),
            discovery: crate::model::Discovery::default(),
            observed_at_ms: 0,
        };

        assert!(phone.still_matches(&make_snapshot(session.clone())));

        // A LAN session whose plan currently has zero reachable destinations must NOT
        // falsely invalidate on refresh.
        let empty_lan_phone = PhoneViewState {
            plan: PhonePlan {
                destinations: Vec::new(),
                ..phone.plan.clone()
            },
            selected: 0,
            selected_url: None,
        };
        assert!(empty_lan_phone.still_matches(&make_snapshot(session.clone())));

        let mut next_gen = session.clone();
        next_gen.generation = Some(3);
        assert!(!phone.still_matches(&make_snapshot(next_gen)));

        let mut stopped = session.clone();
        stopped.preview.as_mut().unwrap().listening = false;
        assert!(!phone.still_matches(&make_snapshot(stopped)));

        let mut lan_removed = session.clone();
        lan_removed.lan = None;
        assert!(!phone.still_matches(&make_snapshot(lan_removed)));

        let duplicated = Snapshot {
            sessions: vec![session.clone(), session],
            inactive: Vec::new(),
            discovery: crate::model::Discovery::default(),
            observed_at_ms: 0,
        };
        assert!(!phone.still_matches(&duplicated));
    }

    #[test]
    fn detail_lines_keep_preview_url_visible_when_row_displays_proxy_host() {
        let mut session = plain_row(SessionState::Ready);
        session.preview = Some(crate::model::Preview {
            url: "http://localhost:4321/docs".to_string(),
            host: "localhost".to_string(),
            scheme: lpm_common::LocalScheme::Http,
            port: 4321,
            base_path: "/docs".to_string(),
            listening: true,
            listeners: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            owners: vec![1],
        });
        session.proxy_hosts = vec!["docs.localhost".to_string()];
        let lines = detail_lines(&session, 0);
        assert!(
            lines
                .iter()
                .any(|line| line == "Preview: http://localhost:4321/docs"),
            "missing preview URL in detail lines: {lines:?}"
        );
    }

    #[test]
    fn apply_update_candidate_suppresses_already_installed_version_and_accepts_newer() {
        let mut state = ViewState::default();
        let v91 = UpdateAvailable {
            latest: "0.91.0".to_string(),
            channel: "stable",
        };
        assert!(apply_update_candidate(&mut state, Some(v91.clone())));
        assert_eq!(state.update_available, Some(v91.clone()));

        state.installed_update_version = Some("0.91.0".to_string());
        assert!(apply_update_candidate(&mut state, Some(v91)));
        assert_eq!(state.update_available, None);

        let v92 = UpdateAvailable {
            latest: "0.92.0".to_string(),
            channel: "stable",
        };
        assert!(apply_update_candidate(&mut state, Some(v92.clone())));
        assert_eq!(state.update_available, Some(v92));
    }

    #[test]
    fn crons_tab_summary_counts_total_and_active_jobs() {
        let state = ViewState {
            active_tab: ActiveTab::Crons,
            crons: Some(CronTabSnapshot {
                jobs: vec![
                    CronJobItem {
                        id: "j1".to_string(),
                        name: "sync".to_string(),
                        project_label: "Storefront".to_string(),
                        project_dir: None,
                        schedule_description: "Every 15 minutes".to_string(),
                        enabled: true,
                        state: JobHealthState::Active,
                        is_running: false,
                        next_fire_utc: Some(2000),
                        last_run: None,
                    },
                    CronJobItem {
                        id: "j2".to_string(),
                        name: "rebuild".to_string(),
                        project_label: "Docs".to_string(),
                        project_dir: None,
                        schedule_description: "Daily at 03:00".to_string(),
                        enabled: false,
                        state: JobHealthState::Paused,
                        is_running: false,
                        next_fire_utc: None,
                        last_run: None,
                    },
                ],
                recent_runs: Vec::new(),
                dispatcher_stalled: false,
                observed_at_utc: 1000,
            }),
            ..ViewState::default()
        };
        assert_eq!(tab_summary_text(&state), "2 jobs · 1 active");
    }

    fn sample_profile_snapshot(
        logged_in: bool,
        username: Option<&str>,
        generation: &str,
        observed_at_utc: i64,
    ) -> ProfileSnapshot {
        ProfileSnapshot {
            schema_version: crate::profile::PROFILE_SCHEMA_VERSION,
            logged_in,
            username: username.map(str::to_string),
            email_masked: username.map(|u| format!("{u}@lpm.dev")),
            plan: logged_in.then(|| "Pro".to_string()),
            pool_access: Some(false),
            mfa_enabled: Some(false),
            secure_storage: "Keychain".to_string(),
            storage_degraded: false,
            account_generation: generation.to_string(),
            usage: Default::default(),
            local_store: Default::default(),
            scopes: Vec::new(),
            connections: Vec::new(),
            observed_at_utc,
            error: None,
        }
    }

    #[test]
    fn logout_during_inflight_profile_fetch_coalesces_followup_and_bumps_epochs() {
        let mut state = ViewState {
            active_tab: ActiveTab::Profile,
            phase: PopoverPhase::Shown,
            ..ViewState::default()
        };
        state.verifying_connections.insert("lpm.dev".to_string());

        let initial = state.begin_profile_refresh(false, 1000);
        assert_eq!(
            initial,
            ProfileRefreshPlan::Spawn {
                request_id: 1,
                force: false,
                fresh_in_memory: None,
            }
        );
        assert_eq!(state.profile_in_flight_request_id, Some(1));
        assert!(state.profile_loading);

        let verify_epoch_before = state.profile_verify_epoch;
        let refresh_now = state.apply_logout_finished(LogoutOutcome {
            ok: true,
            local_cleared: true,
            should_refresh: true,
            message: "Logged out of lpm.dev.".to_string(),
        });
        assert!(refresh_now);
        assert!(state.verifying_connections.is_empty());
        assert_ne!(state.profile_verify_epoch, verify_epoch_before);
        assert_eq!(state.profile_request_id, 2);

        // Starting forced refresh while superseded request 1 is still in flight
        // coalesces into a single queued retry instead of spawning concurrently.
        assert_eq!(
            state.begin_profile_refresh(true, 1005),
            ProfileRefreshPlan::Skip
        );
        assert!(state.profile_loading);
        assert!(state.profile_pending_force);

        // Stale reply from request 1 is discarded and triggers the queued retry.
        let stale_outcome = state.apply_profile_loaded(
            1,
            Ok(sample_profile_snapshot(true, Some("neo"), "gen-1", 1001)),
            true,
        );
        assert!(!stale_outcome.should_render);
        assert!(stale_outcome.retry_force);
        assert_eq!(state.profile_in_flight_request_id, None);
        assert!(state.profile.is_none());

        // Follow-up forced refresh now spawns cleanly.
        assert_eq!(
            state.begin_profile_refresh(true, 1006),
            ProfileRefreshPlan::Spawn {
                request_id: 3,
                force: true,
                fresh_in_memory: None,
            }
        );
    }

    #[test]
    fn repeated_forced_profile_refreshes_do_not_discard_inflight_forced_fetch() {
        let mut state = ViewState::default();
        assert_eq!(
            state.begin_profile_refresh(true, 1000),
            ProfileRefreshPlan::Spawn {
                request_id: 1,
                force: true,
                fresh_in_memory: None,
            }
        );
        for _ in 0..5 {
            assert_eq!(
                state.begin_profile_refresh(true, 1001),
                ProfileRefreshPlan::Skip
            );
        }
        assert_eq!(state.profile_in_flight_request_id, Some(1));
        assert!(!state.profile_pending_force);

        let outcome = state.apply_profile_loaded(
            1,
            Ok(sample_profile_snapshot(true, Some("neo"), "gen-1", 1001)),
            true,
        );
        assert!(!outcome.retry_force);
        assert!(state.profile.is_some());
    }

    #[test]
    fn reopening_profile_while_superseded_fetch_is_in_flight_queues_followup() {
        let mut state = ViewState {
            active_tab: ActiveTab::Sessions,
            phase: PopoverPhase::Closed,
            profile: Some(sample_profile_snapshot(true, Some("neo"), "gen-1", 1000)),
            profile_was_disk_cached: true,
            ..ViewState::default()
        };
        assert!(matches!(
            state.begin_profile_refresh(false, 1010),
            ProfileRefreshPlan::Spawn { request_id: 1, .. }
        ));

        // Prune finishes while closed -> invalidates request 1 without queuing yet.
        assert!(!state.apply_store_pruned(Ok(StorePruneResult {
            bytes_freed: 1024,
            message: "Cleaned local store (1 KB freed).".to_string(),
        })));
        assert_eq!(state.profile.as_ref().unwrap().observed_at_utc, 0);

        // User reopens Profile before request 1 finishes (non-forced refresh).
        state.active_tab = ActiveTab::Profile;
        state.phase = PopoverPhase::Shown;
        assert_eq!(
            state.begin_profile_refresh(false, 1011),
            ProfileRefreshPlan::Skip
        );
        assert!(state.profile_pending_force);
        assert!(state.profile_loading);

        // When stale request 1 finishes, it is discarded AND triggers the queued refresh.
        let outcome = state.apply_profile_loaded(
            1,
            Ok(sample_profile_snapshot(true, Some("neo"), "gen-1", 1011)),
            true,
        );
        assert!(!outcome.should_render);
        assert!(outcome.retry_force);
        assert_eq!(state.profile.as_ref().unwrap().observed_at_utc, 0);
    }

    #[test]
    fn account_switch_and_external_invalidation_bump_verify_epoch_and_clear_stale_identity() {
        let mut state = ViewState {
            active_tab: ActiveTab::Profile,
            phase: PopoverPhase::Shown,
            profile: Some(sample_profile_snapshot(true, Some("alice"), "gen-a", 1000)),
            profile_was_disk_cached: true,
            profile_error: Some("transient error".to_string()),
            ..ViewState::default()
        };
        state.verifying_connections.insert("lpm.dev".to_string());
        let epoch_before = state.profile_verify_epoch;

        assert_eq!(
            state.begin_profile_refresh(false, 1010),
            ProfileRefreshPlan::Spawn {
                request_id: 1,
                force: false,
                fresh_in_memory: Some(FreshInMemoryProfile {
                    generation: "gen-a".to_string(),
                    observed_at_utc: 1000,
                    had_disk_cache: true,
                }),
            }
        );
        // Non-forced refresh on fresh in-memory profile does not flash loading state.
        assert!(!state.profile_loading);

        // External generation change clears Alice immediately before subprocess finishes.
        assert!(state.apply_profile_account_invalidated(1));
        assert!(state.profile.is_none());
        assert!(state.profile_loading);
        assert!(state.verifying_connections.is_empty());
        assert_ne!(state.profile_verify_epoch, epoch_before);

        let outcome = state.apply_profile_loaded(
            1,
            Ok(sample_profile_snapshot(true, Some("bob"), "gen-b", 1010)),
            true,
        );
        assert!(outcome.should_render);
        assert!(state.profile_error.is_none());
        assert_eq!(
            state.profile.as_ref().and_then(|p| p.username.as_deref()),
            Some("bob")
        );
    }

    #[test]
    fn cache_hint_does_not_overwrite_existing_in_memory_snapshot() {
        let mut state = ViewState {
            active_tab: ActiveTab::Profile,
            phase: PopoverPhase::Shown,
            profile: Some(sample_profile_snapshot(true, Some("neo"), "gen-1", 1050)),
            ..ViewState::default()
        };
        assert!(matches!(
            state.begin_profile_refresh(false, 1200),
            ProfileRefreshPlan::Spawn { request_id: 1, .. }
        ));
        assert!(
            !state.apply_profile_cache_hint(
                1,
                sample_profile_snapshot(true, Some("neo"), "gen-1", 900),
            )
        );
        assert_eq!(state.profile.as_ref().unwrap().observed_at_utc, 1050);
    }

    #[test]
    fn logout_timeout_expires_cached_profile_and_requests_refresh() {
        let mut state = ViewState {
            active_tab: ActiveTab::Profile,
            phase: PopoverPhase::Shown,
            profile: Some(sample_profile_snapshot(true, Some("neo"), "gen-1", 1000)),
            ..ViewState::default()
        };
        let refresh_now = state.apply_logout_finished(LogoutOutcome {
            ok: false,
            local_cleared: false,
            should_refresh: true,
            message: "Timed out logging out.".to_string(),
        });
        assert!(refresh_now);
        assert_eq!(state.profile.as_ref().unwrap().observed_at_utc, 0);
    }

    #[test]
    fn silent_cron_refresh_does_not_flash_refreshing_footer_copy() {
        let mut state = ViewState {
            active_tab: ActiveTab::Crons,
            crons_loading: true,
            crons_show_loading: false,
            crons_stale: true,
            crons: Some(CronTabSnapshot {
                jobs: vec![CronJobItem {
                    id: "j1".to_string(),
                    name: "sync".to_string(),
                    project_label: "Storefront".to_string(),
                    project_dir: None,
                    schedule_description: "Every 15 minutes".to_string(),
                    enabled: true,
                    state: JobHealthState::Active,
                    is_running: false,
                    next_fire_utc: Some(2000),
                    last_run: None,
                }],
                recent_runs: Vec::new(),
                dispatcher_stalled: false,
                observed_at_utc: 1000,
            }),
            ..ViewState::default()
        };
        assert_eq!(tab_refresh_title(&state), "Refresh");
        assert_eq!(tab_summary_text(&state), "1 job · 1 active");

        state.crons_show_loading = true;
        assert_eq!(tab_refresh_title(&state), "Refreshing…");
        assert_eq!(tab_summary_text(&state), "1 job · 1 active · refreshing");
    }

    #[test]
    fn recent_cron_run_icon_and_log_availability_cover_all_statuses() {
        assert_eq!(
            recent_run_icon_spec(RunStatus::Succeeded),
            ("check-circle", "Succeeded", true, false, false)
        );
        assert_eq!(
            recent_run_icon_spec(RunStatus::Failed),
            ("x-circle", "Failed", false, false, true)
        );
        assert_eq!(
            recent_run_icon_spec(RunStatus::TimedOut),
            ("warning-circle", "Timed out", false, true, false)
        );
        assert_eq!(
            recent_run_icon_spec(RunStatus::Replaced),
            ("arrows-clockwise", "Replaced", false, false, false)
        );
        assert_eq!(
            recent_run_icon_spec(RunStatus::SecretsLocked),
            ("x-circle", "Secrets locked", false, false, true)
        );
        assert_eq!(
            recent_run_icon_spec(RunStatus::EnvUnresolvable),
            ("x-circle", "Environment error", false, false, true)
        );
        assert_eq!(
            recent_run_icon_spec(RunStatus::SpawnFailed),
            ("x-circle", "Failed to start", false, false, true)
        );
        for skipped in [
            RunStatus::SkippedOverlap,
            RunStatus::SkippedProjectMissing,
            RunStatus::SkippedNeedsApproval,
        ] {
            assert_eq!(
                recent_run_icon_spec(skipped),
                ("clock", "Skipped", false, false, false)
            );
        }

        let base_run = RecentCronRun {
            run_id: "r1".to_string(),
            job_id: "j1".to_string(),
            job_name: "sync".to_string(),
            project_label: "App".to_string(),
            status: RunStatus::Succeeded,
            trigger: RunTrigger::Schedule,
            started_at_utc: 100,
            ended_at_utc: 108,
            duration_ms: 8_000,
            exit_code: Some(0),
            log_file: None,
            message: None,
        };
        assert!(!recent_run_has_log(&base_run));
        let mut with_log = base_run.clone();
        with_log.log_file = Some("r1.log".to_string());
        assert!(recent_run_has_log(&with_log));
        let mut with_msg = base_run;
        with_msg.message = Some("spawn failed".to_string());
        assert!(recent_run_has_log(&with_msg));
    }

    #[test]
    fn session_detail_rows_and_embedded_vector_icons_are_well_formed() {
        let mut session = plain_row(SessionState::Ready);
        session.script = Some("dev".to_string());
        session.lan = Some(LanAccess::Lpm {
            scheme: lpm_common::LocalScheme::Http,
            port: 4103,
        });
        let rows = session_detail_rows(&session, 0);
        assert_eq!(rows[0].label, "Status");
        assert_eq!(rows[0].style, DetailValueStyle::Ready);
        assert!(
            rows.iter()
                .any(|r| r.label == "Folder" && r.style == DetailValueStyle::Monospace)
        );
        assert!(rows.iter().any(|r| r.label == "Script" && r.value == "dev"));
        assert!(
            rows.iter()
                .any(|r| r.label == "Network" && r.value.contains("4103"))
        );

        assert!(BRAND_ICON_PDF.starts_with(b"%PDF-1.4"));
        for name in [
            "arrow-square-out",
            "arrow-up",
            "arrows-clockwise",
            "caret-down",
            "caret-right",
            "check-circle",
            "clock",
            "copy",
            "folder-simple",
            "git-branch",
            "globe",
            "hard-drives",
            "link-simple",
            "lock-simple",
            "monitor",
            "pause",
            "play",
            "qr-code",
            "user",
            "warning",
            "warning-circle",
            "x-circle",
        ] {
            let pdf = phosphor_pdf_bytes(name).unwrap_or_else(|| panic!("missing icon {name}"));
            assert!(
                pdf.starts_with(b"%PDF-1.4"),
                "invalid PDF header for {name}"
            );
        }
    }

    #[test]
    fn live_managed_tunnel_count_excludes_independent_cli_tunnels() {
        let mut state = ViewState::default();
        let mut cli_session = plain_row(SessionState::Ready);
        cli_session.tunnel = Some(crate::Tunnel {
            domain: Some("cli.lpm.fyi".to_string()),
            access: lpm_runner::dev_session::TunnelAccess::Protected,
        });
        state.refresh.snapshot = Some(crate::Snapshot {
            sessions: vec![cli_session],
            inactive: Vec::new(),
            discovery: crate::Discovery::default(),
            observed_at_ms: 0,
        });

        assert_eq!(active_tunnel_count(&state), 1);
        assert_eq!(
            live_managed_tunnel_count(&state),
            0,
            "independent CLI tunnels must not block menubar upgrade handover"
        );

        let managed_id = DevSessionId::try_from("b".repeat(32)).unwrap();
        state.managed_tunnels.insert(
            managed_id.clone(),
            (1, ManagedTunnel::starting(managed_id, 1, true)),
        );
        assert_eq!(live_managed_tunnel_count(&state), 1);
        assert_eq!(active_tunnel_count(&state), 2);
    }

    #[test]
    fn a_timed_out_quit_if_idle_never_latches_handover_closing() {
        let mut state = ViewState::default();
        let (tx, rx) = std::sync::mpsc::channel();

        let err = post_and_wait_idle(
            |ticket| tx.send(ticket).unwrap(),
            std::time::Duration::from_millis(10),
        )
        .unwrap_err();
        assert!(err.contains("did not respond"), "{err}");

        // Main thread processes the queued ticket AFTER the control waiter timed out.
        let late_ticket = rx.recv().unwrap();
        apply_prepare_quit_if_idle(&mut state, &late_ticket);
        assert!(
            !state.handover_closing,
            "a timed-out QuitIfIdle must not latch handover_closing on a surviving menu"
        );

        // With an active managed tunnel, QuitIfIdle rejects cleanly without latching.
        let (tx2, rx2) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let ticket = rx2.recv().unwrap();
            let mut s = ViewState::default();
            let mid = DevSessionId::try_from("c".repeat(32)).unwrap();
            s.managed_tunnels
                .insert(mid.clone(), (1, ManagedTunnel::starting(mid, 1, true)));
            apply_prepare_quit_if_idle(&mut s, &ticket);
            assert!(!s.handover_closing);
        });
        let err = post_and_wait_idle(
            |ticket| tx2.send(ticket).unwrap(),
            std::time::Duration::from_secs(2),
        )
        .unwrap_err();
        assert_eq!(err, "active_tunnels");
        handle.join().unwrap();
    }

    #[test]
    fn relaunch_starting_notice_never_erases_another_attempts_failure_notice() {
        let key_a: RelaunchKey = (
            std::path::PathBuf::from("/tmp/project-starting"),
            false,
            None,
        );
        let key_b: RelaunchKey = (std::path::PathBuf::from("/tmp/project-other"), false, None);

        let setup = || {
            let mut state = ViewState {
                phase: PopoverPhase::Shown,
                ..ViewState::default()
            };
            state.relaunching_sessions.insert(
                key_a.clone(),
                PendingRelaunch {
                    attempt_id: 1,
                    started_at: std::time::Instant::now(),
                },
            );
            state.active_relaunch_attempts.insert(
                1,
                ActiveRelaunchAttempt {
                    child_pid: Some(1001),
                    ever_became_active: false,
                    started_at_ms: 1_000,
                },
            );
            state.relaunching_sessions.insert(
                key_b.clone(),
                PendingRelaunch {
                    attempt_id: 2,
                    started_at: std::time::Instant::now(),
                },
            );
            state.active_relaunch_attempts.insert(
                2,
                ActiveRelaunchAttempt {
                    child_pid: None,
                    ever_became_active: false,
                    started_at_ms: 1_000,
                },
            );
            let _ = state.apply_relaunch_finished(
                &key_b,
                2,
                "Other",
                Ok(crate::relaunch::RelaunchSpawnOutcome::Running {
                    child_pid: 2002,
                    log_path: Some(std::path::PathBuf::from("/tmp/b.log")),
                }),
            );
            assert_eq!(state.notice.as_deref(), Some("Starting Other…"));

            // Attempt A (project named "Starting") fails while attempt B owns the starting notice.
            let changed = state.apply_relaunch_exited(
                &key_a,
                1,
                "Starting",
                Some(1),
                Some(std::path::Path::new("/tmp/a.log")),
            );
            assert!(changed);
            assert_eq!(
                state.notice.as_deref(),
                Some("Starting exited with code 1 (see sessions/logs/a.log).")
            );
            state
        };

        // Case 1: Attempt B activates — must preserve Attempt A's failure notice.
        let mut s1 = setup();
        let mut pids = HashSet::new();
        pids.insert(2002);
        assert!(!s1.mark_active_relaunch_pids(&pids));
        assert_eq!(
            s1.notice.as_deref(),
            Some("Starting exited with code 1 (see sessions/logs/a.log).")
        );

        // Case 2: Attempt B exits cleanly — must preserve Attempt A's failure notice.
        let mut s2 = setup();
        let _ = s2.apply_relaunch_exited(&key_b, 2, "Other", Some(0), None);
        assert_eq!(
            s2.notice.as_deref(),
            Some("Starting exited with code 1 (see sessions/logs/a.log).")
        );

        // Case 3: Attempt B times out — must preserve Attempt A's failure notice.
        let mut s3 = setup();
        let _ = s3.apply_relaunch_timeout(&key_b, 2);
        assert_eq!(
            s3.notice.as_deref(),
            Some("Starting exited with code 1 (see sessions/logs/a.log).")
        );

        // Case 4: Unrelated handler directly overwrites `state.notice` with a
        // `"Starting "` prefix without touching `starting_notice` — B's clear
        // must still leave the unrelated notice intact.
        let mut s4 = ViewState {
            phase: PopoverPhase::Shown,
            ..ViewState::default()
        };
        s4.set_starting_notice(2, "Other");
        s4.notice = Some("Starting unrelated task failed.".to_string());
        assert!(!s4.clear_starting_notice_for(2));
        assert_eq!(
            s4.notice.as_deref(),
            Some("Starting unrelated task failed.")
        );

        // Case 5: Normal path — B's own notice IS cleared when B activates.
        let mut s5 = ViewState {
            phase: PopoverPhase::Shown,
            ..ViewState::default()
        };
        s5.relaunching_sessions.insert(
            key_b.clone(),
            PendingRelaunch {
                attempt_id: 2,
                started_at: std::time::Instant::now(),
            },
        );
        s5.active_relaunch_attempts.insert(
            2,
            ActiveRelaunchAttempt {
                child_pid: None,
                ever_became_active: false,
                started_at_ms: 1_000,
            },
        );
        let _ = s5.apply_relaunch_finished(
            &key_b,
            2,
            "Other",
            Ok(crate::relaunch::RelaunchSpawnOutcome::Running {
                child_pid: 2002,
                log_path: Some(std::path::PathBuf::from("/tmp/b.log")),
            }),
        );
        assert_eq!(s5.notice.as_deref(), Some("Starting Other…"));
        assert!(s5.mark_active_relaunch_pids(&pids));
        assert_eq!(s5.notice, None);
    }

    #[test]
    fn inactive_session_log_prefers_newer_failed_relaunch_and_ignores_stale_or_out_of_order_logs() {
        let key: RelaunchKey = (std::path::PathBuf::from("/tmp/project-fail"), false, None);
        let mut state = ViewState {
            phase: PopoverPhase::Shown,
            ..ViewState::default()
        };
        state.relaunching_sessions.insert(
            key.clone(),
            PendingRelaunch {
                attempt_id: 2,
                started_at: std::time::Instant::now(),
            },
        );
        state.active_relaunch_attempts.insert(
            2,
            ActiveRelaunchAttempt {
                child_pid: None,
                ever_became_active: false,
                started_at_ms: 2_000,
            },
        );

        let (should_render, should_refresh) = state.apply_relaunch_finished(
            &key,
            2,
            "MyApp",
            Ok(crate::relaunch::RelaunchSpawnOutcome::FailedImmediate {
                exit_code: Some(1),
                log_path: Some(std::path::PathBuf::from(
                    "/tmp/home/sessions/logs/relaunch-2000-bbbbbbbb.log",
                )),
                message: "Session exited immediately with code 1.".to_string(),
            }),
        );
        assert!(should_render);
        assert!(!should_refresh);
        assert!(state.relaunching_sessions.is_empty());
        assert_eq!(
            state.notice.as_deref(),
            Some("Session exited immediately with code 1.")
        );

        // Out-of-order late exit from attempt 1 must not overwrite attempt 2's log.
        state.record_relaunch_log(
            &key,
            1,
            Some(std::path::Path::new(
                "/tmp/home/sessions/logs/relaunch-1000-aaaaaaaa.log",
            )),
            now_ms() + 10_000,
        );
        assert_eq!(
            state.relaunch_logs.get(&key).map(|e| e.log_file.as_str()),
            Some("relaunch-2000-bbbbbbbb.log")
        );

        // Case 1: Recent entry still has older log A -> newer failed relaunch log B wins.
        let older_recent = InactiveSessionView {
            project_dir: std::path::PathBuf::from("/tmp/project-fail"),
            worktree_root: None,
            project: crate::label::ProjectLabel {
                name: "MyApp".to_string(),
                branch: None,
                folder: "project-fail".to_string(),
                worktree: false,
            },
            show_folder: false,
            distinct_folder: None,
            script: None,
            relaunch: RelaunchSpec::Dev {
                environment: None,
                services: Vec::new(),
                flags: lpm_runner::dev_session::DevRelaunchFlags::default(),
            },
            stopped_at_ms: 1_000,
            exit_code: Some(143),
            log_file: Some("relaunch-1000-aaaaaaaa.log".to_string()),
        };
        assert_eq!(
            select_inactive_session_log(&older_recent, state.relaunch_logs.get(&key)),
            Some("relaunch-2000-bbbbbbbb.log")
        );

        // Case 2: Later terminal run (no log_file, newer stopped_at_ms) must NOT reuse old menu log B.
        let newer_terminal = InactiveSessionView {
            stopped_at_ms: 3_000,
            log_file: None,
            ..older_recent.clone()
        };
        assert_eq!(
            select_inactive_session_log(&newer_terminal, state.relaunch_logs.get(&key)),
            None
        );

        // Case 3: A delayed exit callback from an attempt started at T=1_000 arriving after a
        // terminal run stopped at T=2_000 preserves its original T=1_000 launch timestamp and
        // never shadows the newer terminal run.
        let late_key: RelaunchKey = (std::path::PathBuf::from("/tmp/project-late"), false, None);
        state.active_relaunch_attempts.insert(
            10,
            ActiveRelaunchAttempt {
                child_pid: Some(4001),
                ever_became_active: false,
                started_at_ms: 1_000,
            },
        );
        let _ = state.apply_relaunch_exited(
            &late_key,
            10,
            "LateApp",
            Some(1),
            Some(std::path::Path::new(
                "/tmp/home/sessions/logs/relaunch-1000-11111111.log",
            )),
        );
        // Even if `Running` arrives after `Exited` for the same attempt_id, it must not
        // restamp the log with `now_ms()`.
        let _ = state.apply_relaunch_finished(
            &late_key,
            10,
            "LateApp",
            Ok(crate::relaunch::RelaunchSpawnOutcome::Running {
                child_pid: 4001,
                log_path: Some(std::path::PathBuf::from(
                    "/tmp/home/sessions/logs/relaunch-1000-11111111.log",
                )),
            }),
        );
        let newer_terminal_after_late = InactiveSessionView {
            project_dir: std::path::PathBuf::from("/tmp/project-late"),
            stopped_at_ms: 2_000,
            log_file: None,
            ..older_recent
        };
        assert_eq!(
            select_inactive_session_log(
                &newer_terminal_after_late,
                state.relaunch_logs.get(&late_key)
            ),
            None
        );

        // Unsafe log filenames are ignored.
        let other_key: RelaunchKey = (std::path::PathBuf::from("/tmp/project-bad"), false, None);
        state.record_relaunch_log(
            &other_key,
            1,
            Some(std::path::Path::new(
                "/tmp/home/sessions/logs/not-relaunch.log",
            )),
            now_ms(),
        );
        assert!(!state.relaunch_logs.contains_key(&other_key));
    }

    #[test]
    fn session_stop_defers_tunnel_teardown_until_success_and_timeout_unlocks_row() {
        let id = DevSessionId::try_from("b".repeat(32)).unwrap();
        let sibling_id = DevSessionId::try_from("c".repeat(32)).unwrap();
        let identity: ProcessIdentity = serde_json::from_str("\"macos:42:7\"").unwrap();
        let controller_key = (4242, identity.clone());
        let target = StopSessionTarget {
            id: id.clone(),
            generation: 1,
            expected_pid: 4242,
            expected_identity: identity.clone(),
            expected_controller_sessions: 2,
        };
        let mut sibling_row = plain_row(crate::model::SessionState::Ready);
        sibling_row.id = Some(sibling_id.clone());
        sibling_row.generation = Some(1);
        sibling_row.lpm_pid = 4242;
        sibling_row.lpm_identity = Some(identity.clone());

        let mut state = ViewState {
            phase: PopoverPhase::Shown,
            refresh: super::super::refresh::RefreshState::showing(Snapshot {
                sessions: vec![sibling_row],
                inactive: Vec::new(),
                discovery: crate::model::Discovery::default(),
                observed_at_ms: 0,
            }),
            ..ViewState::default()
        };
        state.managed_tunnels.insert(
            id.clone(),
            (9, ManagedTunnel::starting(id.clone(), 1, true)),
        );
        state.managed_tunnels.insert(
            sibling_id.clone(),
            (10, ManagedTunnel::starting(sibling_id.clone(), 1, true)),
        );
        state.stopping_sessions.insert(
            controller_key.clone(),
            PendingStop {
                attempt_id: 1,
                started_at: std::time::Instant::now(),
                title: "Shop".to_string(),
            },
        );
        assert!(state.is_stopping_controller(4242, &identity));

        // Failed stop must unlock the button and preserve all live managed tunnels.
        let err_action = state.apply_session_stop_finished(
            &target,
            1,
            "Shop",
            Err("Permission denied stopping the session.".to_string()),
        );
        assert!(err_action.should_render);
        assert!(err_action.should_refresh);
        assert!(!err_action.schedule_followup);
        assert!(err_action.stop_managed_tunnel_ids.is_empty());
        assert!(state.managed_tunnels.contains_key(&id));
        assert!(state.managed_tunnels.contains_key(&sibling_id));
        assert!(!state.is_stopping_controller(4242, &identity));
        assert_eq!(
            state.notice.as_deref(),
            Some("Could not stop Shop: Permission denied stopping the session.")
        );

        // AlreadyStopped cleans up only target's tunnel, never a still-running sibling's tunnel.
        state.stopping_sessions.insert(
            controller_key.clone(),
            PendingStop {
                attempt_id: 2,
                started_at: std::time::Instant::now(),
                title: "Shop".to_string(),
            },
        );
        let already = state.apply_session_stop_finished(
            &target,
            2,
            "Shop",
            Ok(StopSessionOutcome::AlreadyStopped),
        );
        assert_eq!(already.stop_managed_tunnel_ids, vec![id.clone()]);
        assert!(!state.managed_tunnels.contains_key(&id));
        assert!(state.managed_tunnels.contains_key(&sibling_id));
        assert!(!state.is_stopping_controller(4242, &identity));

        // Signaled stop tears down sibling tunnels too and keeps the row stopping until timeout/exit.
        state.stopping_sessions.insert(
            controller_key.clone(),
            PendingStop {
                attempt_id: 3,
                started_at: std::time::Instant::now(),
                title: "Shop".to_string(),
            },
        );
        let signaled =
            state.apply_session_stop_finished(&target, 3, "Shop", Ok(StopSessionOutcome::Signaled));
        assert!(signaled.should_render);
        assert!(signaled.should_refresh);
        assert!(signaled.schedule_followup);
        assert_eq!(signaled.stop_managed_tunnel_ids, vec![sibling_id.clone()]);
        assert!(!state.managed_tunnels.contains_key(&sibling_id));
        assert!(state.stopping_tunnels.contains(&(sibling_id, 10)));
        assert!(state.is_stopping_controller(4242, &identity));

        // Timeout when process already exited clears silently without a false notice.
        state.notice = None;
        assert!(!state.apply_session_stop_timeout(&controller_key, 2, true));
        assert!(state.apply_session_stop_timeout(&controller_key, 3, false));
        assert!(!state.is_stopping_controller(4242, &identity));
        assert_eq!(state.notice, None);

        // Timeout when process is still alive surfaces the warning notice.
        state.stopping_sessions.insert(
            controller_key.clone(),
            PendingStop {
                attempt_id: 4,
                started_at: std::time::Instant::now(),
                title: "Shop".to_string(),
            },
        );
        assert!(state.apply_session_stop_timeout(&controller_key, 4, true));
        assert!(!state.is_stopping_controller(4242, &identity));
        assert_eq!(
            state.notice.as_deref(),
            Some("Shop is still running after SIGTERM.")
        );

        // Confirmed Stopped clears stopping_sessions immediately so no later timeout can fire.
        state.stopping_sessions.insert(
            controller_key.clone(),
            PendingStop {
                attempt_id: 5,
                started_at: std::time::Instant::now(),
                title: "Shop".to_string(),
            },
        );
        let stopped =
            state.apply_session_stop_finished(&target, 5, "Shop", Ok(StopSessionOutcome::Stopped));
        assert!(stopped.should_render);
        assert!(!state.is_stopping_controller(4242, &identity));
        assert!(!state.apply_session_stop_timeout(&controller_key, 5, true));
    }

    #[test]
    fn closing_session_log_advances_request_id_to_invalidate_in_flight_loads() {
        let mut state = ViewState::default();
        let initial_id = state.session_log_request_id;
        state.session_log = Some(SessionLogViewState {
            title: "Shop".to_string(),
            content: "ready".to_string(),
            log_file: "relaunch-1798488384-abcd1234.log".to_string(),
            scroll_to_bottom: true,
        });
        assert!(state.close_session_log(false));
        assert!(state.session_log.is_none());
        assert_ne!(state.session_log_request_id, initial_id);
        assert!(!state.close_session_log(false));
    }
}
