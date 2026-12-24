//! Managed tunnel bridge for `lpm internal-session-tunnel`.
//!
//! Spawns an authenticated tunnel + Inspector bound strictly to one verified
//! `DevSessionId` + `generation` and streams single-line JSON
//! [`lpm_sessions::tunnel::SessionTunnelEvent`] messages over stdout.

use super::{
    CaptureStore, capture_git_state, capture_warnings, finish_capture_session,
    ignore_file_git_skips, inspector_write_error, open_inspector_db, wait_for_stop_signal,
};
use lpm_common::{LocalScheme, LocalTarget, LpmError, LpmRoot};
use lpm_registry::RegistryClient;
use lpm_runner::dev_session::{DevSessionId, DevSessionState, ObservedDevSession};
use lpm_sessions::open::OpenError;
use lpm_sessions::tunnel::{
    SessionTunnelEvent, build_protected_access_url, canonical_tunnel_origin,
};
use std::collections::HashSet;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const STATS_DEBOUNCE: Duration = Duration::from_millis(500);
const SESSION_LIVENESS_INTERVAL: Duration = Duration::from_secs(2);
const MAX_CONSECUTIVE_INCONCLUSIVE_CHECKS: u8 = 3;
const MAX_CONSECUTIVE_NOT_LISTENING_CHECKS: u8 = 2;
const MAX_TRACKED_WEBSOCKETS: usize = 4096;

fn emit_event(event: &SessionTunnelEvent) {
    if let Ok(line) = serde_json::to_string(event) {
        let mut stdout = std::io::stdout().lock();
        let _ = writeln!(stdout, "{line}");
        let _ = stdout.flush();
    }
}

fn emit_coded_error(code: &str, message: impl Into<String>) {
    emit_event(&SessionTunnelEvent::Error {
        code: code.to_string(),
        message: message.into(),
    });
}

fn classify_lpm_error(error: &LpmError) -> (&str, String) {
    match error {
        LpmError::TunnelAccess { code, message, .. } => (code.as_str(), message.clone()),
        LpmError::AuthRequired => (
            "auth_required",
            "Sign in with `lpm login` in your terminal to start a tunnel.".to_string(),
        ),
        LpmError::SessionExpired => (
            "session_expired",
            "Your LPM session expired. Run `lpm login` in your terminal.".to_string(),
        ),
        other => ("tunnel_error", other.to_string()),
    }
}

/// Emits a structured `SessionTunnelEvent::Error` on stdout for `error`.
pub fn emit_internal_tunnel_error(error: &LpmError) {
    let (code, message) = classify_lpm_error(error);
    emit_coded_error(code, message);
}

enum BridgeError {
    Coded { code: &'static str, message: String },
    Lpm(LpmError),
}

impl From<LpmError> for BridgeError {
    fn from(error: LpmError) -> Self {
        Self::Lpm(error)
    }
}

impl BridgeError {
    fn coded(code: &'static str, message: impl Into<String>) -> Self {
        Self::Coded {
            code,
            message: message.into(),
        }
    }

    fn emit(&self) {
        match self {
            Self::Coded { code, message } => emit_coded_error(code, message.clone()),
            Self::Lpm(error) => emit_internal_tunnel_error(error),
        }
    }
}

#[derive(Default)]
struct LiveCounters {
    requests: u64,
    server_errors: u64,
    websockets: HashSet<String>,
    latest_error_id: Option<String>,
    dirty: bool,
}

impl LiveCounters {
    fn record_http(&mut self, status: u16, id: &str) {
        self.requests = self.requests.saturating_add(1);
        if status >= 500 {
            self.server_errors = self.server_errors.saturating_add(1);
            self.latest_error_id = Some(id.to_string());
        }
        self.dirty = true;
    }

    fn record_ws_connected(&mut self, connection_id: &str) {
        if self.websockets.len() < MAX_TRACKED_WEBSOCKETS
            && self.websockets.insert(connection_id.to_string())
        {
            self.dirty = true;
        }
    }

    fn record_ws_closed(&mut self, connection_id: &str) {
        if self.websockets.remove(connection_id) {
            self.dirty = true;
        }
    }

    fn reset_websockets(&mut self) {
        if !self.websockets.is_empty() {
            self.websockets.clear();
            self.dirty = true;
        }
    }

    fn take_snapshot(&mut self) -> Option<SessionTunnelEvent> {
        if !self.dirty {
            return None;
        }
        self.dirty = false;
        Some(SessionTunnelEvent::Stats {
            requests: self.requests,
            server_errors: self.server_errors,
            open_websockets: self.websockets.len() as u64,
            latest_error_id: self.latest_error_id.clone(),
        })
    }
}

struct VerifiedSession {
    project_dir: PathBuf,
    local_target: LocalTarget,
}

fn validate_session_target(target: &LocalTarget) -> Result<(), BridgeError> {
    if target.port == 0 {
        return Err(BridgeError::coded(
            "non_loopback_target",
            "The session's local target port is invalid.",
        ));
    }
    if !target.is_loopback() {
        return Err(BridgeError::coded(
            "non_loopback_target",
            format!(
                "Refusing to forward a tunnel to non-loopback target {}.",
                target.url()
            ),
        ));
    }
    if target.scheme == LocalScheme::Https {
        return Err(BridgeError::coded(
            "https_target",
            "Tunnels require a plain HTTP dev server; disable framework HTTPS and let LPM terminate TLS with `lpm dev --https`.",
        ));
    }
    Ok(())
}

fn find_unique_session<'a>(
    sessions: &'a [ObservedDevSession],
    session_id: &DevSessionId,
    generation: u64,
) -> Result<&'a ObservedDevSession, BridgeError> {
    let mut matches = sessions.iter().filter(|observed| {
        observed
            .launch()
            .is_some_and(|launch| launch.session_id == *session_id)
    });
    let observed = matches.next().ok_or_else(|| {
        BridgeError::coded(
            "session_not_running",
            "The selected session is no longer running.",
        )
    })?;
    if matches.next().is_some() {
        return Err(BridgeError::coded(
            "duplicate_session",
            "More than one session record matches this ID; refusing to start a tunnel.",
        ));
    }
    let launch = observed.launch().ok_or_else(|| {
        BridgeError::coded(
            "session_not_running",
            "The selected session has no launch metadata.",
        )
    })?;
    if launch.generation != generation {
        return Err(BridgeError::coded(
            "session_changed",
            "The session restarted since it was listed. Refresh and try again.",
        ));
    }
    Ok(observed)
}

fn verify_session_for_start(
    root: &LpmRoot,
    session_id: &DevSessionId,
    generation: u64,
) -> Result<VerifiedSession, BridgeError> {
    let observation = lpm_runner::dev_session::observe_sessions_with_id(root, session_id.as_str())?;
    let observed = find_unique_session(observation.sessions(), session_id, generation)?;
    if observed.is_no_primary() {
        return Err(BridgeError::coded(
            "session_no_primary",
            "This multi-service dev session has no primary service to tunnel.",
        ));
    }
    if observed.state() != DevSessionState::Active {
        return Err(BridgeError::coded(
            "session_not_running",
            "The session's server is not listening right now.",
        ));
    }

    let session = observed.session();
    validate_session_target(&session.target)?;

    let owners: Vec<u32> = std::iter::once(session.lpm_pid)
        .chain(session.owner_pid)
        .collect();
    let preferred = (!session.target.any_loopback_family).then_some(session.target.address);
    let verified_ip =
        lpm_sessions::open::verified_loopback_ip(&owners, session.target.port, preferred).map_err(
            |error| match error {
                OpenError::Contested { port } => BridgeError::coded(
                    "contested_port",
                    format!("Another process may also answer on port {port}; refusing to forward."),
                ),
                OpenError::Unverified => BridgeError::coded(
                    "listener_unverified",
                    "Could not verify the session's local listener right now. Try again.",
                ),
                _ => BridgeError::coded(
                    "session_not_running",
                    "The session's server is not listening right now.",
                ),
            },
        )?;

    // Pin the verified loopback family and disable unauthenticated sibling failover.
    let local_target = LocalTarget {
        scheme: LocalScheme::Http,
        address: verified_ip,
        port: session.target.port,
        base_path: session.target.base_path.clone(),
        any_loopback_family: false,
    };

    Ok(VerifiedSession {
        project_dir: session.project_dir.clone(),
        local_target,
    })
}

enum LivenessVerdict {
    Alive,
    NotListeningUncontested,
    Inconclusive,
    Fatal(BridgeError),
}

#[derive(Default)]
struct LivenessTracker {
    inconclusive_streak: u8,
    not_listening_streak: u8,
}

impl LivenessTracker {
    fn advance(&mut self, verdict: LivenessVerdict) -> Option<BridgeError> {
        match verdict {
            LivenessVerdict::Alive => {
                self.inconclusive_streak = 0;
                self.not_listening_streak = 0;
                None
            }
            LivenessVerdict::NotListeningUncontested => {
                self.inconclusive_streak = 0;
                self.not_listening_streak = self.not_listening_streak.saturating_add(1);
                (self.not_listening_streak >= MAX_CONSECUTIVE_NOT_LISTENING_CHECKS).then(|| {
                    BridgeError::coded(
                        "session_ended",
                        "The dev server stopped listening, so the tunnel was stopped.",
                    )
                })
            }
            LivenessVerdict::Inconclusive => {
                self.not_listening_streak = 0;
                self.inconclusive_streak = self.inconclusive_streak.saturating_add(1);
                (self.inconclusive_streak >= MAX_CONSECUTIVE_INCONCLUSIVE_CHECKS).then(|| {
                    BridgeError::coded(
                        "listener_unverified",
                        "Could not verify the dev session's listener, so the tunnel was stopped.",
                    )
                })
            }
            LivenessVerdict::Fatal(err) => Some(err),
        }
    }
}

fn select_actionable_capture_warnings(
    capture_store: CaptureStore,
    git_kept_out_or_non_git: bool,
    all_warnings: Vec<String>,
) -> Vec<String> {
    let safe_default = capture_store == CaptureStore::OwnerOnly
        && git_kept_out_or_non_git
        && all_warnings.len() <= 1;
    if safe_default {
        Vec::new()
    } else if capture_store == CaptureStore::OwnerOnly && all_warnings.len() > 1 {
        all_warnings.into_iter().skip(1).collect()
    } else {
        all_warnings
    }
}

fn check_session_still_alive(
    root: &LpmRoot,
    session_id: &DevSessionId,
    generation: u64,
    pinned_ip: IpAddr,
    port: u16,
) -> LivenessVerdict {
    let Ok(observation) =
        lpm_runner::dev_session::observe_sessions_with_id(root, session_id.as_str())
    else {
        return LivenessVerdict::Inconclusive;
    };
    let complete = !observation.truncated()
        && observation.skipped().is_empty()
        && observation.unreadable_entries() == 0;
    let observed = match find_unique_session(observation.sessions(), session_id, generation) {
        Ok(observed) => observed,
        Err(BridgeError::Coded {
            code: "session_not_running",
            ..
        }) if !complete => return LivenessVerdict::Inconclusive,
        Err(BridgeError::Coded {
            code: "session_changed",
            ..
        }) => {
            return LivenessVerdict::Fatal(BridgeError::coded(
                "session_changed",
                "The dev session restarted, so the tunnel was stopped.",
            ));
        }
        Err(BridgeError::Coded {
            code: "duplicate_session",
            ..
        }) => {
            return LivenessVerdict::Fatal(BridgeError::coded(
                "duplicate_session",
                "More than one session record matches this ID, so the tunnel was stopped.",
            ));
        }
        Err(_) => {
            return LivenessVerdict::Fatal(BridgeError::coded(
                "session_ended",
                "The dev session ended, so the tunnel was stopped.",
            ));
        }
    };

    let session = observed.session();
    if session.target.port != port {
        return LivenessVerdict::Fatal(BridgeError::coded(
            "session_changed",
            "The dev session changed ports, so the tunnel was stopped.",
        ));
    }

    // Require verified process identity from `observe_sessions_with_id` before
    // trusting numeric PIDs in the listener table (prevents PID-reuse bypass).
    let owners: Vec<u32> = std::iter::once(session.lpm_pid)
        .chain(session.owner_pid)
        .collect();
    match observed.state() {
        DevSessionState::Unverified => LivenessVerdict::Inconclusive,
        DevSessionState::NotListening => {
            if lpm_runner::ports::PORT_TABLE_LISTS_EVERY_USER {
                match lpm_sessions::open::verified_loopback_ip(&owners, port, Some(pinned_ip)) {
                    Err(OpenError::Contested { port }) => {
                        LivenessVerdict::Fatal(BridgeError::coded(
                            "contested_port",
                            format!(
                                "Another process took over port {port}, so the tunnel was stopped."
                            ),
                        ))
                    }
                    Err(OpenError::Unverified) => LivenessVerdict::Inconclusive,
                    _ => LivenessVerdict::NotListeningUncontested,
                }
            } else {
                let probe = lpm_runner::ports::probe_connection(
                    SocketAddr::new(pinned_ip, port),
                    Duration::from_millis(150),
                );
                if probe == lpm_runner::ports::ConnectProbe::Refused {
                    LivenessVerdict::NotListeningUncontested
                } else {
                    LivenessVerdict::Fatal(BridgeError::coded(
                        "contested_port",
                        format!(
                            "Another process may now answer on port {port}, so the tunnel was stopped."
                        ),
                    ))
                }
            }
        }
        DevSessionState::Active => {
            match lpm_sessions::open::verified_loopback_ip(&owners, port, Some(pinned_ip)) {
                Ok(_) => LivenessVerdict::Alive,
                Err(OpenError::Contested { port }) => LivenessVerdict::Fatal(BridgeError::coded(
                    "contested_port",
                    format!("Another process took over port {port}, so the tunnel was stopped."),
                )),
                Err(OpenError::Unverified) => LivenessVerdict::Inconclusive,
                Err(OpenError::NotListening) => {
                    if lpm_runner::ports::PORT_TABLE_LISTS_EVERY_USER {
                        return LivenessVerdict::NotListeningUncontested;
                    }
                    let probe = lpm_runner::ports::probe_connection(
                        SocketAddr::new(pinned_ip, port),
                        Duration::from_millis(150),
                    );
                    if probe == lpm_runner::ports::ConnectProbe::Refused {
                        LivenessVerdict::NotListeningUncontested
                    } else if lpm_sessions::open::verified_loopback_ip(
                        &owners,
                        port,
                        Some(pinned_ip),
                    )
                    .is_ok()
                    {
                        LivenessVerdict::Alive
                    } else {
                        LivenessVerdict::Fatal(BridgeError::coded(
                            "contested_port",
                            format!(
                                "Another process may now answer on port {port}, so the tunnel was stopped."
                            ),
                        ))
                    }
                }
                Err(_) => LivenessVerdict::Inconclusive,
            }
        }
    }
}

fn record_fatal_error(slot: &Mutex<Option<BridgeError>>, error: BridgeError) {
    let mut guard = slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard.is_none() {
        *guard = Some(error);
    }
}

/// Runs a managed tunnel for one verified running dev session until stopped via
/// SIGTERM/SIGINT, stdin EOF, session exit, or relay disconnect.
pub fn run_internal_session_tunnel<'fut>(
    client: &'fut RegistryClient,
    relay_url: &'fut str,
    session_id_raw: &'fut str,
    generation: u64,
    public: bool,
) -> lpm_common::BoxFuture<'fut, i32> {
    Box::pin(async move {
        emit_event(&SessionTunnelEvent::Connecting);
        match run_inner(client, relay_url, session_id_raw, generation, public).await {
            Ok(()) => {
                emit_event(&SessionTunnelEvent::Stopped);
                0
            }
            Err(error) => {
                error.emit();
                1
            }
        }
    })
}

async fn run_inner(
    client: &RegistryClient,
    relay_url: &str,
    session_id_raw: &str,
    generation: u64,
    public: bool,
) -> Result<(), BridgeError> {
    // Keep SIGTERM/SIGINT handled across startup and cleanup so capture flushes
    // are not killed by the default signal action once the relay loop exits.
    let _handled_signals = lpm_common::termination::HandledSignals::enter(&[
        lpm_common::termination::Signal::Terminate,
        lpm_common::termination::Signal::Interrupt,
    ]);
    let tunnel_cancel = tokio_util::sync::CancellationToken::new();

    // Establish parent-death supervision immediately before auth, session
    // observation, or network work, aborting if the watcher thread cannot start.
    let eof_cancel = tunnel_cancel.clone();
    lpm_sessions::tunnel::watch_stdin_eof(move || {
        eof_cancel.cancel();
    })
    .map_err(|error| {
        BridgeError::coded(
            "supervision_failed",
            format!("Could not start parent-liveness watcher: {error}"),
        )
    })?;

    let signal_cancel = tunnel_cancel.clone();
    let signal_task = tokio::spawn(async move {
        tokio::select! {
            () = signal_cancel.cancelled() => {}
            () = wait_for_stop_signal() => {
                signal_cancel.cancel();
            }
        }
    });

    let result = run_supervised(
        client,
        relay_url,
        session_id_raw,
        generation,
        public,
        tunnel_cancel.clone(),
    )
    .await;

    tunnel_cancel.cancel();
    let _ = signal_task.await;
    result
}

async fn run_supervised(
    client: &RegistryClient,
    relay_url: &str,
    session_id_raw: &str,
    generation: u64,
    public: bool,
    tunnel_cancel: tokio_util::sync::CancellationToken,
) -> Result<(), BridgeError> {
    let auth_requirement = if lpm_tunnel::client::relay_url_is_loopback(relay_url) {
        lpm_auth::AuthRequirement::TokenRequired
    } else {
        lpm_auth::AuthRequirement::SessionRequired
    };
    let token = {
        let Some(session) = client.session() else {
            return Err(BridgeError::Lpm(LpmError::AuthRequired));
        };
        tokio::select! {
            () = tunnel_cancel.cancelled() => return Ok(()),
            res = session.bearer_string_for(auth_requirement) => res?,
        }
    };
    let token_provider = crate::tunnel_session_auth::refresh_backed_provider(client, relay_url)?;

    let session_id = DevSessionId::try_from(session_id_raw.to_string())
        .map_err(|_| BridgeError::coded("invalid_session_id", "Invalid session ID."))?;

    let root = LpmRoot::from_env()?;
    let verified = {
        let root_for_start = root.clone();
        let id_for_start = session_id.clone();
        let verify_handle = tokio::task::spawn_blocking(move || {
            verify_session_for_start(&root_for_start, &id_for_start, generation)
        });
        tokio::select! {
            () = tunnel_cancel.cancelled() => return Ok(()),
            joined = verify_handle => joined.map_err(|e| {
                BridgeError::coded("tunnel_error", format!("Session verification task failed: {e}"))
            })??,
        }
    };

    if tunnel_cancel.is_cancelled() {
        return Ok(());
    }

    let project_dir = verified.project_dir;
    let local_target = verified.local_target;
    let pinned_ip = local_target.address;
    let pinned_port = local_target.port;

    let tunnel_auth_token = if public {
        None
    } else {
        use rand::RngExt;
        let mut bytes = [0u8; 32];
        rand::rng().fill(&mut bytes);
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        Some(hex)
    };

    let inspector_db = open_inspector_db(&project_dir)?;
    let capture_store = CaptureStore::of(&inspector_db);
    let inspector_state =
        lpm_inspect::state::InspectorState::with_db_for_target(local_target.clone(), inspector_db);
    let project_dir_for_mask = project_dir.clone();
    match tokio::task::spawn_blocking(move || {
        lpm_runner::script::load_project_mask_patterns(&project_dir_for_mask, None, None, true)
    })
    .await
    {
        Ok(lpm_runner::script::ProjectMaskingState::Unprotected)
        | Ok(lpm_runner::script::ProjectMaskingState::Protected(None)) => {}
        Ok(lpm_runner::script::ProjectMaskingState::Protected(Some(patterns))) => {
            inspector_state.set_mask_patterns(Some(Arc::clone(&patterns)));
            let _ = lpm_common::secret_mask::activate_for_session(patterns);
        }
        Ok(lpm_runner::script::ProjectMaskingState::FailClosed { .. }) | Err(_) => {
            inspector_state.set_fail_closed_masking();
        }
    }

    let actionable_capture_warnings = {
        let git_state = tokio::select! {
            () = tunnel_cancel.cancelled() => return Ok(()),
            state = capture_git_state(&project_dir) => state,
        };
        let all_warnings = capture_warnings(
            git_state.as_ref(),
            ignore_file_git_skips(&project_dir),
            capture_store,
        );
        select_actionable_capture_warnings(
            capture_store,
            git_state.as_ref().is_none_or(|s| s.kept_out()),
            all_warnings,
        )
    };

    if tunnel_cancel.is_cancelled() {
        return Ok(());
    }

    let inspector_handle = lpm_inspect::start(inspector_state.clone(), 0).await.ok();
    let inspector_url = inspector_handle.as_ref().map(|h| h.url.clone());

    let counters = Arc::new(Mutex::new(LiveCounters::default()));
    let stats_notify = Arc::new(tokio::sync::Notify::new());

    let (webhook_tx, mut webhook_rx) =
        tokio::sync::mpsc::channel::<lpm_tunnel::client::CapturedWebhookEvent>(16);
    let (ws_tx, mut ws_rx) = tokio::sync::mpsc::channel::<lpm_tunnel::ws_capture::WsEvent>(256);

    let inspector_for_http = inspector_state.clone();
    let counters_http = Arc::clone(&counters);
    let notify_http = Arc::clone(&stats_notify);
    let webhook_consumer = tokio::spawn(async move {
        while let Some(captured) = webhook_rx.recv().await {
            let webhook = inspector_for_http.push_captured(captured).await;
            {
                let mut state = counters_http
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                state.record_http(webhook.response_status, &webhook.id);
            }
            notify_http.notify_one();
        }
    });

    let inspector_for_ws = inspector_state.clone();
    let counters_ws = Arc::clone(&counters);
    let notify_ws = Arc::clone(&stats_notify);
    let ws_consumer = tokio::spawn(async move {
        use lpm_tunnel::ws_capture::WsEvent;
        while let Some(event) = ws_rx.recv().await {
            let event = inspector_for_ws.push_ws_event(event).await;
            let changed = {
                let mut state = counters_ws
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                match &*event {
                    WsEvent::Connected { connection_id, .. } => {
                        state.record_ws_connected(connection_id);
                        state.dirty
                    }
                    WsEvent::Closed { connection_id, .. } => {
                        state.record_ws_closed(connection_id);
                        state.dirty
                    }
                    _ => false,
                }
            };
            if changed {
                notify_ws.notify_one();
            }
        }
    });

    // Serialize all `Stats` emissions through a single debounced task so stdout
    // lines never race out of order and shutdown flushes after capture drains.
    let flusher_cancel = tokio_util::sync::CancellationToken::new();
    let flusher_stop = flusher_cancel.clone();
    let counters_flush = Arc::clone(&counters);
    let notify_flush = Arc::clone(&stats_notify);
    let stats_flusher = tokio::spawn(async move {
        let flush_once = |counters: &Mutex<LiveCounters>| {
            let pending = counters
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take_snapshot();
            if let Some(event) = pending {
                emit_event(&event);
            }
        };
        loop {
            tokio::select! {
                () = flusher_stop.cancelled() => {
                    flush_once(&counters_flush);
                    break;
                }
                () = notify_flush.notified() => {
                    tokio::select! {
                        () = flusher_stop.cancelled() => {
                            flush_once(&counters_flush);
                            break;
                        }
                        () = tokio::time::sleep(STATS_DEBOUNCE) => {}
                    }
                    flush_once(&counters_flush);
                }
            }
        }
    });

    // Continuously enforce that the tunnel never outlives its verified session,
    // generation, or listener ownership on the pinned loopback endpoint.
    let fatal_error: Arc<Mutex<Option<BridgeError>>> = Arc::new(Mutex::new(None));
    let liveness_cancel = tunnel_cancel.clone();
    let liveness_err_slot = Arc::clone(&fatal_error);
    let liveness_root = root.clone();
    let liveness_session_id = session_id.clone();
    let session_liveness_task = tokio::spawn(async move {
        let mut tracker = LivenessTracker::default();
        loop {
            tokio::select! {
                () = liveness_cancel.cancelled() => break,
                () = tokio::time::sleep(SESSION_LIVENESS_INTERVAL) => {}
            }
            let check_root = liveness_root.clone();
            let check_id = liveness_session_id.clone();
            let handle = tokio::task::spawn_blocking(move || {
                check_session_still_alive(
                    &check_root,
                    &check_id,
                    generation,
                    pinned_ip,
                    pinned_port,
                )
            });
            let verdict = tokio::select! {
                () = liveness_cancel.cancelled() => break,
                joined = handle => match joined {
                    Ok(v) => v,
                    Err(_) => LivenessVerdict::Inconclusive,
                },
            };
            if liveness_cancel.is_cancelled() {
                break;
            }
            if let Some(err) = tracker.advance(verdict) {
                record_fatal_error(&liveness_err_slot, err);
                liveness_cancel.cancel();
                break;
            }
        }
    });

    let options = lpm_tunnel::client::TunnelOptions {
        relay_url: relay_url.to_string(),
        token,
        token_provider,
        pin_provider: Some(crate::relay_trust::pin_provider()),
        local_target,
        live_local_target: None,
        domain: None,
        tunnel_auth: tunnel_auth_token.clone(),
        webhook_tx: Some(webhook_tx),
        no_pin: false,
        auto_ack: false,
        ws_tx: Some(ws_tx),
        forwarding_admission: None,
        shutdown: Some(tunnel_cancel.clone()),
    };

    let inspector_for_connect = inspector_state.clone();
    let inspector_url_for_connect = inspector_url.clone();
    let auth_for_connect = tunnel_auth_token.clone();
    let warnings_for_connect = actionable_capture_warnings;
    let connect_root = root.clone();
    let connect_session_id = session_id.clone();
    let connect_fatal = Arc::clone(&fatal_error);
    let counters_reconnect = Arc::clone(&counters);

    let connect_result = {
        let connect = lpm_tunnel::client::connect_with_usage_fallible(
            &options,
            move |session| {
                // Re-verify session identity and pinned-port ownership before accepting forwarding.
                let verdict = tokio::task::block_in_place(|| {
                    check_session_still_alive(
                        &connect_root,
                        &connect_session_id,
                        generation,
                        pinned_ip,
                        pinned_port,
                    )
                });
                match verdict {
                    LivenessVerdict::Alive => {}
                    LivenessVerdict::Inconclusive => {
                        record_fatal_error(
                            &connect_fatal,
                            BridgeError::coded(
                                "listener_unverified",
                                "Could not verify the dev session's listener right now. Try again.",
                            ),
                        );
                        return Err(LpmError::Tunnel(
                            "Could not verify the dev session's listener right now. Try again."
                                .to_string(),
                        ));
                    }
                    LivenessVerdict::NotListeningUncontested => {
                        record_fatal_error(
                            &connect_fatal,
                            BridgeError::coded(
                                "listener_unverified",
                                "The dev server is not listening right now. Try again.",
                            ),
                        );
                        return Err(LpmError::Tunnel(
                            "The dev server is not listening right now. Try again.".to_string(),
                        ));
                    }
                    LivenessVerdict::Fatal(err) => {
                        let summary = match &err {
                            BridgeError::Coded { message, .. } => message.clone(),
                            BridgeError::Lpm(e) => e.to_string(),
                        };
                        record_fatal_error(&connect_fatal, err);
                        return Err(LpmError::Tunnel(summary));
                    }
                }

                let Some((safe_domain, canonical_url)) =
                    canonical_tunnel_origin(&session.domain, &session.tunnel_url)
                else {
                    record_fatal_error(
                        &connect_fatal,
                        BridgeError::coded(
                            "invalid_relay_url",
                            "The relay returned an invalid tunnel URL.",
                        ),
                    );
                    return Err(LpmError::Tunnel(
                        "The relay returned an invalid tunnel URL.".to_string(),
                    ));
                };
                let access_url = match auth_for_connect.as_deref() {
                    Some(auth) => match build_protected_access_url(&canonical_url, auth) {
                        Some(url) => Some(url),
                        None => {
                            record_fatal_error(
                                &connect_fatal,
                                BridgeError::coded(
                                    "invalid_relay_url",
                                    "Could not build a valid protected access link.",
                                ),
                            );
                            return Err(LpmError::Tunnel(
                                "Could not build a valid protected access link.".to_string(),
                            ));
                        }
                    },
                    None => None,
                };

                let state = inspector_for_connect.clone();
                state
                    .start_session_immediate(
                        session.session_id.clone(),
                        Some(safe_domain.clone()),
                        session.local_port,
                        None,
                    )
                    .map_err(|error| {
                        inspector_write_error("persist inspector session start", error)
                    })?;
                state.set_tunnel_url_immediate(canonical_url.clone());

                emit_event(&SessionTunnelEvent::Ready {
                    domain: safe_domain,
                    tunnel_url: canonical_url,
                    protected: auth_for_connect.is_some(),
                    access_url,
                    inspector_url: inspector_url_for_connect.clone(),
                    plan: session.plan.clone(),
                    capture_warnings: warnings_for_connect.clone(),
                });
                Ok(())
            },
            move |msg| {
                counters_reconnect
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .reset_websockets();
                emit_event(&SessionTunnelEvent::Reconnecting {
                    message: lpm_common::sanitize_terminal_inline(msg).into_owned(),
                });
            },
            |_usage, _update| {},
        );

        connect.await
    };

    tunnel_cancel.cancel();
    drop(options);
    let webhook_result = webhook_consumer
        .await
        .map_err(|error| LpmError::Tunnel(format!("capture task failed: {error}")));
    let websocket_result = ws_consumer
        .await
        .map_err(|error| LpmError::Tunnel(format!("WebSocket capture task failed: {error}")));
    flusher_cancel.cancel();
    let _ = stats_flusher.await;
    let _ = session_liveness_task.await;
    let (session_result, flush_result) = finish_capture_session(&inspector_state).await;
    let inspector_result = match inspector_handle {
        Some(handle) => handle.shutdown().await,
        None => Ok(()),
    };

    let cleanup_result = webhook_result
        .and(websocket_result)
        .and(session_result)
        .and(flush_result)
        .and(inspector_result);

    if let Some(fatal) = fatal_error
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    {
        if let Err(cleanup_error) = cleanup_result {
            tracing::warn!("tunnel capture cleanup failed: {cleanup_error}");
        }
        return Err(fatal);
    }

    match (connect_result, cleanup_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Ok(()), Err(cleanup_error)) => Err(BridgeError::Lpm(cleanup_error)),
        (Err(primary), Ok(())) => Err(BridgeError::Lpm(primary)),
        (Err(primary), Err(cleanup_error)) => {
            tracing::warn!("tunnel capture cleanup failed: {cleanup_error}");
            Err(BridgeError::Lpm(primary))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn classify_lpm_error_preserves_auth_and_plan_codes() {
        assert_eq!(
            classify_lpm_error(&LpmError::AuthRequired).0,
            "auth_required"
        );
        assert_eq!(
            classify_lpm_error(&LpmError::SessionExpired).0,
            "session_expired"
        );
        let plan_err = LpmError::TunnelAccess {
            code: "plan_required".to_string(),
            message: "Upgrade to Pro".to_string(),
            help: String::new(),
        };
        assert_eq!(classify_lpm_error(&plan_err).0, "plan_required");
    }

    #[test]
    fn validate_session_target_rejects_https_non_loopback_and_zero_port() {
        let https_target = LocalTarget {
            scheme: LocalScheme::Https,
            address: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 3000,
            base_path: "/".to_string(),
            any_loopback_family: false,
        };
        assert!(matches!(
            validate_session_target(&https_target),
            Err(BridgeError::Coded {
                code: "https_target",
                ..
            })
        ));

        let lan_target = LocalTarget {
            scheme: LocalScheme::Http,
            address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            port: 3000,
            base_path: "/".to_string(),
            any_loopback_family: false,
        };
        assert!(matches!(
            validate_session_target(&lan_target),
            Err(BridgeError::Coded {
                code: "non_loopback_target",
                ..
            })
        ));

        let valid_target = LocalTarget {
            scheme: LocalScheme::Http,
            address: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 3000,
            base_path: "/".to_string(),
            any_loopback_family: false,
        };
        assert!(validate_session_target(&valid_target).is_ok());
    }

    #[test]
    fn live_counters_track_http_errors_and_reset_websockets_on_reconnect() {
        let mut counters = LiveCounters::default();
        assert!(counters.take_snapshot().is_none());

        counters.record_http(200, "req_1");
        counters.record_http(502, "req_2");
        counters.record_ws_connected("ws_a");
        counters.record_ws_connected("ws_b");
        counters.record_ws_closed("ws_a");

        assert_eq!(
            counters.take_snapshot(),
            Some(SessionTunnelEvent::Stats {
                requests: 2,
                server_errors: 1,
                open_websockets: 1,
                latest_error_id: Some("req_2".to_string()),
            })
        );
        assert!(counters.take_snapshot().is_none());

        counters.reset_websockets();
        assert_eq!(
            counters.take_snapshot(),
            Some(SessionTunnelEvent::Stats {
                requests: 2,
                server_errors: 1,
                open_websockets: 0,
                latest_error_id: Some("req_2".to_string()),
            })
        );
    }

    #[test]
    fn liveness_tracker_tolerates_single_not_listening_and_two_inconclusive_checks() {
        let mut tracker = LivenessTracker::default();
        assert!(
            tracker
                .advance(LivenessVerdict::NotListeningUncontested)
                .is_none()
        );
        assert!(tracker.advance(LivenessVerdict::Alive).is_none());
        assert!(
            tracker
                .advance(LivenessVerdict::NotListeningUncontested)
                .is_none()
        );
        assert!(matches!(
            tracker.advance(LivenessVerdict::NotListeningUncontested),
            Some(BridgeError::Coded {
                code: "session_ended",
                ..
            })
        ));

        let mut inc = LivenessTracker::default();
        assert!(
            inc.advance(LivenessVerdict::NotListeningUncontested)
                .is_none()
        );
        assert!(inc.advance(LivenessVerdict::Inconclusive).is_none());
        assert!(
            inc.advance(LivenessVerdict::NotListeningUncontested)
                .is_none()
        );
        assert!(inc.advance(LivenessVerdict::Inconclusive).is_none());
        assert!(inc.advance(LivenessVerdict::Inconclusive).is_none());
        assert!(matches!(
            inc.advance(LivenessVerdict::Inconclusive),
            Some(BridgeError::Coded {
                code: "listener_unverified",
                ..
            })
        ));
    }

    #[test]
    fn actionable_capture_warnings_suppresses_baseline_for_owner_only_non_git_and_keeps_git_risks()
    {
        let baseline = vec!["baseline persistence notice".to_string()];
        assert!(
            select_actionable_capture_warnings(CaptureStore::OwnerOnly, true, baseline.clone())
                .is_empty()
        );
        assert_eq!(
            select_actionable_capture_warnings(CaptureStore::OpenToOthers, true, baseline),
            vec!["baseline persistence notice".to_string()]
        );

        let with_tracked = vec![
            "baseline persistence notice".to_string(),
            "git tracks .lpm/inspector.db".to_string(),
        ];
        assert_eq!(
            select_actionable_capture_warnings(CaptureStore::OwnerOnly, false, with_tracked),
            vec!["git tracks .lpm/inspector.db".to_string()]
        );
    }
}
