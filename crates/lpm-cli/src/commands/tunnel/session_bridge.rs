//! Managed tunnel bridge for `lpm internal-session-tunnel`.
//!
//! Spawns an authenticated tunnel + Inspector bound strictly to one verified
//! `DevSessionId` + `generation` and streams single-line JSON
//! [`lpm_sessions::tunnel::SessionTunnelEvent`] messages over stdout.

use super::{
    finish_capture_session, inspector_write_error, open_inspector_db, settle_local_target,
    wait_for_stop_signal,
};
use lpm_common::{LpmError, LpmRoot};
use lpm_registry::RegistryClient;
use lpm_runner::dev_session::{DevSessionId, DevSessionState};
use lpm_sessions::tunnel::SessionTunnelEvent;
use std::collections::HashSet;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const STATS_DEBOUNCE: Duration = Duration::from_millis(150);

fn emit_event(event: &SessionTunnelEvent) {
    if let Ok(line) = serde_json::to_string(event) {
        let mut stdout = std::io::stdout().lock();
        let _ = writeln!(stdout, "{line}");
        let _ = stdout.flush();
    }
}

/// Emits a structured `SessionTunnelEvent::Error` on stdout for `error`.
pub(crate) fn emit_internal_tunnel_error(error: &LpmError) {
    let (code, message) = match error {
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
    };
    emit_event(&SessionTunnelEvent::Error {
        code: code.to_string(),
        message,
    });
}

#[derive(Default)]
struct LiveCounters {
    requests: u64,
    server_errors: u64,
    websockets: HashSet<String>,
    latest_error_id: Option<String>,
    dirty: bool,
    last_emitted: Option<Instant>,
}

impl LiveCounters {
    fn snapshot_event(&mut self) -> SessionTunnelEvent {
        self.dirty = false;
        self.last_emitted = Some(Instant::now());
        SessionTunnelEvent::Stats {
            requests: self.requests,
            server_errors: self.server_errors,
            open_websockets: self.websockets.len() as u64,
            latest_error_id: self.latest_error_id.clone(),
        }
    }

    fn maybe_emit_now(&mut self) -> Option<SessionTunnelEvent> {
        let should_emit = self
            .last_emitted
            .is_none_or(|last| last.elapsed() >= STATS_DEBOUNCE);
        if should_emit {
            Some(self.snapshot_event())
        } else {
            self.dirty = true;
            None
        }
    }
}

/// Runs a managed tunnel for one verified running dev session until stopped via
/// SIGTERM/SIGINT, stdin EOF, or relay disconnect.
pub(crate) async fn run_internal_session_tunnel(
    client: &RegistryClient,
    token: Option<&str>,
    relay_url: &str,
    session_id_raw: &str,
    generation: u64,
    public: bool,
) -> i32 {
    emit_event(&SessionTunnelEvent::Connecting);
    match run_inner(client, token, relay_url, session_id_raw, generation, public).await {
        Ok(()) => {
            emit_event(&SessionTunnelEvent::Stopped);
            0
        }
        Err(error) => {
            emit_internal_tunnel_error(&error);
            1
        }
    }
}

async fn run_inner(
    client: &RegistryClient,
    token: Option<&str>,
    relay_url: &str,
    session_id_raw: &str,
    generation: u64,
    public: bool,
) -> Result<(), LpmError> {
    let token = token.ok_or(LpmError::AuthRequired)?;
    let session_id = DevSessionId::try_from(session_id_raw.to_string())
        .map_err(|_| LpmError::Tunnel("invalid session ID".to_string()))?;

    let root = LpmRoot::from_env()?;
    let observation =
        lpm_runner::dev_session::observe_sessions_with_id(&root, session_id.as_str())?;
    let mut matches = observation.sessions().iter().filter(|observed| {
        observed
            .launch()
            .is_some_and(|launch| launch.session_id == session_id)
    });
    let observed = matches.next().ok_or_else(|| {
        LpmError::Tunnel("The selected session is no longer running.".to_string())
    })?;
    if matches.next().is_some() {
        return Err(LpmError::Tunnel(
            "More than one session record matches this ID; refusing to start a tunnel.".to_string(),
        ));
    }
    let launch = observed.launch().ok_or_else(|| {
        LpmError::Tunnel("The selected session has no launch metadata.".to_string())
    })?;
    if launch.generation != generation {
        return Err(LpmError::Tunnel(
            "The session restarted since it was listed. Refresh and try again.".to_string(),
        ));
    }
    if observed.state() != DevSessionState::Active {
        return Err(LpmError::Tunnel(
            "The session's server is not listening right now.".to_string(),
        ));
    }

    let project_dir = observed.session().project_dir.clone();
    let target = observed.session().target.clone();
    if target.port == 0 {
        return Err(LpmError::Tunnel(
            "The session's local target port is invalid.".to_string(),
        ));
    }
    if !target.is_loopback() {
        return Err(LpmError::Tunnel(format!(
            "Refusing to forward a tunnel to non-loopback target {}.",
            target.url()
        )));
    }
    if target.scheme == lpm_common::LocalScheme::Https {
        return Err(LpmError::Tunnel(
            "Tunnels require a plain HTTP dev server; disable framework HTTPS and let LPM terminate TLS with `lpm dev --https`."
                .to_string(),
        ));
    }
    let local_target = settle_local_target(target, true).await;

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
            let immediate = {
                let mut state = counters_http
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                state.requests += 1;
                if webhook.response_status >= 500 {
                    state.server_errors += 1;
                    state.latest_error_id = Some(webhook.id.clone());
                }
                state.maybe_emit_now()
            };
            if let Some(event) = immediate {
                emit_event(&event);
            } else {
                notify_http.notify_one();
            }
        }
    });

    let inspector_for_ws = inspector_state.clone();
    let counters_ws = Arc::clone(&counters);
    let notify_ws = Arc::clone(&stats_notify);
    let ws_consumer = tokio::spawn(async move {
        use lpm_tunnel::ws_capture::WsEvent;
        while let Some(event) = ws_rx.recv().await {
            let event = inspector_for_ws.push_ws_event(event).await;
            let immediate = {
                let mut state = counters_ws
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                match &*event {
                    WsEvent::Connected { connection_id, .. } => {
                        state.websockets.insert(connection_id.clone());
                    }
                    WsEvent::Closed { connection_id, .. } => {
                        state.websockets.remove(connection_id);
                    }
                    _ => continue,
                }
                state.maybe_emit_now()
            };
            if let Some(event) = immediate {
                emit_event(&event);
            } else {
                notify_ws.notify_one();
            }
        }
    });

    let tunnel_cancel = tokio_util::sync::CancellationToken::new();
    let flusher_cancel = tunnel_cancel.clone();
    let counters_flush = Arc::clone(&counters);
    let notify_flush = Arc::clone(&stats_notify);
    let stats_flusher = tokio::spawn(async move {
        loop {
            tokio::select! {
                () = flusher_cancel.cancelled() => break,
                () = notify_flush.notified() => {
                    tokio::time::sleep(STATS_DEBOUNCE).await;
                    let pending = {
                        let mut state = counters_flush
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        state.dirty.then(|| state.snapshot_event())
                    };
                    if let Some(event) = pending {
                        emit_event(&event);
                    }
                }
            }
        }
    });

    // Shut down immediately if the parent menu process closes our stdin pipe or exits.
    let eof_cancel = tunnel_cancel.clone();
    lpm_sessions::tunnel::watch_stdin_eof(move || {
        eof_cancel.cancel();
    });

    let token_provider = crate::tunnel_session_auth::refresh_backed_provider(client, relay_url)?;

    let options = lpm_tunnel::client::TunnelOptions {
        relay_url: relay_url.to_string(),
        token: token.to_string(),
        token_provider,
        pin_provider: Some(crate::relay_trust::pin_provider()),
        local_target,
        live_local_target: Some(inspector_state.local_target_slot()),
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

    let connect_result = {
        let connect = lpm_tunnel::client::connect_with_usage_fallible(
            &options,
            move |session| {
                let url = session.tunnel_url.clone();
                let sid = session.session_id.clone();
                let domain = Some(session.domain.clone());
                let local = session.local_port;
                let state = inspector_for_connect.clone();
                state
                    .start_session_immediate(sid, domain, local, None)
                    .map_err(|error| {
                        inspector_write_error("persist inspector session start", error)
                    })?;
                tokio::spawn(async move {
                    state.set_tunnel_url(url).await;
                });

                let access_url = auth_for_connect
                    .as_deref()
                    .map(|auth| format!("{}?auth={auth}", session.tunnel_url));
                emit_event(&SessionTunnelEvent::Ready {
                    domain: session.domain.clone(),
                    tunnel_url: session.tunnel_url.clone(),
                    protected: auth_for_connect.is_some(),
                    access_url,
                    inspector_url: inspector_url_for_connect.clone(),
                    plan: session.plan.clone(),
                });
                Ok(())
            },
            |msg| {
                emit_event(&SessionTunnelEvent::Reconnecting {
                    message: lpm_common::sanitize_terminal_inline(msg).into_owned(),
                });
            },
            |_usage, _update| {},
        );

        tokio::pin!(connect);
        tokio::select! {
            result = &mut connect => result,
            () = wait_for_stop_signal() => {
                tunnel_cancel.cancel();
                connect.await
            }
        }
    };

    tunnel_cancel.cancel();
    drop(options);
    let _ = webhook_consumer.await;
    let _ = ws_consumer.await;
    let _ = stats_flusher.await;
    let _ = finish_capture_session(&inspector_state).await;
    if let Some(handle) = inspector_handle {
        let _ = handle.shutdown().await;
    }

    connect_result
}
