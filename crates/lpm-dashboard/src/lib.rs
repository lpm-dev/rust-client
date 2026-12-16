//! TUI dashboard for LPM dev server.
//!
//! Provides a rich terminal interface for viewing multiple service logs,
//! status indicators, and network info when running `lpm dev --dashboard`.

pub mod app;
pub mod log_buffer;
pub mod ui;

use crossterm::{
    event::{self, Event, KeyCode, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::prelude::*;
use std::io;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

const MAX_EVENTS_PER_TICK: usize = 256;

pub use app::{DashboardApp, ServiceState, ServiceStatus, Tab};
pub use log_buffer::LogBuffer;

/// Events that the dashboard receives.
pub enum DashboardEvent {
    /// A line of output from a service.
    ServiceLog { index: usize, line: String },
    /// Service status changed.
    StatusChange { index: usize, status: ServiceStatus },
    /// Final managed port assigned to a named service.
    PortAssigned { service: String, port: u16 },
    /// A webhook was captured by the tunnel.
    WebhookCaptured(Arc<lpm_tunnel::webhook::CapturedWebhook>),
    /// A fatal background error that must close the dashboard.
    FatalError(String),
    /// The service orchestrator stopped and the dashboard must close.
    Shutdown,
}

/// Command from the dashboard back to the orchestrator.
pub enum DashboardCommand {
    RestartService(usize),
    StopService(usize),
    StopAll,
}

/// Non-blocking sink for dashboard service-control commands.
pub type DashboardCommandSink = Arc<dyn Fn(DashboardCommand) + Send + Sync>;

#[derive(Debug, PartialEq, Eq)]
enum DashboardFlow {
    Continue,
    Stop,
}

fn mask_service_status(status: ServiceStatus) -> ServiceStatus {
    if !lpm_common::secret_mask::has_active_patterns() {
        return status;
    }
    match status {
        ServiceStatus::WaitingForDep(dep) => {
            ServiceStatus::WaitingForDep(lpm_common::secret_mask::mask_active_string(dep))
        }
        ServiceStatus::ReadinessFailed(error) => {
            ServiceStatus::ReadinessFailed(lpm_common::secret_mask::mask_active_string(error))
        }
        ServiceStatus::Crashed(error) => {
            ServiceStatus::Crashed(lpm_common::secret_mask::mask_active_string(error))
        }
        other => other,
    }
}

fn mask_dashboard_webhook(
    webhook: Arc<lpm_tunnel::webhook::CapturedWebhook>,
) -> Arc<lpm_tunnel::webhook::CapturedWebhook> {
    if !lpm_common::secret_mask::has_active_patterns() {
        return webhook;
    }
    let sets = lpm_common::secret_mask::active_pattern_snapshot();
    if sets.is_empty() {
        return webhook;
    }

    let mut changed = false;
    let path = lpm_common::secret_mask::apply_pattern_sets_str(&sets, &webhook.path);
    changed |= matches!(path, std::borrow::Cow::Owned(_));
    let summary = lpm_common::secret_mask::apply_pattern_sets_str(&sets, &webhook.summary);
    changed |= matches!(summary, std::borrow::Cow::Owned(_));
    let signature_diagnostic = webhook.signature_diagnostic.as_deref().map(|diag| {
        let masked = lpm_common::secret_mask::apply_pattern_sets_str(&sets, diag);
        if matches!(masked, std::borrow::Cow::Owned(_)) {
            changed = true;
        }
        masked
    });
    let mask_headers_if_changed = |headers: &std::collections::HashMap<String, String>| {
        let any = headers.iter().any(|(k, v)| {
            sets.iter()
                .any(|s| lpm_common::secret_mask::matches_any(s, k.as_bytes()))
                || sets
                    .iter()
                    .any(|s| lpm_common::secret_mask::matches_any(s, v.as_bytes()))
        });
        if !any {
            return None;
        }
        let mut out = std::collections::HashMap::with_capacity(headers.len());
        for (k, v) in headers {
            let mk = lpm_common::secret_mask::apply_pattern_sets_str(&sets, k).into_owned();
            let mv = lpm_common::secret_mask::apply_pattern_sets_str(&sets, v).into_owned();
            out.insert(mk, mv);
        }
        Some(out)
    };
    let req_headers = mask_headers_if_changed(&webhook.request_headers);
    changed |= req_headers.is_some();
    let resp_headers = mask_headers_if_changed(&webhook.response_headers);
    changed |= resp_headers.is_some();
    let req_body = lpm_common::secret_mask::apply_pattern_sets_bytes(&sets, &webhook.request_body);
    changed |= matches!(req_body, std::borrow::Cow::Owned(_));
    let resp_body =
        lpm_common::secret_mask::apply_pattern_sets_bytes(&sets, &webhook.response_body);
    changed |= matches!(resp_body, std::borrow::Cow::Owned(_));

    if !changed {
        return webhook;
    }

    Arc::new(lpm_tunnel::webhook::CapturedWebhook {
        id: webhook.id.clone(),
        timestamp: webhook.timestamp.clone(),
        method: webhook.method.clone(),
        path: path.into_owned(),
        request_headers: req_headers.unwrap_or_else(|| webhook.request_headers.clone()),
        request_body: req_body.into_owned(),
        response_status: webhook.response_status,
        response_headers: resp_headers.unwrap_or_else(|| webhook.response_headers.clone()),
        response_body: resp_body.into_owned(),
        duration_ms: webhook.duration_ms,
        provider: webhook.provider,
        summary: summary.into_owned(),
        signature_diagnostic: signature_diagnostic.map(std::borrow::Cow::into_owned),
        auto_acked: webhook.auto_acked,
        response_body_incomplete: webhook.response_body_incomplete,
    })
}

fn apply_dashboard_event(
    app: &mut DashboardApp,
    event: DashboardEvent,
) -> io::Result<DashboardFlow> {
    match event {
        DashboardEvent::ServiceLog { index, line } => {
            app.push_log_owned(index, line);
        }
        DashboardEvent::StatusChange { index, status } => {
            if index < app.services.len() {
                app.services[index].status = mask_service_status(status);
            }
        }
        DashboardEvent::PortAssigned { service, port } => {
            app.set_service_port(&service, port);
        }
        DashboardEvent::WebhookCaptured(webhook) => {
            app.push_shared_webhook(mask_dashboard_webhook(webhook));
        }
        DashboardEvent::FatalError(error) => {
            let masked = lpm_common::secret_mask::mask_active_string(error);
            return Err(io::Error::other(masked));
        }
        DashboardEvent::Shutdown => return Ok(DashboardFlow::Stop),
    }
    Ok(DashboardFlow::Continue)
}

#[derive(Debug, PartialEq, Eq)]
struct DrainOutcome {
    flow: DashboardFlow,
    drained: usize,
}

fn drain_dashboard_events(
    app: &mut DashboardApp,
    event_rx: &mpsc::Receiver<DashboardEvent>,
) -> io::Result<DrainOutcome> {
    let mut drained = 0usize;
    for _ in 0..MAX_EVENTS_PER_TICK {
        let event = match event_rx.try_recv() {
            Ok(event) => event,
            Err(mpsc::TryRecvError::Empty | mpsc::TryRecvError::Disconnected) => break,
        };
        drained += 1;
        if apply_dashboard_event(app, event)? == DashboardFlow::Stop {
            return Ok(DrainOutcome {
                flow: DashboardFlow::Stop,
                drained,
            });
        }
    }
    Ok(DrainOutcome {
        flow: DashboardFlow::Continue,
        drained,
    })
}

/// RAII guard that restores the terminal to normal state on drop.
///
/// This ensures the terminal is cleaned up even if a panic occurs during
/// rendering — prevents leaving the terminal in raw mode / alternate screen.
struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<io::Stdout>>,
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

/// Run the TUI dashboard.
///
/// Blocks until the user quits (q or Ctrl+C).
/// Returns `DashboardCommand::StopAll` when the user exits.
///
/// Service control commands (restart, stop) are sent directly to the orchestrator
/// via `command_sink` without exiting the TUI — the dashboard continues running.
///
/// `inspector_url` is the live browser-inspector URL when `lpm dev --tunnel`
/// started one. When set, the `o` key opens it in the user's default browser
/// without leaving the TUI. `None` makes the `o` key a no-op.
///
/// Terminal is always cleaned up, even on panic (via Drop guard).
pub fn run_dashboard(
    services: Vec<ServiceState>,
    event_rx: mpsc::Receiver<DashboardEvent>,
    command_sink: Option<DashboardCommandSink>,
    inspector_url: Option<String>,
) -> io::Result<DashboardCommand> {
    // Setup terminal — TerminalGuard ensures cleanup on any exit path
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let terminal = Terminal::new(backend)?;

    let mut guard = TerminalGuard { terminal };
    let mut app = DashboardApp::new(services);
    app.inspector_url = inspector_url;
    let mut dirty = true;
    let mut poll_timeout = Duration::from_millis(100);

    loop {
        // Render only when state or terminal size changed.
        if dirty {
            guard.terminal.draw(|frame| ui::render(frame, &app))?;
            dirty = false;
        }

        // Check for terminal input or resize (zero-timeout while draining a backlog).
        if event::poll(poll_timeout)? {
            match event::read()? {
                Event::Resize(_, _) => {
                    dirty = true;
                }
                Event::Key(key) => {
                    match key.code {
                        KeyCode::Char('q') => {
                            // Guard handles cleanup via Drop
                            return Ok(DashboardCommand::StopAll);
                        }
                        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                            return Ok(DashboardCommand::StopAll);
                        }
                        // Tab switching: 'w' for webhooks, 's' for services
                        KeyCode::Char('w') => {
                            app.active_tab = app::Tab::Webhooks;
                            app.webhook_detail = None;
                            dirty = true;
                        }
                        KeyCode::Char('s') => {
                            app.active_tab = app::Tab::Services;
                            dirty = true;
                        }
                        // Enter toggles detail view in webhook tab
                        KeyCode::Enter if app.active_tab == app::Tab::Webhooks => {
                            // Detail for the item at current scroll position
                            let idx = app.webhook_scroll;
                            app.toggle_webhook_detail(idx);
                            dirty = true;
                        }
                        // Escape closes detail view
                        KeyCode::Esc if app.active_tab == app::Tab::Webhooks => {
                            if app.webhook_detail.take().is_some() {
                                dirty = true;
                            }
                        }
                        KeyCode::Tab => {
                            app.select_next();
                            dirty = true;
                        }
                        KeyCode::BackTab => {
                            app.select_prev();
                            dirty = true;
                        }
                        KeyCode::Char(c) if c.is_ascii_digit() => {
                            let idx = c.to_digit(10).unwrap_or(0) as usize;
                            if idx > 0 && idx <= app.services.len() {
                                app.selected_service = idx - 1;
                                app.scroll_offset = 0;
                                dirty = true;
                            }
                        }
                        KeyCode::Char('r') if app.active_tab == app::Tab::Services => {
                            // Send restart command to orchestrator without leaving the TUI
                            if let Some(ref sink) = command_sink {
                                sink(DashboardCommand::RestartService(app.selected_service));
                            }
                        }
                        KeyCode::Char('x') if app.active_tab == app::Tab::Services => {
                            // Send stop command for selected service without leaving the TUI
                            if let Some(ref sink) = command_sink {
                                sink(DashboardCommand::StopService(app.selected_service));
                            }
                        }
                        // `o` opens the live browser inspector in the user's default
                        // browser. No-op when no inspector is running (e.g. running
                        // `lpm dev` without `--tunnel`, or `--no-inspect`).
                        KeyCode::Char('o') => {
                            if let Some(ref url) = app.inspector_url {
                                // Best-effort: a missing `xdg-open` / no-display CI
                                // shouldn't crash the TUI. The URL is also printed
                                // in the startup banner so the user can copy-paste.
                                let _ = lpm_common::browser::open(url);
                            }
                        }
                        KeyCode::Up => {
                            app.scroll_up();
                            dirty = true;
                        }
                        KeyCode::Down => {
                            app.scroll_down();
                            dirty = true;
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }

        // Drain service events
        let outcome = drain_dashboard_events(&mut app, &event_rx)?;
        if outcome.flow == DashboardFlow::Stop {
            return Ok(DashboardCommand::StopAll);
        }
        if outcome.drained > 0 {
            dirty = true;
        }
        poll_timeout = if outcome.drained == MAX_EVENTS_PER_TICK {
            Duration::ZERO
        } else {
            Duration::from_millis(100)
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_dashboard_event_masks_logs_status_errors_fatal_errors_and_webhooks() {
        let secret = "dashboard-event-secret-778899";
        let patterns = lpm_common::secret_mask::PatternSet::build(&[
            lpm_common::secret_mask::SecretInput::value("EVENT_SECRET", secret),
        ]);
        let _guard = lpm_common::secret_mask::register_active_patterns(patterns);

        let mut app = DashboardApp::new(vec![ServiceState {
            proxy_port: None,
            name: "api".into(),
            port: Some(3000),
            hosts: Vec::new(),
            status: ServiceStatus::Starting,
            logs: LogBuffer::new(10),
        }]);

        apply_dashboard_event(
            &mut app,
            DashboardEvent::ServiceLog {
                index: 0,
                line: format!("started with {secret}"),
            },
        )
        .unwrap();
        assert_eq!(
            app.services[0].logs.lines().collect::<Vec<_>>(),
            vec!["started with [hidden:EVENT_SECRET]"]
        );

        apply_dashboard_event(
            &mut app,
            DashboardEvent::StatusChange {
                index: 0,
                status: ServiceStatus::ReadinessFailed(format!("connect failed: {secret}")),
            },
        )
        .unwrap();
        assert_eq!(
            app.services[0].status,
            ServiceStatus::ReadinessFailed("connect failed: [hidden:EVENT_SECRET]".into())
        );

        let fatal = apply_dashboard_event(
            &mut app,
            DashboardEvent::FatalError(format!("fatal: {secret}")),
        )
        .unwrap_err();
        assert_eq!(fatal.to_string(), "fatal: [hidden:EVENT_SECRET]");

        let wh = Arc::new(lpm_tunnel::webhook::CapturedWebhook {
            id: "w1".into(),
            timestamp: "2026-12-14T00:00:00Z".into(),
            method: "POST".into(),
            path: format!("/cb?k={secret}"),
            request_headers: std::collections::HashMap::from([(
                "X-Auth".into(),
                secret.to_owned(),
            )]),
            request_body: format!("body={secret}").into_bytes(),
            response_status: 200,
            response_headers: std::collections::HashMap::new(),
            response_body: Vec::new(),
            duration_ms: 5,
            provider: None,
            summary: format!("sum {secret}"),
            signature_diagnostic: Some(format!("diag {secret}")),
            auto_acked: false,
            response_body_incomplete: false,
        });
        apply_dashboard_event(&mut app, DashboardEvent::WebhookCaptured(wh)).unwrap();
        let stored = app.webhooks.iter().next().expect("stored webhook");
        assert_eq!(stored.path, "/cb?k=[hidden:EVENT_SECRET]");
        assert_eq!(stored.summary, "sum [hidden:EVENT_SECRET]");
        assert_eq!(
            stored.signature_diagnostic.as_deref(),
            Some("diag [hidden:EVENT_SECRET]")
        );
        assert_eq!(
            stored.request_headers.get("X-Auth").map(String::as_str),
            Some("[hidden:EVENT_SECRET]")
        );
        assert_eq!(stored.request_body, b"body=[hidden:EVENT_SECRET]");

        // Header names carrying a secret are masked too, and a clean webhook
        // reuses the original `Arc` without cloning.
        let header_secret_wh = Arc::new(lpm_tunnel::webhook::CapturedWebhook {
            id: "w2".into(),
            timestamp: "2026-12-14T00:00:00Z".into(),
            method: "POST".into(),
            path: "/ok".into(),
            request_headers: std::collections::HashMap::from([(
                format!("X-{secret}"),
                "clean".into(),
            )]),
            request_body: b"clean".to_vec(),
            response_status: 200,
            response_headers: std::collections::HashMap::new(),
            response_body: Vec::new(),
            duration_ms: 1,
            provider: None,
            summary: String::new(),
            signature_diagnostic: None,
            auto_acked: false,
            response_body_incomplete: false,
        });
        let masked_hdr = mask_dashboard_webhook(header_secret_wh);
        assert!(
            masked_hdr
                .request_headers
                .contains_key("X-[hidden:EVENT_SECRET]")
        );

        let clean_wh = Arc::new(lpm_tunnel::webhook::CapturedWebhook {
            id: "w3".into(),
            timestamp: "2026-12-14T00:00:00Z".into(),
            method: "GET".into(),
            path: "/health".into(),
            request_headers: std::collections::HashMap::from([("Accept".into(), "*/*".into())]),
            request_body: b"clean".to_vec(),
            response_status: 200,
            response_headers: std::collections::HashMap::new(),
            response_body: b"ok".to_vec(),
            duration_ms: 1,
            provider: None,
            summary: "ok".into(),
            signature_diagnostic: None,
            auto_acked: false,
            response_body_incomplete: false,
        });
        let returned_clean = mask_dashboard_webhook(Arc::clone(&clean_wh));
        assert!(
            Arc::ptr_eq(&clean_wh, &returned_clean),
            "unchanged webhook must reuse original Arc without cloning"
        );
    }

    #[test]
    fn shutdown_event_stops_dashboard_without_keyboard_input() {
        let mut app = DashboardApp::new(Vec::new());

        let flow = apply_dashboard_event(&mut app, DashboardEvent::Shutdown).unwrap();

        assert_eq!(flow, DashboardFlow::Stop);
    }

    #[test]
    fn one_dashboard_tick_processes_a_bounded_event_batch() {
        let mut app = DashboardApp::new(Vec::new());
        let (tx, rx) = mpsc::channel();
        for _ in 0..=MAX_EVENTS_PER_TICK {
            tx.send(DashboardEvent::PortAssigned {
                service: "missing".to_string(),
                port: 3000,
            })
            .unwrap();
        }

        let outcome = drain_dashboard_events(&mut app, &rx).unwrap();
        assert_eq!(outcome.flow, DashboardFlow::Continue);
        assert_eq!(outcome.drained, MAX_EVENTS_PER_TICK);
        assert!(
            rx.try_recv().is_ok(),
            "one event must remain for the next tick"
        );
    }
}
