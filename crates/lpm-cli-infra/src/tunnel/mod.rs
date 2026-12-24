use lpm_cli_ui::install_ui;
use lpm_common::git_directory::marks_a_repository;
use lpm_common::project_git::{GitDiscoveryFailure, git_discovery_failure, hardened_git_command};
use lpm_common::{LpmError, format_bytes};
use lpm_registry::RegistryClient;
use std::fmt::Display;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

mod panel;
mod session_bridge;

pub use session_bridge::{emit_internal_tunnel_error, run_internal_session_tunnel};

/// Run the `lpm tunnel` command.
///
/// Actions:
///   (default) — start a tunnel to expose a local port
///   claim     — claim a domain (e.g., acme-api.lpm.llc)
///   unclaim   — release a claimed domain
///   list      — list claimed domains
///   domains   — list available base domains
///   inspect   — view captured webhooks
///   replay    — replay a captured webhook
///   log/logs  — browse webhook event log
#[allow(clippy::too_many_arguments)]
pub fn run<'fut>(
    client: &'fut RegistryClient,
    action: &'fut str,
    token: Option<&'fut str>,
    port: Option<u16>,
    domain: Option<&'fut str>,
    org: Option<&'fut str>,
    json_output: bool,
    project_dir: &'fut Path,
    extra_args: &'fut [String],
    tunnel_auth: bool,
    no_inspect: bool,
    inspect_port: Option<u16>,
    auto_ack: bool,
    session_name: Option<&'fut str>,
    relay_url: Option<&'fut str>,
) -> lpm_common::BoxFuture<'fut, Result<(), LpmError>> {
    Box::pin(async move {
        // `Option<u16>` carries the user's intent through every layer: `None` →
        // auto-pick a free port via `bind(127.0.0.1:0)`, treat any failure as
        // non-fatal (the inspector is best-effort). `Some(n)` → bind exactly
        // that port and propagate `AddrInUse` as fatal — that's the documented
        // contract of `--inspect-port N`.
        match action {
            "claim" => {
                reject_local_options(action, extra_args)?;
                run_claim(client, domain, org, json_output).await
            }
            "unclaim" | "release" => {
                reject_local_options(action, extra_args)?;
                run_unclaim(client, domain, org, json_output).await
            }
            "list" | "ls" => {
                reject_local_options(action, extra_args)?;
                run_list(client, org, json_output).await
            }
            "domains" => {
                reject_local_options(action, extra_args)?;
                run_domains(client, json_output).await
            }
            "inspect" => {
                let local_args = normalized_local_action_args(domain, extra_args);
                validate_local_action_args(action, &local_args)?;
                let ui = local_args.iter().any(|arg| arg == "--ui");
                if inspect_port.is_some() && !ui {
                    return Err(LpmError::Tunnel(
                        "`--inspect-port` is not valid without `inspect --ui`".into(),
                    ));
                }
                if ui && json_output {
                    return Err(LpmError::Tunnel(
                        "`--json` is not valid with `inspect --ui`".into(),
                    ));
                }
                // `lpm tunnel inspect --ui` opens the browser inspector on historical data
                if local_args.contains(&"--ui".to_string()) {
                    return run_inspect_ui(project_dir, inspect_port).await;
                }
                run_inspect(project_dir, &local_args, json_output).await
            }
            "replay" => {
                let local_args = normalized_local_action_args(domain, extra_args);
                validate_local_action_args(action, &local_args)?;
                run_replay(project_dir, &local_args, port, json_output).await
            }
            "log" | "logs" => {
                let local_args = normalized_local_action_args(domain, extra_args);
                validate_local_action_args(action, &local_args)?;
                run_log(project_dir, &local_args, json_output).await
            }
            "start" | "" => {
                reject_local_options("start", extra_args)?;
                let local_target = resolve_local_target(port)?;
                let effective_relay_url =
                    relay_url.map_or_else(lpm_tunnel::resolve_relay_url, str::to_owned);
                let token_provider = crate::tunnel_session_auth::refresh_backed_provider(
                    client,
                    &effective_relay_url,
                )?;
                run_start(
                    token,
                    local_target,
                    domain,
                    json_output,
                    project_dir,
                    tunnel_auth,
                    no_inspect,
                    inspect_port,
                    auto_ack,
                    session_name,
                    Some(&effective_relay_url),
                    token_provider,
                    !json_output,
                    TunnelView::Live,
                    None,
                    None,
                )
                .await
            }
            _ => {
                // If action looks like a port number, treat as start
                if let Ok(p) = action.parse::<u16>() {
                    reject_local_options("start", extra_args)?;
                    let local_target = resolve_local_target(Some(p))?;
                    let effective_relay_url =
                        relay_url.map_or_else(lpm_tunnel::resolve_relay_url, str::to_owned);
                    let token_provider = crate::tunnel_session_auth::refresh_backed_provider(
                        client,
                        &effective_relay_url,
                    )?;
                    return run_start(
                        token,
                        local_target,
                        domain,
                        json_output,
                        project_dir,
                        tunnel_auth,
                        no_inspect,
                        inspect_port,
                        auto_ack,
                        session_name,
                        Some(&effective_relay_url),
                        token_provider,
                        !json_output,
                        TunnelView::Live,
                        None,
                        None,
                    )
                    .await;
                }
                Err(LpmError::Tunnel(format!(
                    "unknown action '{action}'. Available: claim, unclaim, list, domains, inspect, replay, log, or a port number"
                )))
            }
        }
    })
}

fn resolve_local_target(port: Option<u16>) -> Result<lpm_common::LocalTarget, LpmError> {
    if let Some(port) = port {
        if port == 0 {
            return Err(LpmError::Tunnel(
                "port must be between 1 and 65535".to_string(),
            ));
        }
        return Ok(lpm_common::LocalTarget::loopback_port(
            lpm_common::LocalScheme::Http,
            port,
        ));
    }
    let discovered = lpm_runner::dev_session::discover_active_sessions()?;
    select_active_target(&discovered)
}

fn select_active_target(
    discovered: &lpm_runner::dev_session::ActiveSessions,
) -> Result<lpm_common::LocalTarget, LpmError> {
    let sessions = discovered.sessions.as_slice();
    if !discovered.complete && sessions.len() <= 1 {
        return Err(LpmError::Tunnel(
            "could not verify every running `lpm dev` session, so the endpoint to share is uncertain; pass a port, for example `lpm tunnel 5173`"
                .to_string(),
        ));
    }
    match sessions {
        [session] => Ok(session.target.clone()),
        [] => Err(LpmError::Tunnel(
            "no active `lpm dev` endpoint found; pass a port, for example `lpm tunnel 5173`"
                .to_string(),
        )),
        _ => Err(LpmError::Tunnel(format!(
            "multiple active `lpm dev` endpoints found ({}); pass the intended port explicitly",
            sessions
                .iter()
                .map(|session| session.target.port.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

fn local_action_args(second_positional: Option<&str>, extra_args: &[String]) -> Vec<String> {
    let mut normalized_args =
        Vec::with_capacity(extra_args.len() + usize::from(second_positional.is_some()));
    if let Some(value) = second_positional {
        normalized_args.push(value.to_string());
    }
    normalized_args.extend(extra_args.iter().cloned());
    normalized_args
}

fn normalized_local_action_args(
    second_positional: Option<&str>,
    extra_args: &[String],
) -> Vec<String> {
    let args = local_action_args(second_positional, extra_args);
    let mut normalized = Vec::with_capacity(args.len());
    let mut index = 0;
    while index < args.len() {
        let raw = &args[index];
        let (flag, inline) = raw
            .split_once('=')
            .map_or((raw.as_str(), None), |(flag, value)| (flag, Some(value)));
        let flag = match flag {
            "-n" => "--last",
            "-d" => "--detail",
            "-p" => "--port",
            other => other,
        };
        if matches!(
            flag,
            "--last" | "--detail" | "--port" | "--filter" | "--status"
        ) {
            if let Some(value) = inline {
                normalized.push(format!("{flag}={value}"));
            } else if let Some(value) = args.get(index + 1).filter(|value| !value.starts_with('-'))
            {
                normalized.push(format!("{flag}={value}"));
                index += 1;
            } else {
                normalized.push(flag.to_string());
            }
        } else {
            normalized.push(raw.clone());
        }
        index += 1;
    }
    normalized
}

fn reject_local_options(action: &str, args: &[String]) -> Result<(), LpmError> {
    if args.is_empty() {
        return Ok(());
    }
    Err(LpmError::Tunnel(format!(
        "capture-history options are not valid with `lpm tunnel {action}`"
    )))
}

fn validate_local_action_args(action: &str, args: &[String]) -> Result<(), LpmError> {
    let mut index = 0;
    let mut replay_index_seen = false;

    while index < args.len() {
        let raw = &args[index];
        if !raw.starts_with('-') {
            if action == "replay"
                && !replay_index_seen
                && raw.parse::<usize>().is_ok_and(|value| value > 0)
            {
                replay_index_seen = true;
                index += 1;
                continue;
            }
            return Err(LpmError::Tunnel(format!(
                "unexpected positional argument for `lpm tunnel {action}`"
            )));
        }

        let (spelling, inline_value) = raw
            .split_once('=')
            .map_or((raw.as_str(), None), |(flag, value)| (flag, Some(value)));
        let safe_spelling = lpm_common::sanitize_terminal_inline(spelling);
        let flag = match spelling {
            "-n" => "--last",
            "-d" => "--detail",
            "-p" => "--port",
            other => other,
        };
        let allowed = match action {
            "inspect" => matches!(
                flag,
                "--ui" | "--last" | "--detail" | "--filter" | "--status"
            ),
            "replay" => matches!(flag, "--last" | "--port"),
            "log" | "logs" => matches!(flag, "--last" | "--filter" | "--status" | "--clear"),
            _ => false,
        };
        if !allowed {
            return Err(LpmError::Tunnel(format!(
                "option `{safe_spelling}` is not valid with `lpm tunnel {action}`"
            )));
        }

        if matches!(flag, "--ui" | "--clear") {
            if inline_value.is_some() {
                return Err(LpmError::Tunnel(format!(
                    "option `{safe_spelling}` does not take a value"
                )));
            }
            index += 1;
            continue;
        }

        if flag == "--last" && action == "replay" {
            if inline_value.is_some() {
                return Err(LpmError::Tunnel(
                    "`lpm tunnel replay --last` does not take a value".to_string(),
                ));
            }
            index += 1;
            continue;
        }

        let value = match inline_value {
            Some(value) if !value.is_empty() => value,
            Some(_) => {
                return Err(LpmError::Tunnel(format!(
                    "option `{safe_spelling}` requires a value"
                )));
            }
            None => args
                .get(index + 1)
                .filter(|value| !value.starts_with('-'))
                .map(String::as_str)
                .ok_or_else(|| {
                    LpmError::Tunnel(format!("option `{safe_spelling}` requires a value"))
                })?,
        };

        match flag {
            "--last" | "--detail" => {
                if !value.parse::<usize>().is_ok_and(|value| value > 0) {
                    return Err(LpmError::Tunnel(format!(
                        "option `{safe_spelling}` requires a positive integer"
                    )));
                }
            }
            "--port" => {
                if !value.parse::<u16>().is_ok_and(|value| value > 0) {
                    return Err(LpmError::Tunnel(
                        "replay port must be between 1 and 65535".to_string(),
                    ));
                }
            }
            "--status" => {
                let named = matches!(value, "2xx" | "3xx" | "4xx" | "5xx" | "error" | "err");
                let exact = value
                    .parse::<u16>()
                    .is_ok_and(|status| (100..=599).contains(&status));
                if !named && !exact {
                    let safe_value = lpm_common::sanitize_terminal_inline(value);
                    return Err(LpmError::Tunnel(format!(
                        "invalid status filter `{safe_value}`; use 2xx, 3xx, 4xx, 5xx, error, or an HTTP status code"
                    )));
                }
            }
            "--filter" => {}
            _ => unreachable!("allowed local action flags are handled above"),
        }

        index += if inline_value.is_some() { 1 } else { 2 };
    }

    let has = |flag: &str| args.iter().any(|arg| arg.split('=').next() == Some(flag));
    if has("--ui") && args.len() != 1 {
        return Err(LpmError::Tunnel(
            "cannot combine `--ui` with capture selection options".into(),
        ));
    }
    if has("--clear") && args.len() != 1 {
        return Err(LpmError::Tunnel(
            "cannot combine `--clear` with capture filters or limits".into(),
        ));
    }
    if has("--detail") && has("--last") {
        return Err(LpmError::Tunnel(
            "cannot combine `--detail` and `--last`".into(),
        ));
    }
    if action == "replay" {
        if replay_index_seen && has("--last") {
            return Err(LpmError::Tunnel(
                "cannot combine a webhook number and `--last`".into(),
            ));
        }
        if !replay_index_seen && !has("--last") {
            return Err(LpmError::Tunnel(
                "specify a webhook number or use --last".into(),
            ));
        }
    }
    Ok(())
}

fn tunnel_ready_json(
    session: &lpm_tunnel::TunnelSession,
    local_url: &str,
    usage: Option<&lpm_tunnel::TunnelUsageMetadata>,
    tunnel_auth: Option<&str>,
    inspector_url: Option<&str>,
    auto_ack: bool,
) -> serde_json::Value {
    serde_json::json!({
        "success": true,
        "tunnel_url": session.tunnel_url,
        "domain": session.domain,
        "local_port": session.local_port,
        "local_url": local_url,
        "session_id": session.session_id,
        "plan": session.plan,
        "base_domain": session.base_domain,
        "domain_kind": session.domain_kind,
        "limits": session.limits,
        "usage": usage,
        "tunnel_auth": tunnel_auth,
        "inspector_url": inspector_url,
        "auto_ack": auto_ack,
    })
}

/// How a human-readable tunnel shows its session and traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelView {
    /// A panel redrawn in place at the bottom of the terminal, where stderr
    /// allows it, and one line per request elsewhere.
    Live,
    /// One line per request, for a terminal other output shares.
    Lines,
}

/// Start a tunnel to expose a local port.
///
/// `inspect_port` carries the user's intent: `Some(n)` → bind that exact
/// port (fatal on `AddrInUse`); `None` → auto-pick a free ephemeral port
/// (best-effort, warns and continues without an inspector on the rare
/// failure).
/// Told each time the relay confirms the tunnel, including after a reconnect.
pub type TunnelConnectedHook = Arc<dyn Fn(&lpm_tunnel::TunnelSession) + Send + Sync>;

#[allow(clippy::too_many_arguments)]
pub fn run_start<'fut>(
    token: Option<&'fut str>,
    local_target: lpm_common::LocalTarget,
    domain: Option<&'fut str>,
    json_output: bool,
    project_dir: &'fut Path,
    tunnel_auth: bool,
    no_inspect: bool,
    inspect_port: Option<u16>,
    auto_ack: bool,
    session_name: Option<&'fut str>,
    relay_url: Option<&'fut str>,
    token_provider: Option<lpm_tunnel::client::TunnelTokenProvider>,
    show_capture_warning: bool,
    view: TunnelView,
    shutdown: Option<tokio::sync::oneshot::Receiver<()>>,
    on_connected: Option<TunnelConnectedHook>,
) -> lpm_common::BoxFuture<'fut, Result<(), LpmError>> {
    Box::pin(async move {
        let token = token.ok_or_else(|| {
            LpmError::Tunnel("authentication required. Run `lpm login` first.".into())
        })?;

        // Reject bare subdomain without base domain (e.g., "acme" instead of "acme.lpm.llc")
        if let Some(d) = domain
            && !d.contains('.')
        {
            install_ui::warn("Missing base domain.");
            install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
                "  {} {}",
                install_ui::dim("Available:"),
                install_ui::yellow("lpm.fyi, lpm.llc")
            ));
            install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
                "  {} {}",
                install_ui::dim("Example:"),
                install_ui::yellow(&format!("lpm tunnel start {d}.lpm.llc"))
            ));
            return Err(LpmError::Tunnel("missing base domain".into()));
        }

        // Generate tunnel auth token if requested (random 32-byte hex, one per session)
        let tunnel_auth_token = if tunnel_auth {
            use rand::RngExt;
            let mut bytes = [0u8; 32];
            rand::rng().fill(&mut bytes);
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            Some(hex)
        } else {
            None
        };

        let local_target = settle_local_target(local_target, json_output).await;
        let inspector_db = open_inspector_db(project_dir)?;
        let store = CaptureStore::of(&inspector_db);
        let inspector_state = lpm_inspect::state::InspectorState::with_db_for_target(
            local_target.clone(),
            inspector_db,
        );
        let project_dir_for_mask = project_dir.to_path_buf();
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
            Ok(lpm_runner::script::ProjectMaskingState::FailClosed { reason, .. }) => {
                tracing::warn!(
                    "could not load secret-masking patterns for tunnel inspector ({reason}); failing closed"
                );
                inspector_state.set_fail_closed_masking();
            }
            Err(error) => {
                tracing::warn!(
                    "secret-masking pattern loader task failed ({error}); failing closed"
                );
                inspector_state.set_fail_closed_masking();
            }
        }
        warn_capture_persistence(project_dir, store, show_capture_warning).await;
        let inspector_handle = if no_inspect {
            None
        } else {
            // Strict-vs-best-effort split: an explicit `--inspect-port N` is a
            // user contract — fail loudly if we can't honor it. The default
            // (auto-pick) is best-effort — the tunnel itself is the load-bearing
            // surface, the inspector is a convenience.
            let (port_to_bind, strict) = match inspect_port {
                Some(n) => (n, true),
                None => (0, false),
            };
            match lpm_inspect::start(inspector_state.clone(), port_to_bind).await {
                Ok(handle) => Some(handle),
                Err(e) if strict => return Err(e),
                Err(e) => {
                    if !json_output {
                        install_ui::warn_untrusted(&format!("inspector failed to start: {e}"));
                    }
                    None
                }
            }
        };

        let (panel, panel_renderer) = if view == TunnelView::Live && !json_output {
            panel::TunnelPanel::open(
                inspector_handle.is_some(),
                inspector_state.local_target_slot(),
            )
            .unzip()
        } else {
            (None, None)
        };

        // Create webhook capture channel.
        let (webhook_tx, mut webhook_rx) =
            tokio::sync::mpsc::channel::<lpm_tunnel::client::CapturedWebhookEvent>(8);

        // Create WebSocket capture channel
        let (ws_tx, mut ws_rx) = tokio::sync::mpsc::channel::<lpm_tunnel::ws_capture::WsEvent>(256);

        // Spawn webhook consumer: pushes to inspector state for real-time SSE streaming
        let inspector_state_consumer = inspector_state.clone();
        let request_panel = panel.clone();
        let print_request_lines = !json_output && panel.is_none();
        let webhook_consumer = tokio::spawn(async move {
            while let Some(captured) = webhook_rx.recv().await {
                let webhook = inspector_state_consumer.push_captured(captured).await;
                if let Some(panel) = &request_panel {
                    panel.request(&webhook);
                } else if print_request_lines {
                    print_tunnel_request(&webhook);
                }
            }
        });

        // Spawn WS event consumer: pushes to inspector state
        let inspector_state_ws = inspector_state.clone();
        let websocket_panel = panel.clone();
        let ws_consumer = tokio::spawn(async move {
            while let Some(event) = ws_rx.recv().await {
                let event = inspector_state_ws.push_ws_event(event).await;
                if let Some(panel) = &websocket_panel {
                    panel.websocket(&event);
                }
            }
        });

        let tunnel_cancel = tokio_util::sync::CancellationToken::new();
        let options = lpm_tunnel::client::TunnelOptions {
            relay_url: relay_url.map_or_else(lpm_tunnel::resolve_relay_url, str::to_owned),
            token: token.to_string(),
            token_provider,
            pin_provider: Some(crate::relay_trust::pin_provider()),
            local_target: local_target.clone(),
            live_local_target: Some(inspector_state.local_target_slot()),
            domain: domain.map(|s| s.to_string()),
            tunnel_auth: tunnel_auth_token.clone(),
            webhook_tx: Some(webhook_tx),
            no_pin: false,
            auto_ack,
            ws_tx: Some(ws_tx),
            forwarding_admission: None,
            shutdown: Some(tunnel_cancel.clone()),
        };

        if !json_output {
            install_ui::phase_line(lpm_cli_ui::install_ui::terminal_line!(
                "Opening tunnel for {}",
                install_ui::yellow(&local_target.url())
            ));
        }

        let tunnel_auth_display = tunnel_auth_token.clone();
        let inspector_url = inspector_handle.as_ref().map(|h| h.url.clone());
        let control_inspector_url = inspector_url.clone();
        let inspector_state_for_connect = inspector_state.clone();
        let session_name_owned = session_name.map(|s| s.to_string());
        let latest_usage = Arc::new(Mutex::new(None::<lpm_tunnel::TunnelUsageMetadata>));
        let usage_for_connect = latest_usage.clone();
        let usage_for_notices = latest_usage.clone();
        let connect_panel = panel.clone();
        let retry_panel = panel.clone();
        let usage_panel = panel.clone();
        let control_panel = panel.clone();

        let connect = lpm_tunnel::client::connect_with_usage_fallible(
            &options,
            move |session| {
                // Update inspector state with the tunnel URL and start a session
                let url = session.tunnel_url.clone();
                let session_id = session.session_id.clone();
                let domain = Some(session.domain.clone());
                let local = session.local_port;
                let state = inspector_state_for_connect.clone();
                let name = session_name_owned.clone();
                state
                    .start_session_immediate(session_id, domain, local, name)
                    .map_err(|error| {
                        inspector_write_error("persist inspector session start", error)
                    })?;
                if let Some(on_connected) = on_connected.as_ref() {
                    on_connected(session);
                }
                tokio::spawn(async move {
                    state.set_tunnel_url(url).await;
                });

                let usage = usage_for_connect
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                let local_target_url = inspector_state_for_connect.local_target().url();

                if json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&tunnel_ready_json(
                            session,
                            &local_target_url,
                            usage.as_ref(),
                            tunnel_auth_display.as_deref(),
                            inspector_url.as_deref(),
                            auto_ack,
                        ))
                        .unwrap()
                    );
                } else {
                    let details = panel::ReadyDetails {
                        public_url: session.tunnel_url.clone(),
                        inspector_url: inspector_url.clone(),
                        plan: session.plan.clone(),
                        limits: tunnel_limit_summary(session.limits.as_ref()),
                        session_id: session.session_id.clone(),
                        auto_ack,
                        auth: tunnel_auth_display.as_deref().map(|auth| {
                            tunnel_auth_header_summary(auth, std::io::stderr().is_terminal())
                        }),
                        domain: session.domain.clone(),
                    };
                    if let Some(panel) = &connect_panel {
                        panel.connected(details);
                    } else {
                        install_ui::phase("Tunnel ready");
                        for row in details.rows(usage.as_ref(), &local_target_url) {
                            install_ui::detail_line(row);
                        }
                        install_ui::detail("");
                        install_ui::done("Listening for requests");
                        install_ui::detail_line(format_tunnel_footer(inspector_url.is_some()));
                    }
                }
                Ok(())
            },
            |msg| {
                if json_output {
                    let event = serde_json::json!({
                        "schema_version": 1,
                        "success": false,
                        "event": "retry",
                        "error_code": "tunnel_retry",
                        "error": lpm_common::sanitize_terminal_inline(msg),
                        "retrying": true,
                    });
                    println!("{event:#}");
                } else {
                    install_ui::warn_untrusted(&lpm_common::sanitize_terminal_inline(msg));
                    if let Some(panel) = &retry_panel {
                        panel.reconnecting();
                    }
                }
            },
            move |usage, update| {
                *usage_for_notices
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(usage.clone());
                if let Some(panel) = &usage_panel {
                    panel.usage(usage);
                }
                if update == lpm_tunnel::UsageUpdate::Notice
                    && !json_output
                    && let Some(summary) = tunnel_usage_summary(Some(usage))
                {
                    install_ui::warn_untrusted(&format!("Tunnel usage: {summary}"));
                }
            },
        );

        let connect_result = if json_output {
            tokio::pin!(connect);
            if let Some(mut shutdown) = shutdown {
                tokio::select! {
                    result = &mut connect => result,
                    _ = &mut shutdown => {
                        tunnel_cancel.cancel();
                        connect.await
                    }
                }
            } else {
                // Without the interactive controls, a stop signal would end the
                // process before the capture session closes and its last batch
                // of captured requests is written.
                tokio::select! {
                    result = &mut connect => result,
                    () = wait_for_stop_signal() => {
                        tunnel_cancel.cancel();
                        connect.await
                    }
                }
            }
        } else {
            tokio::pin!(connect);
            if let Some(mut shutdown) = shutdown {
                // `lpm dev`'s own handlers stop the session, and the tunnel with
                // it. A Ctrl+C listener here would hide them on Windows: tokio's
                // console handler, registered later, answers the event first.
                let interrupted = std::future::pending();
                tokio::select! {
                    result = &mut connect => result,
                    control_result = wait_for_tunnel_controls(control_inspector_url, redraw_panel(control_panel), interrupted) => {
                        tunnel_cancel.cancel();
                        compose_tunnel_control_and_connect(control_result, connect.await)
                    },
                    _ = &mut shutdown => {
                        tunnel_cancel.cancel();
                        connect.await
                    }
                }
            } else {
                let handled = lpm_common::termination::HandledSignals::enter(&[
                    lpm_common::termination::Signal::Interrupt,
                ]);
                // Listening before the terminal setup, so a Ctrl+C meanwhile
                // reaches the tunnel rather than neither it nor LPM's handler.
                let interrupted = lpm_common::termination::interrupt_listener();
                tokio::select! {
                    result = &mut connect => result,
                    control_result = wait_for_tunnel_controls(control_inspector_url, redraw_panel(control_panel), interrupted) => {
                        // A second Ctrl+C while the tunnel closes ends lpm.
                        drop(handled);
                        tunnel_cancel.cancel();
                        compose_tunnel_control_and_connect(control_result, connect.await)
                    },
                }
            }
        };

        drop(options);
        let webhook_result = webhook_consumer
            .await
            .map_err(|error| LpmError::Tunnel(format!("capture task failed: {error}")));
        let websocket_result = ws_consumer
            .await
            .map_err(|error| LpmError::Tunnel(format!("WebSocket capture task failed: {error}")));
        if let (Some(panel), Some(renderer)) = (panel, panel_renderer) {
            panel.close(renderer).await;
        }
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
        match (connect_result, cleanup_result) {
            (Ok(()), Ok(())) => Ok(()),
            (Ok(()), Err(cleanup_error)) => Err(cleanup_error),
            (Err(primary), Ok(())) => Err(primary),
            (Err(primary), Err(cleanup_error)) => {
                tracing::warn!("tunnel capture cleanup failed: {cleanup_error}");
                Err(primary)
            }
        }
    })
}

/// Point a port-only target at the loopback family that is listening now,
/// and warn when nothing is, since every request would get a 502.
async fn settle_local_target(
    local_target: lpm_common::LocalTarget,
    json_output: bool,
) -> lpm_common::LocalTarget {
    if !local_target.any_loopback_family {
        return local_target;
    }
    if let Some(listening) = lpm_tunnel::proxy::probe_local_target(&local_target).await {
        return listening;
    }
    if !json_output {
        install_ui::warn_line(lpm_cli_ui::install_ui::terminal_line!(
            "nothing is listening on port {} yet; requests get a 502 until your dev server starts",
            local_target.port
        ));
    }
    local_target
}

/// Warns that captures persist, and says how git treats them.
pub fn warn_capture_persistence<'fut>(
    project_dir: &'fut Path,
    store: CaptureStore,
    show_human_warning: bool,
) -> lpm_common::BoxFuture<'fut, ()> {
    Box::pin(async move {
        let state = capture_git_state(project_dir).await;
        for warning in capture_warnings(state.as_ref(), ignore_file_git_skips(project_dir), store) {
            capture_warning(&warning, show_human_warning);
        }
    })
}

/// The capture warnings: that captures persist, kept out of git only where
/// git confirms it ignores them; files a repository tracks, which an ignore
/// rule can't keep from being committed, with the command for each
/// repository; and files git neither tracks nor ignores.
fn capture_warnings(
    state: Option<&CaptureGitState>,
    ignore_file_skipped: bool,
    store: CaptureStore,
) -> Vec<String> {
    let kept_out = state.is_some_and(CaptureGitState::kept_out);
    let access = match store {
        CaptureStore::OwnerOnly => "owner-only on Unix; project ACLs on Windows",
        CaptureStore::OpenToOthers => {
            "open to other users, as this filesystem's file modes don't keep them out"
        }
    };
    let mut warnings = vec![format!(
        "tunnel webhook capture persists full request/response bodies and headers \
         (incl. Authorization, Cookie, *-Signature) in .lpm/inspector.db ({access}){}",
        if kept_out { "; git ignores it" } else { "" }
    )];
    let Some(state) = state else {
        return warnings;
    };
    for repository in &state.unanswered {
        warnings.push(
            match repository {
                CaptureRepository::Project => {
                    "git didn't answer for the project's repository (it couldn't run, took \
                     over 2 s, refused, or stopped at a filesystem boundary or a broken .git \
                     file), so check that it doesn't track .lpm/inspector.db*"
                }
                CaptureRepository::Lpm => {
                    "git didn't answer in .lpm (it couldn't run, took over 2 s, or stopped \
                     short of the project's repository, as at a filesystem boundary or a \
                     broken .git file), so check that git ignores and doesn't track \
                     .lpm/inspector.db*"
                }
                CaptureRepository::Around => {
                    "git didn't answer for a repository around the project's (it couldn't \
                     run, took over 2 s, refused, or stopped at a filesystem boundary or a \
                     broken .git file), so check that it doesn't track .lpm/inspector.db*"
                }
            }
            .to_string(),
        );
    }
    if state.lpm_unasked {
        warnings.push(
            "git couldn't be asked about .lpm, so check that git ignores and doesn't \
             track inspector.db*"
                .to_string(),
        );
    }
    if !state.project_tracked.is_empty()
        || !state.lpm_tracked.is_empty()
        || !state.around_tracked.is_empty()
    {
        let project_from = if state.project_tracked_from_top {
            NamedFrom::Top
        } else {
            NamedFrom::Here
        };
        let tracked: Vec<String> = state
            .project_tracked
            .iter()
            .map(|name| match project_from {
                NamedFrom::Here => name.clone(),
                NamedFrom::Top => format!(".lpm/{}", file_name(name)),
            })
            .chain(state.lpm_tracked.iter().map(|name| format!(".lpm/{name}")))
            .chain(state.around_tracked.iter().flat_map(|(_, names)| {
                names.iter().map(|name| format!(".lpm/{}", file_name(name)))
            }))
            .collect();
        let commands: Vec<String> = [
            (
                &state.project_tracked,
                untrack_prefix(CaptureRepository::Project).to_owned(),
                project_from,
            ),
            (
                &state.lpm_tracked,
                untrack_prefix(CaptureRepository::Lpm).to_owned(),
                NamedFrom::Here,
            ),
        ]
        .into_iter()
        .chain(state.around_tracked.iter().map(|(directory, names)| {
            (
                names,
                format!(
                    "git -C {} rm --cached",
                    lpm_common::project_git::shell_word(&directory.to_string_lossy())
                ),
                NamedFrom::Here,
            )
        }))
        .filter(|(names, _, _)| !names.is_empty())
        .map(|(names, prefix, from)| format!("`{}`", untrack_command(names, &prefix, from)))
        .collect();
        warnings.push(format!(
            "git tracks {}, so captures there can be committed and stay in its history; \
             run {}, commit, and rotate any credentials they held",
            listed(&tracked),
            commands.join(" and ")
        ));
    }
    if !state.unignored.is_empty() {
        let unignored: Vec<String> = state
            .unignored
            .iter()
            .map(|name| format!(".lpm/{name}"))
            .collect();
        warnings.push(format!(
            "git doesn't ignore {}; {}",
            listed(&unignored),
            if ignore_file_skipped {
                "replace .lpm/.gitignore, which git doesn't read as a file of the \
                 project's, with a file that holds `*`, so git ignores all of .lpm"
            } else {
                "end .lpm/.gitignore with `*`, so git ignores all of .lpm"
            }
        ));
    }
    warnings
}

/// Whether git skips `.lpm/.gitignore`: a link, which git doesn't follow,
/// or an entry that isn't a regular file, such as a directory.
fn ignore_file_git_skips(project_dir: &Path) -> bool {
    std::fs::symlink_metadata(project_dir.join(".lpm/.gitignore"))
        .is_ok_and(|metadata| metadata.file_type().is_symlink() || !metadata.is_file())
}

/// The human warning, or the same text on the log when it isn't shown, so
/// it isn't printed twice.
fn capture_warning(message: &str, show_human_warning: bool) {
    if show_human_warning {
        install_ui::warn_untrusted(message);
    } else {
        tracing::warn!(
            target: "lpm_cli::tunnel",
            "{}",
            lpm_common::sanitize_terminal_inline(message)
        );
    }
}

/// Who the capture database a writer opened lets read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureStore {
    OwnerOnly,
    /// On a filesystem whose file modes don't keep other users out, which
    /// no replacement improves: one without Unix modes, or on macOS one
    /// that ignores ownership.
    OpenToOthers,
}

impl CaptureStore {
    pub fn of(db: &lpm_inspect::db::InspectorDb) -> Self {
        if db.open_to_others() {
            Self::OpenToOthers
        } else {
            Self::OwnerOnly
        }
    }
}

/// Capture files a git query listed as tracked, and as neither tracked nor
/// ignored, by name relative to the directory it was asked in, or to its
/// repository's top with `--full-name`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct CaptureGitFiles {
    tracked: Vec<String>,
    unignored: Vec<String>,
}

/// How git treats the capture files.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct CaptureGitState {
    /// Those the project's repository tracks, by name in the project, or,
    /// with `project_tracked_from_top`, from the repository's top.
    project_tracked: Vec<String>,
    /// Whether `project_tracked` is named as git in `.lpm` names it, from the
    /// repository's top, when the project's query didn't answer.
    project_tracked_from_top: bool,
    /// Those a repository of `.lpm`'s own tracks, by name in `.lpm`.
    lpm_tracked: Vec<String>,
    /// Those a repository around the project's tracks, as its index can
    /// still list files from before the project's repository was made: the
    /// directory its query ran in, and the names from there.
    around_tracked: Vec<(PathBuf, Vec<String>)>,
    /// Those git neither tracks nor ignores, by name in `.lpm`.
    unignored: Vec<String>,
    /// Whether git refused to answer for `.lpm`, as for one that looks like a
    /// bare repository.
    lpm_unasked: bool,
    /// The repositories whose query couldn't run, was refused in a
    /// repository, stopped short of one, or didn't answer in time, so what
    /// the other found stands but git's ignoring the files isn't confirmed.
    unanswered: Vec<CaptureRepository>,
}

impl CaptureGitState {
    fn kept_out(&self) -> bool {
        !self.lpm_unasked
            && self.unanswered.is_empty()
            && self.project_tracked.is_empty()
            && self.lpm_tracked.is_empty()
            && self.around_tracked.is_empty()
            && self.unignored.is_empty()
    }
}

/// The repository whose index a tracked capture file is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CaptureRepository {
    Project,
    Lpm,
    /// One around the project's repository.
    Around,
}

/// The capture files' names, `inspector.db` and the files beside it, under
/// any spelling a filesystem takes for them: the glob leaves the letters
/// another character can stand for to wildcards and allows a mark HFS+
/// ignores anywhere, as [`lpm_common::project_git::respelling_glob`] does,
/// and [`is_capture_name`] drops what else it matches.
const CAPTURES_PATHSPEC: &str = ":(glob,icase)*n*p*e*c*t*o*r*.*d*b*";

/// The project's query matches from the repository's top, as git matches
/// the directory it runs in by its spelling in the index, case and all; its
/// `.lpm` glob also takes the dots or spaces Win32 path lookup drops from a
/// name's end. On Windows it also takes the names with a `~`, which NTFS
/// can resolve as the short name of `.lpm` or of a capture file.
/// [`in_project_state`] keeps the project's own capture files.
const PROJECT_CAPTURES_QUERY: &[&str] = if cfg!(windows) {
    &[
        ":(top,glob,icase)**/*.*l*p*m*/*n*p*e*c*t*o*r*.*d*b*",
        ":(top,glob)**/*~*/*",
        ":(top,glob,icase)**/*.*l*p*m*/*~*",
    ]
} else {
    &[":(top,glob,icase)**/*.*l*p*m*/*n*p*e*c*t*o*r*.*d*b*"]
};

/// The query in `.lpm`, which on Windows also takes the names there with a
/// `~`, as NTFS can resolve one as the short name of a capture file.
const LPM_CAPTURES_QUERY: &[&str] = if cfg!(windows) {
    &[CAPTURES_PATHSPEC, ":(glob)*~*"]
} else {
    &[CAPTURES_PATHSPEC]
};

const CAPTURE_NAME: &str = "inspector.db";

/// Whether `name`, a path git listed, names a capture file under any case
/// and with any mark HFS+ ignores, whichever volume holds it.
fn is_capture_name(name: &str) -> bool {
    let file_name = name.rsplit('/').next().unwrap_or(name);
    lpm_common::project_git::fold_case(&lpm_common::names::fold_name(file_name))
        .starts_with(CAPTURE_NAME)
}

const CAPTURE_GIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Why git didn't say how it treats the capture files.
#[derive(Debug, PartialEq, Eq)]
enum CaptureGitFailure {
    /// Git ran and found no repository there or in any directory above.
    NoRepository,
    /// Git ran and stopped looking before it found one: at a filesystem
    /// boundary, or at a `.git` file that doesn't point at a repository,
    /// which no git command there gets past. A repository above can still
    /// hold the directory.
    Stopped,
    /// Git ran and refused, for a repository it won't use, such as one
    /// another user owns.
    Refused,
    /// Git couldn't be run, or didn't answer in time.
    Unavailable,
}

impl From<GitDiscoveryFailure> for CaptureGitFailure {
    fn from(failure: GitDiscoveryFailure) -> Self {
        match failure {
            GitDiscoveryFailure::NoRepository => Self::NoRepository,
            GitDiscoveryFailure::Stopped => Self::Stopped,
            GitDiscoveryFailure::Refused => Self::Refused,
        }
    }
}

/// A git query of the capture files: the directory it runs in, its
/// pathspec, whether it lists files neither tracked nor ignored too, and
/// whether it names them from their repository's top.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CaptureGitQuery {
    directory: PathBuf,
    pathspecs: &'static [&'static str],
    unignored: bool,
    full_name: bool,
}

/// How git treats the capture files in `project_dir`, matching their names
/// without regard to case, as a case-insensitive disk does. Two queries run
/// at once: the project's repository, for the capture files its index holds
/// whatever the case of their directory; and git in `.lpm`, for those
/// neither tracked nor ignored there, and for those a repository of `.lpm`'s
/// own tracks, such as a submodule, whose files the project's index doesn't
/// list. Git names the files in `.lpm` from their repository's top, so a
/// name without a directory is one a repository of `.lpm`'s own tracks.
/// What one query confirms stands when the other doesn't answer in time.
/// None when neither answers: neither is a repository, git can't be run, or
/// it doesn't answer in time.
async fn capture_git_state(project_dir: &Path) -> Option<CaptureGitState> {
    capture_git_state_by(project_dir, |query| {
        capture_git_output(capture_git_command(&query), CAPTURE_GIT_TIMEOUT)
    })
    .await
}

async fn capture_git_state_by<Ask, Answer>(project_dir: &Path, ask: Ask) -> Option<CaptureGitState>
where
    Ask: Fn(CaptureGitQuery) -> Answer,
    Answer: std::future::Future<Output = Result<CaptureGitFiles, CaptureGitFailure>>,
{
    let lpm_dir = project_dir.join(".lpm");
    let lpm_exists = lpm_dir.is_dir();
    let project = ask(CaptureGitQuery {
        directory: project_dir.to_path_buf(),
        pathspecs: PROJECT_CAPTURES_QUERY,
        unignored: false,
        full_name: false,
    });
    let inside = async {
        if lpm_exists {
            Some(
                ask(CaptureGitQuery {
                    directory: lpm_dir.clone(),
                    pathspecs: LPM_CAPTURES_QUERY,
                    unignored: true,
                    full_name: true,
                })
                .await,
            )
        } else {
            None
        }
    };
    // Each repository around the project's, by the `.git` above the one
    // that holds the project.
    let around_dirs: Vec<PathBuf> = project_dir
        .ancestors()
        .filter(|directory| marks_a_repository(&directory.join(".git")))
        .skip(1)
        .map(Path::to_path_buf)
        .collect();
    let around = futures::future::join_all(around_dirs.iter().map(|directory| {
        ask(CaptureGitQuery {
            directory: directory.clone(),
            pathspecs: PROJECT_CAPTURES_QUERY,
            unignored: false,
            full_name: false,
        })
    }));
    let (project, inside, around) = tokio::join!(project, inside, around);

    let mut state = CaptureGitState::default();
    // Whether git found a repository the project is in; only where git
    // didn't run, answer, or get past a filesystem boundary or a broken
    // `.git` file is that read from the `.git` entries.
    let in_repository = match &project {
        Ok(_) | Err(CaptureGitFailure::Refused) => true,
        Err(CaptureGitFailure::NoRepository) => false,
        Err(CaptureGitFailure::Stopped | CaptureGitFailure::Unavailable) => project_dir
            .ancestors()
            .any(|directory| marks_a_repository(&directory.join(".git"))),
    };
    let project_answered = match project {
        Ok(files) => {
            let mut directories = std::collections::HashMap::new();
            state.project_tracked = files
                .tracked
                .iter()
                .filter(|name| in_project_state(project_dir, project_dir, name, &mut directories))
                .cloned()
                .collect();
            true
        }
        // In a repository, a query that fails is no answer, git refusing
        // included, as for one another user owns, run as root.
        Err(_) if in_repository => {
            state.unanswered.push(CaptureRepository::Project);
            false
        }
        Err(_) => false,
    };
    // `.lpm` has a repository of its own where git refused to use one there,
    // and, where git couldn't be run there, where its `.git` entry says so.
    let own_repository = match &inside {
        Some(Err(CaptureGitFailure::Refused)) => true,
        Some(Err(CaptureGitFailure::Unavailable)) => marks_a_repository(&lpm_dir.join(".git")),
        _ => false,
    };
    let inside_answered = match inside {
        Some(Ok(files)) => {
            // Every name the query lists is in `.lpm`, whichever
            // repository's top it starts from.
            let (own, project_files): (Vec<String>, Vec<String>) = files
                .tracked
                .into_iter()
                .filter(|name| {
                    is_capture_name(name)
                        || (may_be_short_name(file_name(name))
                            && is_capture_on_disk(&lpm_dir.join(file_name(name))))
                })
                .partition(|name| !name.contains('/'));
            state.lpm_tracked = own;
            // Git in `.lpm` lists what the project's repository tracks
            // there, which the project's query has when it answers; when it
            // doesn't, they're what's known of them.
            if !project_answered {
                state.project_tracked_from_top = !project_files.is_empty();
                state.project_tracked = project_files;
            }
            state.unignored = files
                .unignored
                .iter()
                .filter(|name| is_capture_name(name))
                .map(|name| file_name(name).to_owned())
                .collect();
            true
        }
        // Git in `.lpm` stopped short of the project's repository, as at a
        // filesystem boundary, or found none there, so whether it ignores
        // the files there isn't known.
        Some(Err(CaptureGitFailure::NoRepository | CaptureGitFailure::Stopped)) => {
            state.unanswered.push(CaptureRepository::Lpm);
            false
        }
        Some(Err(CaptureGitFailure::Refused)) => {
            state.lpm_unasked = true;
            false
        }
        Some(Err(CaptureGitFailure::Unavailable)) => {
            state.unanswered.push(CaptureRepository::Lpm);
            false
        }
        None => false,
    };
    for (directory, answer) in around_dirs.iter().zip(around) {
        match answer {
            Ok(files) => {
                let mut directories = std::collections::HashMap::new();
                let tracked: Vec<String> = files
                    .tracked
                    .iter()
                    .filter(|name| in_project_state(directory, project_dir, name, &mut directories))
                    .cloned()
                    .collect();
                if !tracked.is_empty() {
                    state.around_tracked.push((directory.clone(), tracked));
                }
            }
            Err(CaptureGitFailure::NoRepository) => {}
            Err(_) => {
                if !state.unanswered.contains(&CaptureRepository::Around) {
                    state.unanswered.push(CaptureRepository::Around);
                }
            }
        }
    }
    (project_answered
        || inside_answered
        || in_repository
        || own_repository
        || !around_dirs.is_empty())
    .then_some(state)
}

/// Whether `name`, a file a query lists relative to `listed_from`, is a
/// capture file in `project_dir`'s own `.lpm`: named so, or by another
/// spelling of the directory, or on NTFS of the file, that is the same on
/// disk. `directories` keeps what each spelling of a directory was found to
/// be.
fn in_project_state<'name>(
    listed_from: &Path,
    project_dir: &Path,
    name: &'name str,
    directories: &mut std::collections::HashMap<&'name str, bool>,
) -> bool {
    let Some((directory, file)) = name.rsplit_once('/') else {
        return false;
    };
    let in_state = *directories.entry(directory).or_insert_with(|| {
        (directory == ".lpm" && listed_from == project_dir)
            || lpm_common::project_git::same_file(
                &listed_from.join(directory),
                &project_dir.join(".lpm"),
            )
    });
    in_state
        && (is_capture_name(file)
            || (may_be_short_name(file) && is_capture_on_disk(&listed_from.join(name))))
}

/// Whether `name` can be an NTFS short name, which holds a `~`.
fn may_be_short_name(name: &str) -> bool {
    cfg!(windows) && name.contains('~')
}

/// Whether `path` resolves to a capture file, under its own name.
fn is_capture_on_disk(path: &Path) -> bool {
    std::fs::canonicalize(path).is_ok_and(|resolved| {
        resolved
            .file_name()
            .is_some_and(|name| is_capture_name(&name.to_string_lossy()))
    })
}

/// The part of a name git lists after its last directory.
fn file_name(name: &str) -> &str {
    name.rsplit_once('/').map_or(name, |(_, file)| file)
}

fn capture_git_command(query: &CaptureGitQuery) -> tokio::process::Command {
    let mut args = vec!["ls-files", "-z", "-t", "--cached"];
    if query.unignored {
        args.extend(["--others", "--exclude-standard"]);
    }
    if query.full_name {
        args.push("--full-name");
    }
    args.push("--");
    args.extend(query.pathspecs);
    tokio::process::Command::from(hardened_git_command(&query.directory, &args))
}

/// Runs a capture query's git command, giving up after `timeout` and
/// killing it, so a slow repository delays the tunnel's start by that much
/// at most.
async fn capture_git_output(
    mut command: tokio::process::Command,
    timeout: std::time::Duration,
) -> Result<CaptureGitFiles, CaptureGitFailure> {
    command
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let output = tokio::time::timeout(timeout, command.output())
        .await
        .map_err(|_| CaptureGitFailure::Unavailable)?
        .map_err(|_| CaptureGitFailure::Unavailable)?;
    if !output.status.success() {
        return Err(git_discovery_failure(&output.stderr).into());
    }
    Ok(parse_capture_git_files(&output.stdout))
}

fn parse_capture_git_files(stdout: &[u8]) -> CaptureGitFiles {
    let mut files = CaptureGitFiles::default();
    for record in stdout.split(|byte| *byte == 0) {
        // `-t` tags each name: `?` for one git neither tracks nor ignores,
        // a letter for one it tracks.
        let (Some(&tag), Some(name)) = (record.first(), record.get(2..)) else {
            continue;
        };
        let name = String::from_utf8_lossy(name).into_owned();
        if !is_capture_name(&name) && !may_be_short_name(&name) {
            continue;
        }
        // A conflicted file is listed once for each stage, one after another.
        let list = if tag == b'?' {
            &mut files.unignored
        } else {
            &mut files.tracked
        };
        if list.last() != Some(&name) {
            list.push(name);
        }
    }
    files
}

const LISTED_FILES: usize = 5;

/// Whether a name holds only characters no shell treats specially and no
/// terminal reads as anything but text, so it can go into the warning and
/// its command as it is.
fn is_plain(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '/' | '_' | '-'))
}

/// At most `LISTED_FILES` plain names, quoted; other names are only
/// counted, so text from the repository can't read as part of the warning.
fn listed(names: &[String]) -> String {
    let shown: Vec<String> = names
        .iter()
        .filter(|name| is_plain(name))
        .take(LISTED_FILES)
        .map(|name| format!("'{name}'"))
        .collect();
    let rest = names.len() - shown.len();
    match (shown.is_empty(), rest) {
        (true, 1) => "1 capture file".to_string(),
        (true, count) => format!("{count} capture files"),
        (false, 0) => shown.join(", "),
        (false, count) => format!("{} and {count} more", shown.join(", ")),
    }
}

/// Where the names a capture query lists start: the directory it ran in, or
/// the top of its repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NamedFrom {
    Here,
    Top,
}

/// The command, run in the project directory, that stops the repository
/// whose `git … rm --cached` is `prefix` tracking `tracked` and nothing else:
/// their names when there are no more than the warning lists and each reads
/// alike in every shell, and otherwise patterns matching the capture names
/// in each directory they're in, with the names no pattern matches, NTFS
/// short names of capture files and names with a mark HFS+ ignores, named
/// too, quoted as the patterns are.
fn untrack_command(tracked: &[String], prefix: &str, from: NamedFrom) -> String {
    let top = if from == NamedFrom::Top { "top," } else { "" };
    let (options, words): (&str, Vec<String>) = if tracked.len() <= LISTED_FILES
        && tracked
            .iter()
            .all(|name| reads_alike_in_double_quotes(name))
    {
        let words = tracked
            .iter()
            .map(|name| {
                if from == NamedFrom::Here && is_plain(name) {
                    name.clone()
                } else {
                    format!(":({top}literal){name}")
                }
            })
            .collect();
        ("", words)
    } else {
        let mut directories: Vec<&str> = tracked
            .iter()
            .map(|name| name.rsplit_once('/').map_or("", |(directory, _)| directory))
            .collect();
        directories.sort_unstable();
        directories.dedup();
        let words = directories
            .into_iter()
            .flat_map(capture_patterns)
            .map(|pattern| format!(":({top}glob){pattern}"))
            .chain(
                tracked
                    .iter()
                    .filter(|name| {
                        let file = file_name(name);
                        ((!is_capture_name(name) && file.contains('~'))
                            || file.chars().any(lpm_common::names::is_ignored_in_names))
                            && !name.chars().any(char::is_control)
                    })
                    .map(|name| format!(":({top}literal){name}")),
            )
            .collect();
        // `git rm` fails on a pattern that matches nothing.
        (" --ignore-unmatch", words)
    };
    let mut command = format!("{prefix}{options} --");
    for word in &words {
        command.push(' ');
        if is_plain(word) {
            command.push_str(word);
        } else if reads_alike_in_double_quotes(word) {
            command.push('"');
            command.push_str(word);
            command.push('"');
        } else {
            command.push_str(&lpm_common::project_git::shell_word(word));
        }
    }
    command
}

/// Whether `word` reads the same in double quotes to sh, PowerShell and
/// cmd: it holds nothing any of them expands, escapes or ends the quotes
/// at there, PowerShell's typographic double quotes included, and no
/// control character.
fn reads_alike_in_double_quotes(word: &str) -> bool {
    !word.is_empty()
        && !word.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '"' | '$' | '`' | '\\' | '%' | '!' | '\u{201C}' | '\u{201D}' | '\u{201E}'
                )
        })
}

/// Glob patterns that match, in `directory`, the names [`is_capture_name`]
/// takes and no others: `inspector.db` with each letter in either ASCII
/// case or as a character that folds to it, and anything after.
fn capture_patterns(directory: &str) -> Vec<String> {
    let mut patterns = vec![if directory.is_empty() {
        String::new()
    } else {
        format!("{}/", glob_escaped(directory))
    }];
    for character in CAPTURE_NAME.chars() {
        let choices: Vec<String> = if character.is_ascii_alphabetic() {
            std::iter::once(format!(
                "[{}{}]",
                character.to_ascii_lowercase(),
                character.to_ascii_uppercase()
            ))
            .chain(
                lpm_common::project_git::non_ascii_folds(character)
                    .iter()
                    .map(char::to_string),
            )
            .collect()
        } else {
            vec![glob_escaped(character.encode_utf8(&mut [0; 4]))]
        };
        patterns = patterns
            .iter()
            .flat_map(|pattern| {
                choices
                    .iter()
                    .map(move |choice| format!("{pattern}{choice}"))
            })
            .collect();
    }
    for pattern in &mut patterns {
        pattern.push('*');
    }
    patterns
}

/// `text` with the characters a git glob reads as special escaped.
fn glob_escaped(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        if matches!(character, '*' | '?' | '[' | '\\') {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

fn untrack_prefix(repository: CaptureRepository) -> &'static str {
    match repository {
        CaptureRepository::Project | CaptureRepository::Around => "git rm --cached",
        CaptureRepository::Lpm => "git -C .lpm rm --cached",
    }
}

/// Resolves on Ctrl+C or, on Unix, SIGTERM.
async fn wait_for_stop_signal() {
    let _interrupt = lpm_common::termination::HandledSignals::enter(&[
        lpm_common::termination::Signal::Interrupt,
    ]);
    let interrupted = lpm_common::termination::interrupt_listener();
    #[cfg(unix)]
    {
        let terminate_handled = lpm_common::termination::HandledSignals::enter(&[
            lpm_common::termination::Signal::Terminate,
        ]);
        let terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate());
        match terminate {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = interrupted => {}
                    _ = terminate.recv() => {}
                }
            }
            Err(_) => {
                // Nothing listens for SIGTERM, so it keeps its default action.
                drop(terminate_handled);
                let _ = interrupted.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = interrupted.await;
    }
}

fn compose_tunnel_control_and_connect(
    control_result: Result<(), LpmError>,
    connect_result: Result<(), LpmError>,
) -> Result<(), LpmError> {
    match (control_result, connect_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(control_error), Err(connect_error)) => Err(LpmError::Tunnel(format!(
            "{control_error}; tunnel shutdown also failed: {connect_error}"
        ))),
    }
}

pub fn tunnel_auth_header_summary(auth: &str, reveal: bool) -> String {
    if reveal {
        format!("X-Tunnel-Auth: {auth}")
    } else {
        "X-Tunnel-Auth: <hidden in non-interactive output>".to_string()
    }
}

/// Claim a tunnel domain (e.g., acme-api.lpm.llc).
async fn run_claim(
    client: &RegistryClient,
    domain: Option<&str>,
    org: Option<&str>,
    json_output: bool,
) -> Result<(), LpmError> {
    let domain = domain.ok_or_else(|| {
		LpmError::Tunnel(
			"missing domain. Usage: lpm tunnel claim <domain>\n  Example: lpm tunnel claim acme-api.lpm.llc".into(),
		)
	})?;

    // Validate: must be a valid full tunnel domain
    if !is_valid_tunnel_domain(domain) {
        if !domain.contains('.') {
            return Err(LpmError::Tunnel(format!(
                "'{domain}' is not a full domain. Use: {domain}.lpm.fyi or {domain}.lpm.llc\n  Run `lpm tunnel domains` to see available base domains"
            )));
        }
        return Err(LpmError::Tunnel(format!(
            "'{domain}' is not a valid tunnel domain.\n  Subdomain must be 3-63 lowercase alphanumeric chars or hyphens, no leading/trailing hyphen.\n  Example: my-app.lpm.llc"
        )));
    }

    let result = client.tunnel_claim(domain, org).await?;

    if json_output {
        println!("{result}");
    } else {
        let url = result["url"].as_str().unwrap_or("");
        install_ui::done_line(lpm_cli_ui::install_ui::terminal_line!(
            "claimed {}",
            install_ui::url(url)
        ));
        if let Some(org_name) = org {
            tunnel_detail("org", org_name);
        }
    }

    Ok(())
}

/// Release a claimed tunnel domain.
async fn run_unclaim(
    client: &RegistryClient,
    domain: Option<&str>,
    org: Option<&str>,
    json_output: bool,
) -> Result<(), LpmError> {
    let domain = domain.ok_or_else(|| {
        LpmError::Tunnel("missing domain. Usage: lpm tunnel unclaim <domain>".into())
    })?;

    client.tunnel_unclaim(domain, org).await?;

    if json_output {
        println!(
            "{}",
            serde_json::json!({ "success": true, "released": true, "domain": domain })
        );
    } else {
        install_ui::done_line(lpm_cli_ui::install_ui::terminal_line!(
            "released {}",
            install_ui::yellow(domain)
        ));
    }

    Ok(())
}

/// List claimed tunnel domains.
async fn run_list(
    client: &RegistryClient,
    org: Option<&str>,
    json_output: bool,
) -> Result<(), LpmError> {
    let result = client.tunnel_list(org).await?;

    if json_output {
        println!("{result}");
        return Ok(());
    }

    let domains = result["domains"].as_array();
    let limit = result["limit"].as_u64().unwrap_or(0);
    let used = result["used"].as_u64().unwrap_or(0);

    let heading = org.map_or_else(
        || "Tunnel Domains".to_string(),
        |org_name| format!("Tunnel Domains · {}", install_ui::cyan(org_name)),
    );
    install_ui::phase_untrusted(&heading);

    tunnel_detail("used", format!("{used} of {limit}"));

    match domains {
        Some(doms) if !doms.is_empty() => {
            for d in doms {
                let _domain = d["domain"].as_str().unwrap_or("?");
                let url = d["url"].as_str().unwrap_or("?");
                let base = d["baseDomain"].as_str().unwrap_or("?");
                install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
                    "    {} {}",
                    install_ui::url(url),
                    install_ui::dim(&format!("({base})"))
                ));
            }
        }
        _ => {
            install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
                "    {}",
                install_ui::dim("No domains claimed")
            ));
            install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
                "    {} {}",
                install_ui::dim("Claim one with:"),
                install_ui::yellow("lpm tunnel claim <name>.lpm.llc")
            ));
        }
    }

    Ok(())
}

/// List available base domains.
async fn run_domains(client: &RegistryClient, json_output: bool) -> Result<(), LpmError> {
    let result = client.tunnel_available_domains().await?;

    if json_output {
        println!("{result}");
        return Ok(());
    }

    install_ui::phase("Available tunnel domains");

    if let Some(domains) = result["domains"].as_array() {
        for d in domains {
            let domain = d["domain"].as_str().unwrap_or("?");
            install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
                "    {}",
                install_ui::yellow(domain)
            ));
        }
    }

    Ok(())
}

// ── Inspector UI (standalone, no tunnel) ────────────────────────────

/// Launch the browser inspector UI on historical data (read-only, no tunnel).
///
/// Usage: `lpm tunnel inspect --ui`
///
/// `inspect_port = None` auto-picks a free ephemeral port (default, race-free
/// against any other local service); `Some(n)` binds that exact port and
/// fails loudly on `AddrInUse`.
async fn run_inspect_ui(project_dir: &Path, inspect_port: Option<u16>) -> Result<(), LpmError> {
    let project_dir_owned = project_dir.to_path_buf();
    let state =
        tokio::task::spawn_blocking(move || project_inspector_state(&project_dir_owned, true))
            .await
            .map_err(|error| {
                LpmError::Tunnel(format!("failed to initialize inspector: {error}"))
            })??;
    let handle = lpm_inspect::start(state, inspect_port.unwrap_or(0)).await?;
    if let Err(error) = lpm_common::browser::open(&handle.url) {
        install_ui::warn_untrusted(&format!("failed to open inspector in browser: {error}"));
    }

    install_ui::done_line(lpm_cli_ui::install_ui::terminal_line!(
        "Inspector: {}",
        install_ui::url(&handle.url)
    ));
    install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
        "  {}",
        install_ui::dim("Press Ctrl+C to stop")
    ));

    // Block until Ctrl+C
    let handled = lpm_common::termination::HandledSignals::enter(&[
        lpm_common::termination::Signal::Interrupt,
    ]);
    lpm_common::termination::interrupt_listener()
        .await
        .map_err(|e| LpmError::Tunnel(format!("signal error: {e}")))?;
    drop(handled);

    handle.shutdown().await
}

fn project_inspector_state(
    project_dir: &Path,
    show_human_warning: bool,
) -> Result<lpm_inspect::state::InspectorState, LpmError> {
    let db = open_inspector_db_for_review(project_dir, show_human_warning)?;
    let sessions = lpm_runner::dev_session::discover_active_sessions()?;
    let local_target = observer_replay_target(&sessions);
    let state = lpm_inspect::state::InspectorState::with_db_observer_for_target(local_target, db);
    match lpm_runner::script::load_project_mask_patterns(project_dir, None, None, true) {
        lpm_runner::script::ProjectMaskingState::Unprotected
        | lpm_runner::script::ProjectMaskingState::Protected(None) => {}
        lpm_runner::script::ProjectMaskingState::Protected(Some(patterns)) => {
            state.set_mask_patterns(Some(patterns));
        }
        lpm_runner::script::ProjectMaskingState::FailClosed { reason, .. } => {
            tracing::warn!(
                "could not load secret-masking patterns for inspector observer ({reason}); failing closed"
            );
            state.set_fail_closed_masking();
        }
    }
    Ok(state)
}

fn observer_replay_target(
    discovered: &lpm_runner::dev_session::ActiveSessions,
) -> lpm_common::LocalTarget {
    match discovered.sessions.as_slice() {
        [session] if discovered.complete => session.target.clone(),
        _ => lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, 0),
    }
}

// ── Webhook inspect command ─────────────────────────────────────────

async fn load_review_masking_state(project_dir: &Path) -> lpm_runner::script::ProjectMaskingState {
    let dir = project_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        lpm_runner::script::load_project_mask_patterns(&dir, None, None, true)
    })
    .await
    .unwrap_or_else(
        |error| lpm_runner::script::ProjectMaskingState::FailClosed {
            kind: lpm_runner::script::ProjectMaskingFailClosedKind::VaultUnavailableOrDamaged,
            reason: error.to_string(),
        },
    )
}

fn mask_webhook_log_entries(
    entries: &mut [lpm_tunnel::webhook_log::WebhookLogEntry],
    masking: &lpm_runner::script::ProjectMaskingState,
) {
    if entries.is_empty() {
        return;
    }
    match masking {
        lpm_runner::script::ProjectMaskingState::FailClosed { reason, .. } => {
            tracing::warn!(
                "could not load secret-masking patterns for tunnel capture review ({reason}); failing closed"
            );
            for entry in entries {
                entry.path = lpm_inspect::mask::FAIL_CLOSED_CAPTURE_PLACEHOLDER.to_owned();
                entry.summary = lpm_inspect::mask::FAIL_CLOSED_CAPTURE_PLACEHOLDER.to_owned();
            }
        }
        lpm_runner::script::ProjectMaskingState::Unprotected
        | lpm_runner::script::ProjectMaskingState::Protected(None) => {
            if !lpm_common::secret_mask::has_active_patterns() {
                return;
            }
            let sets = lpm_common::secret_mask::collect_effective_pattern_sets(None);
            for entry in entries {
                if let std::borrow::Cow::Owned(masked) =
                    lpm_common::secret_mask::apply_pattern_sets_str(&sets, &entry.path)
                {
                    entry.path = masked;
                }
                if let std::borrow::Cow::Owned(masked) =
                    lpm_common::secret_mask::apply_pattern_sets_str(&sets, &entry.summary)
                {
                    entry.summary = masked;
                }
            }
        }
        lpm_runner::script::ProjectMaskingState::Protected(Some(patterns)) => {
            let sets = lpm_common::secret_mask::collect_effective_pattern_sets(Some(patterns));
            for entry in entries {
                if let std::borrow::Cow::Owned(masked) =
                    lpm_common::secret_mask::apply_pattern_sets_str(&sets, &entry.path)
                {
                    entry.path = masked;
                }
                if let std::borrow::Cow::Owned(masked) =
                    lpm_common::secret_mask::apply_pattern_sets_str(&sets, &entry.summary)
                {
                    entry.summary = masked;
                }
            }
        }
    }
}

async fn mask_captured_webhook_for_review(
    webhook: lpm_tunnel::webhook::CapturedWebhook,
    masking: &lpm_runner::script::ProjectMaskingState,
) -> lpm_tunnel::webhook::CapturedWebhook {
    match masking {
        lpm_runner::script::ProjectMaskingState::FailClosed { reason, .. } => {
            tracing::warn!(
                "could not load secret-masking patterns for tunnel capture detail ({reason}); failing closed"
            );
            lpm_inspect::mask::redact_webhook_fail_closed(&webhook)
        }
        lpm_runner::script::ProjectMaskingState::Unprotected
        | lpm_runner::script::ProjectMaskingState::Protected(None) => {
            if !lpm_common::secret_mask::has_active_patterns() {
                return webhook;
            }
            if lpm_inspect::mask::webhook_needs_decompression(&webhook) {
                let shared = Arc::new(webhook);
                let for_blocking = Arc::clone(&shared);
                match tokio::task::spawn_blocking(move || {
                    lpm_inspect::mask::mask_captured_webhook(&for_blocking, None)
                })
                .await
                {
                    Ok(Some(masked)) => masked,
                    Ok(None) => Arc::try_unwrap(shared).unwrap_or_else(|arc| (*arc).clone()),
                    Err(_) => lpm_inspect::mask::redact_webhook_fail_closed(&shared),
                }
            } else {
                lpm_inspect::mask::mask_captured_webhook(&webhook, None).unwrap_or(webhook)
            }
        }
        lpm_runner::script::ProjectMaskingState::Protected(Some(patterns)) => {
            if lpm_inspect::mask::webhook_needs_decompression(&webhook) {
                let shared = Arc::new(webhook);
                let for_blocking = Arc::clone(&shared);
                let patterns_owned = Arc::clone(patterns);
                match tokio::task::spawn_blocking(move || {
                    lpm_inspect::mask::mask_captured_webhook(&for_blocking, Some(&patterns_owned))
                })
                .await
                {
                    Ok(Some(masked)) => masked,
                    Ok(None) => Arc::try_unwrap(shared).unwrap_or_else(|arc| (*arc).clone()),
                    Err(_) => lpm_inspect::mask::redact_webhook_fail_closed(&shared),
                }
            } else {
                lpm_inspect::mask::mask_captured_webhook(&webhook, Some(patterns))
                    .unwrap_or(webhook)
            }
        }
    }
}

/// Show captured webhooks. Supports listing and detail views.
///
/// Flags:
///   --last N / -n N    — show last N webhooks (default: 20)
///   --detail N / -d N  — show full detail for webhook #N
///   --filter <provider> — filter by provider (stripe, github, clerk, etc.)
///   --status <code>    — filter by status class (2xx, 4xx, 5xx, or exact code)
async fn run_inspect(
    project_dir: &Path,
    args: &[String],
    json_output: bool,
) -> Result<(), LpmError> {
    let db = open_inspector_db_for_review(project_dir, !json_output)?;
    let masking = load_review_masking_state(project_dir).await;

    let last = parse_flag_usize(args, "--last", "-n").unwrap_or(20);
    let filter_provider = parse_flag_str(args, "--filter");
    let filter_status = parse_flag_str(args, "--status");
    let detail_index = parse_flag_usize(args, "--detail", "-d");
    let filter = build_filter(filter_provider.as_deref(), filter_status.as_deref());

    if let Some(idx) = detail_index {
        if idx == 0 {
            if json_output {
                return Err(LpmError::Tunnel(
                    "--detail uses 1-based indexing; use --detail 1".to_string(),
                ));
            }
            install_ui::warn("--detail uses 1-based indexing. Use --detail 1 for the first entry.");
            return Ok(());
        }
        let entries = read_capture_entries(&db, idx, filter.as_ref()).await?;
        if let Some(entry) = entries.get(idx.saturating_sub(1)) {
            if let Some(full) = db
                .get_webhook(&entry.id)
                .await
                .map_err(inspector_query_error)?
            {
                let full = mask_captured_webhook_for_review(full, &masking).await;
                if json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&full)
                            .map_err(|error| LpmError::Tunnel(error.to_string()))?
                    );
                    return Ok(());
                }
                print_webhook_detail(&full, idx);
            } else {
                return Err(LpmError::Tunnel(
                    "captured request body data was not found in .lpm/inspector.db".to_string(),
                ));
            }
        } else {
            return Err(LpmError::Tunnel(format!("Webhook #{idx} not found")));
        }
        return Ok(());
    }

    let mut entries = read_capture_entries(&db, last, filter.as_ref()).await?;
    mask_webhook_log_entries(&mut entries, &masking);

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&entries)
                .map_err(|error| LpmError::Tunnel(error.to_string()))?
        );
        return Ok(());
    }

    if entries.is_empty() {
        install_ui::phase("No webhooks captured yet. Start a tunnel with: lpm dev --tunnel");
        return Ok(());
    }

    install_ui::phase_untrusted(&format!("Last {} webhooks", entries.len()));
    for (i, entry) in entries.iter().enumerate() {
        install_ui::detail_line(format_tunnel_log_entry(Some(i + 1), entry, false));
        if !entry.summary.is_empty() {
            install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
                "        {}",
                install_ui::dim(&entry.summary)
            ));
        }
    }
    install_ui::detail("");
    install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
        "  {} {}",
        install_ui::status_ok(&entries.len().to_string()),
        install_ui::dim("webhooks. Use --detail N for full request/response.")
    ));

    Ok(())
}

// ── Webhook replay command ──────────────────────────────────────────

/// Replay a previously captured webhook against the local dev server.
///
/// Usage:
///   lpm tunnel replay 3          — replay webhook #3
///   lpm tunnel replay --last     — replay most recent webhook
///   lpm tunnel replay 3 --port 4000  — replay to a specific port
async fn run_replay(
    project_dir: &Path,
    args: &[String],
    default_port: Option<u16>,
    json_output: bool,
) -> Result<(), LpmError> {
    let db = open_inspector_db_for_review(project_dir, !json_output)?;
    let local_target = match parse_flag_u16(args, "--port", "-p")? {
        Some(port) => lpm_common::LocalTarget::loopback_port(lpm_common::LocalScheme::Http, port),
        None => resolve_local_target(default_port)?,
    };

    let is_last = args.contains(&"--last".to_string());
    let number = args
        .iter()
        .find(|a| a.parse::<usize>().is_ok())
        .and_then(|a| a.parse::<usize>().ok());

    if !is_last && number.is_none() {
        if json_output {
            return Err(LpmError::Tunnel(
                "specify a webhook number or use --last".to_string(),
            ));
        }
        install_ui::warn("Specify a webhook number or use --last");
        install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
            "  {} {}",
            install_ui::dim("Usage:"),
            install_ui::yellow("lpm tunnel replay 3")
        ));
        install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
            "         {}",
            install_ui::yellow("lpm tunnel replay --last")
        ));
        return Ok(());
    }

    // Only read as many entries as needed (1 for --last, n for index)
    let read_count = if is_last {
        1
    } else {
        number.unwrap_or_default()
    };
    let entries = read_capture_entries(&db, read_count, None).await?;

    let target_entry = if is_last {
        entries.first()
    } else {
        number.and_then(|n| entries.get(n.saturating_sub(1)))
    };

    let mut entry = target_entry
        .cloned()
        .ok_or_else(|| LpmError::Tunnel("Webhook not found".into()))?;
    let webhook = db
        .get_webhook(&entry.id)
        .await
        .map_err(inspector_query_error)?
        .ok_or_else(|| LpmError::Tunnel("Webhook body data not found".into()))?;

    let idx = number.unwrap_or(1);
    if !json_output {
        let masking = load_review_masking_state(project_dir).await;
        mask_webhook_log_entries(std::slice::from_mut(&mut entry), &masking);
        install_ui::phase_line(lpm_cli_ui::install_ui::terminal_line!(
            "Replaying #{}",
            install_ui::yellow(&idx.to_string())
        ));
        install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
            "  {} {} — {}",
            style_http_method_fragment(&webhook.method),
            install_ui::cyan(&entry.path),
            lpm_common::sanitize_for_terminal(&entry.summary)
        ));
    }

    let replay_client = lpm_http::client_builder()
        .timeout(std::time::Duration::from_secs(30))
        .no_proxy()
        .build()
        .map_err(|e| LpmError::Tunnel(format!("failed to create HTTP client: {e}")))?;
    let result =
        lpm_tunnel::webhook_replay::replay_webhook(&replay_client, &webhook, &local_target).await?;

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "success": true,
                "id": webhook.id,
                "status": result.status,
                "original_status": webhook.response_status,
                "duration_ms": result.duration_ms,
            }))
            .map_err(|error| LpmError::Tunnel(error.to_string()))?
        );
        return Ok(());
    }

    let status = style_http_status_fragment(result.status);
    let ok_suffix = if result.status < 300 { " OK" } else { "" };
    install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
        "  {} {}{} {}",
        install_ui::dim("->"),
        status,
        ok_suffix,
        install_ui::dim(&format!("({}ms)", result.duration_ms))
    ));

    // Compare with original response to give actionable feedback
    if result.status < 400 && webhook.response_status >= 400 {
        install_ui::done_untrusted(&format!(
            "Fixed! Was {}, now {}.",
            webhook.response_status, result.status
        ));
    } else if result.status >= 400 && webhook.response_status >= 400 {
        install_ui::failed("Still failing.");
    }

    Ok(())
}

// ── Webhook log command ─────────────────────────────────────────────

/// Browse and manage the persistent webhook event log.
///
/// Flags:
///   --last N / -n N    — show last N entries (default: 50)
///   --filter <provider> — filter by provider
///   --status <code>    — filter by status class
///   --clear            — delete all webhook logs
async fn run_log(project_dir: &Path, args: &[String], json_output: bool) -> Result<(), LpmError> {
    let db = open_inspector_db_for_review(project_dir, !json_output)?;

    if args.contains(&"--clear".to_string()) {
        clear_captures(&db).await?;
        if json_output {
            println!(
                "{}",
                serde_json::json!({
                    "success": true,
                    "cleared": true,
                    "store": ".lpm/inspector.db"
                })
            );
        } else {
            install_ui::done("Tunnel capture history cleared");
        }
        return Ok(());
    }

    let last = parse_flag_usize(args, "--last", "-n").unwrap_or(50);
    let filter_provider = parse_flag_str(args, "--filter");
    let filter_status = parse_flag_str(args, "--status");
    let filter = build_filter(filter_provider.as_deref(), filter_status.as_deref());

    let masking = load_review_masking_state(project_dir).await;
    let mut entries = read_capture_entries(&db, last, filter.as_ref()).await?;
    mask_webhook_log_entries(&mut entries, &masking);

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&entries)
                .map_err(|error| LpmError::Tunnel(error.to_string()))?
        );
        return Ok(());
    }

    if entries.is_empty() {
        install_ui::phase("No webhook events logged.");
        return Ok(());
    }

    install_ui::phase_untrusted(&format!("{} webhooks", entries.len()));
    for entry in &entries {
        install_ui::detail_line(format_tunnel_log_entry(None, entry, true));
    }

    Ok(())
}

// ── Helper functions ────────────────────────────────────────────────

/// Opens the project's capture database to record captures.
pub fn open_inspector_db(project_dir: &Path) -> Result<lpm_inspect::db::InspectorDb, LpmError> {
    lpm_inspect::db::InspectorDb::open(project_dir)
        .map(track_session_owners)
        .map_err(inspector_open_error)
}

/// Records this process as the owner of the sessions `db` starts, so a run
/// that finds it gone can end them, when the system can identify it.
fn track_session_owners(db: lpm_inspect::db::InspectorDb) -> lpm_inspect::db::InspectorDb {
    let pid = std::process::id();
    match lpm_runner::ports::process_identity_for_pid(pid) {
        Some(identity) => db.with_session_ownership(lpm_inspect::db::SessionOwnership::new(
            pid,
            identity.as_str().to_owned(),
            recorded_owner_state,
        )),
        None => db,
    }
}

fn recorded_owner_state(pid: u32, identity: &str) -> lpm_inspect::db::OwnerState {
    use lpm_inspect::db::OwnerState;

    if !lpm_runner::ports::process_is_running(pid) {
        return OwnerState::Gone;
    }
    match lpm_runner::ports::process_identity_for_pid(pid) {
        Some(current) if current.as_str() == identity => OwnerState::Running,
        Some(_) => OwnerState::Gone,
        None => OwnerState::Unknown,
    }
}

/// Opens the project's capture database to read and manage the captures it
/// holds, warning when other users could open it.
fn open_inspector_db_for_review(
    project_dir: &Path,
    show_human_warning: bool,
) -> Result<lpm_inspect::db::InspectorDb, LpmError> {
    let db =
        lpm_inspect::db::InspectorDb::open_for_review(project_dir).map_err(inspector_open_error)?;
    if let Some(warning) = review_warning(db.open_to_others(), db.ownership_ignored()) {
        capture_warning(warning, show_human_warning);
    }
    Ok(track_session_owners(db))
}

/// What a review tells of a capture database other users could open, and
/// whether a capture writer's run can change it.
fn review_warning(open_to_others: bool, ownership_ignored: bool) -> Option<&'static str> {
    if !open_to_others {
        None
    } else if ownership_ignored {
        Some(CAPTURES_ON_A_SHARED_VOLUME)
    } else {
        Some(CAPTURES_OPEN_TO_OTHERS)
    }
}

const CAPTURES_OPEN_TO_OTHERS: &str = ".lpm/inspector.db is open to other users, so they may \
     read its captures; an `lpm tunnel` or `lpm dev --tunnel` run in this project makes it \
     owner-only where file modes keep other users out";

const CAPTURES_ON_A_SHARED_VOLUME: &str = ".lpm/inspector.db is open to other users, so they \
     may read its captures: its volume ignores ownership, so every user owns its files whatever \
     their mode; keep the project on a volume that keeps ownership";

/// The capture database's open failures are local, so they're reported as
/// such, not as a tunnel's; each says what to do.
fn inspector_open_error(error: lpm_inspect::db::OpenError) -> LpmError {
    LpmError::Io(std::io::Error::new(
        error.kind(),
        format!("failed to open this project's .lpm/inspector.db: {error}"),
    ))
}

/// A failure writing `.lpm/inspector.db`, which is the disk's, not the
/// tunnel connection's.
pub fn inspector_write_error(what: &str, error: impl Display) -> LpmError {
    LpmError::Io(std::io::Error::other(format!("failed to {what}: {error}")))
}

fn inspector_query_error(error: impl Display) -> LpmError {
    LpmError::Io(std::io::Error::other(format!(
        "failed to read .lpm/inspector.db: {error}"
    )))
}

async fn clear_captures(db: &lpm_inspect::db::InspectorDb) -> Result<(), LpmError> {
    db.clear_history()
        .await
        .map_err(|error| inspector_write_error("clear .lpm/inspector.db", error))
}

/// Ends the inspector session and commits the captures still queued: the
/// session end's result, then the commit's.
pub fn finish_capture_session<'fut>(
    state: &'fut lpm_inspect::state::InspectorState,
) -> lpm_common::BoxFuture<'fut, (Result<(), LpmError>, Result<(), LpmError>)> {
    Box::pin(async move {
        let ended = state
            .end_session()
            .await
            .map_err(|error| inspector_write_error("persist inspector session end", error));
        let committed = state
            .flush()
            .await
            .map_err(|error| inspector_write_error("commit captures to .lpm/inspector.db", error));
        (ended, committed)
    })
}

async fn read_capture_entries(
    db: &lpm_inspect::db::InspectorDb,
    count: usize,
    filter: Option<&lpm_tunnel::webhook_log::WebhookFilter>,
) -> Result<Vec<lpm_tunnel::webhook_log::WebhookLogEntry>, LpmError> {
    use lpm_inspect::db::StatusQuery;
    use lpm_tunnel::webhook_log::StatusFilter;

    let provider = filter.and_then(|value| value.provider.as_deref());
    let status = filter
        .and_then(|value| value.status.as_ref())
        .map(|value| match value {
            StatusFilter::Exact(code) => StatusQuery::Exact(*code),
            StatusFilter::Class(class) => StatusQuery::Class(*class),
            StatusFilter::Range(_, _) => StatusQuery::Error,
        });
    let requests = db
        .search("", provider, status, None, count)
        .await
        .map_err(inspector_query_error)?;

    Ok(requests
        .into_iter()
        .map(|request| lpm_tunnel::webhook_log::WebhookLogEntry {
            id: request.id,
            ts: request.timestamp,
            method: request.method,
            path: request.path,
            status: request.status,
            ms: request.duration_ms,
            provider: request.provider,
            summary: request.summary,
            req_size: request.req_size,
            res_size: request.res_size,
        })
        .collect())
}

fn tunnel_detail(label: &'static str, value: impl Display) {
    install_ui::detail_line(format_tunnel_detail(label, value));
}

pub fn tunnel_limit_summary(limits: Option<&lpm_tunnel::TunnelLimitMetadata>) -> Option<String> {
    let limits = limits?;
    let mut parts = Vec::with_capacity(5);

    if let Some(max_concurrent) = limits.max_concurrent {
        parts.push(format!(
            "{} {}",
            lpm_common::format_count(max_concurrent),
            plural(max_concurrent, "tunnel")
        ));
    }

    if let Some(rate) = limits.request_rate_limit_per_minute {
        if rate == 0 {
            parts.push("requests unlimited".to_string());
        } else {
            parts.push(format!("{}/min", lpm_common::format_count(rate)));
        }
    }

    if let Some(max_body_bytes) = limits.max_request_body_bytes {
        parts.push(format!("{} body", format_bytes(max_body_bytes)));
    }

    if let Some(max_custom_domains) = limits.max_custom_domains {
        parts.push(format!(
            "{} custom {}",
            lpm_common::format_count(max_custom_domains),
            plural(max_custom_domains, "domain")
        ));
    }

    if let Some(per_ip_rate) = limits.per_ip_rate_limit_per_minute {
        if per_ip_rate == 0 {
            parts.push("per-IP unlimited".to_string());
        } else {
            parts.push(format!("{}/min/IP", lpm_common::format_count(per_ip_rate)));
        }
    }

    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" · "))
    }
}

/// The account's request usage on one line, as usage notices state it.
pub fn tunnel_usage_summary(usage: Option<&lpm_tunnel::TunnelUsageMetadata>) -> Option<String> {
    let usage = TunnelUsageParts::of(usage?)?;
    Some(format!("{} · {}", usage.count, usage.allowance))
}

/// The account's request usage with a meter, as `Tunnel ready` shows it.
fn tunnel_usage_detail(
    usage: Option<&lpm_tunnel::TunnelUsageMetadata>,
) -> Option<install_ui::TerminalLine> {
    let usage = TunnelUsageParts::of(usage?)?;
    let bar = install_ui::usage_bar(usage.accepted, usage.included, 10);
    Some(if bar.is_empty() {
        lpm_cli_ui::install_ui::terminal_line!("{}  {}", usage.count, usage.allowance)
    } else {
        lpm_cli_ui::install_ui::terminal_line!("{}  {}  {}", usage.count, bar, usage.allowance)
    })
}

struct TunnelUsageParts {
    accepted: u64,
    included: u64,
    /// `1,245 / 100,000 requests`
    count: String,
    /// What happens past the allowance: `250 overage · overage on`.
    allowance: String,
}

impl TunnelUsageParts {
    fn of(usage: &lpm_tunnel::TunnelUsageMetadata) -> Option<Self> {
        let accepted = usage.accepted_requests?;
        let included = usage.included_requests?;
        let overage = usage.overage_requests.unwrap_or_default();
        let mode = if usage.overage_enabled.unwrap_or(false) {
            "overage on"
        } else {
            "hard stop"
        };
        Some(Self {
            accepted,
            included,
            count: format!(
                "{} / {} requests",
                lpm_common::format_count(accepted),
                lpm_common::format_count(included)
            ),
            allowance: if overage > 0 {
                format!("{} overage · {mode}", lpm_common::format_count(overage))
            } else {
                mode.to_owned()
            },
        })
    }
}

fn format_tunnel_detail(label: &'static str, value: impl Display) -> install_ui::TerminalLine {
    let value = style_tunnel_detail_value(label, &value.to_string());
    lpm_cli_ui::install_ui::terminal_line!(
        "    {} {}",
        install_ui::dim(&format!("{label:<11}")),
        value
    )
}

fn style_tunnel_detail_value(label: &str, value: &str) -> install_ui::TerminalFragment {
    match label {
        "public URL" | "inspector" | "browser" => install_ui::url(value),
        "local" => install_ui::yellow(value),
        _ => install_ui::field(value),
    }
}

fn plural(count: u64, singular: &str) -> String {
    if count == 1 {
        singular.to_string()
    } else {
        format!("{singular}s")
    }
}

fn format_tunnel_footer(has_inspector: bool) -> install_ui::TerminalLine {
    if has_inspector {
        lpm_cli_ui::install_ui::terminal_line!(
            "  press {} to open inspector, {} to quit",
            install_ui::yellow("o"),
            install_ui::yellow("q")
        )
    } else {
        lpm_cli_ui::install_ui::terminal_line!("  press {} to quit", install_ui::yellow("q"))
    }
}

/// Draws the panel again when the terminal resizes, if there is one.
fn redraw_panel(panel: Option<Arc<panel::TunnelPanel>>) -> impl Fn() {
    move || {
        if let Some(panel) = &panel {
            panel.redraw();
        }
    }
}

/// Waits until the user quits the tunnel: `q` or Ctrl+C at a terminal, whose
/// keys it reads, or `interrupted` otherwise.
async fn wait_for_tunnel_controls(
    inspector_url: Option<String>,
    on_resize: impl Fn(),
    interrupted: impl std::future::Future<Output = std::io::Result<()>>,
) -> Result<(), LpmError> {
    if !std::io::stdin().is_terminal() {
        interrupted
            .await
            .map_err(|e| LpmError::Tunnel(format!("signal error: {e}")))?;
        return Ok(());
    }

    let _key_mode = TunnelKeyModeGuard::enter()?;
    let mut controls = TunnelControlReader::spawn()?;
    tokio::pin!(interrupted);
    loop {
        tokio::select! {
            signal = &mut interrupted => {
                signal.map_err(|e| LpmError::Tunnel(format!("signal error: {e}")))?;
                return Ok(());
            }
            control = controls.recv() => {
                let Some(control) = control else {
                    return Ok(());
                };
                match control? {
                    TunnelControl::Quit => return Ok(()),
                    TunnelControl::OpenInspector => {
                        if let Some(url) = inspector_url.as_deref()
                            && let Err(e) = lpm_common::browser::open(url)
                        {
                            install_ui::warn_untrusted(&format!("failed to open inspector: {e}"));
                        }
                    }
                    TunnelControl::Resized => on_resize(),
                    TunnelControl::Ignore => {}
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TunnelControl {
    Quit,
    OpenInspector,
    Resized,
    Ignore,
}

/// Delivers keypresses one at a time while the tunnel prints request lines.
///
/// Unix full raw mode also turns off output processing, so every `\n` printed
/// meanwhile would move down without returning to the first column. This
/// clears only line buffering and echo; Ctrl+C still raises SIGINT.
#[cfg(unix)]
struct TunnelKeyModeGuard {
    fd: std::os::fd::RawFd,
    original: libc::termios,
}

#[cfg(unix)]
impl TunnelKeyModeGuard {
    fn enter() -> Result<Self, LpmError> {
        Self::enter_on(libc::STDIN_FILENO)
            .map_err(|e| LpmError::Tunnel(format!("terminal input error: {e}")))
    }

    fn enter_on(fd: std::os::fd::RawFd) -> std::io::Result<Self> {
        let mut original = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: tcgetattr fully initializes `original` when it returns 0.
        if unsafe { libc::tcgetattr(fd, original.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: initialized by the successful tcgetattr above.
        let original = unsafe { original.assume_init() };
        let mut keys = original;
        keys.c_lflag &= !(libc::ICANON | libc::ECHO);
        keys.c_cc[libc::VMIN] = 1;
        keys.c_cc[libc::VTIME] = 0;
        // SAFETY: `keys` is a valid termios derived from the terminal's own.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &keys) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { fd, original })
    }
}

#[cfg(unix)]
impl Drop for TunnelKeyModeGuard {
    fn drop(&mut self) {
        // SAFETY: restores the attributes read from this fd on entry.
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
        }
    }
}

/// Delivers keypresses one at a time; Windows raw mode only changes console
/// input, so output is unaffected.
#[cfg(not(unix))]
struct TunnelKeyModeGuard;

#[cfg(not(unix))]
impl TunnelKeyModeGuard {
    fn enter() -> Result<Self, LpmError> {
        crossterm::terminal::enable_raw_mode()
            .map_err(|e| LpmError::Tunnel(format!("terminal input error: {e}")))?;
        Ok(Self)
    }
}

#[cfg(not(unix))]
impl Drop for TunnelKeyModeGuard {
    fn drop(&mut self) {
        let _ = crossterm::terminal::disable_raw_mode();
    }
}

struct TunnelControlReader {
    rx: tokio::sync::mpsc::Receiver<Result<TunnelControl, LpmError>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl TunnelControlReader {
    fn spawn() -> Result<Self, LpmError> {
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let handle = std::thread::Builder::new()
            .name("lpm-tunnel-keys".into())
            .spawn(move || {
                while !thread_stop.load(std::sync::atomic::Ordering::Acquire) {
                    match crossterm::event::poll(Duration::from_millis(100)) {
                        Ok(false) => continue,
                        Ok(true) => {}
                        Err(e) => {
                            let _ = tx.blocking_send(Err(LpmError::Tunnel(format!(
                                "terminal input error: {e}"
                            ))));
                            break;
                        }
                    }
                    if thread_stop.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    let control = match crossterm::event::read() {
                        Ok(crossterm::event::Event::Key(event)) => tunnel_control_from_key(event),
                        Ok(crossterm::event::Event::Resize(..)) => TunnelControl::Resized,
                        Ok(_) => TunnelControl::Ignore,
                        Err(e) => {
                            let _ = tx.blocking_send(Err(LpmError::Tunnel(format!(
                                "terminal input error: {e}"
                            ))));
                            break;
                        }
                    };
                    if control == TunnelControl::Ignore {
                        continue;
                    }
                    let quit = control == TunnelControl::Quit;
                    if tx.blocking_send(Ok(control)).is_err() || quit {
                        break;
                    }
                }
            })
            .map_err(|e| LpmError::Tunnel(format!("terminal input thread failed: {e}")))?;
        Ok(Self {
            rx,
            stop,
            handle: Some(handle),
        })
    }

    async fn recv(&mut self) -> Option<Result<TunnelControl, LpmError>> {
        self.rx.recv().await
    }
}

impl Drop for TunnelControlReader {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        self.rx.close();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn tunnel_control_from_key(event: crossterm::event::KeyEvent) -> TunnelControl {
    use crossterm::event::{KeyCode, KeyEventKind, KeyModifiers};

    if event.kind != KeyEventKind::Press {
        return TunnelControl::Ignore;
    }

    match event.code {
        KeyCode::Char('q' | 'Q') => TunnelControl::Quit,
        KeyCode::Char('c' | 'C') if event.modifiers.contains(KeyModifiers::CONTROL) => {
            TunnelControl::Quit
        }
        KeyCode::Char('o' | 'O') => TunnelControl::OpenInspector,
        _ => TunnelControl::Ignore,
    }
}

fn print_tunnel_request(webhook: &lpm_tunnel::webhook::CapturedWebhook) {
    install_ui::detail_line(format_tunnel_request(webhook));
}

fn format_tunnel_request(
    webhook: &lpm_tunnel::webhook::CapturedWebhook,
) -> install_ui::TerminalLine {
    lpm_cli_ui::install_ui::terminal_line!(
        "  {} {} {} {} {}",
        install_ui::dim("→"),
        style_http_method_fragment(&webhook.method),
        install_ui::cyan(&webhook.path),
        style_http_status_fragment(webhook.response_status),
        install_ui::dim(&format!("{}ms", webhook.duration_ms)),
    )
}

fn format_tunnel_log_entry(
    index: Option<usize>,
    entry: &lpm_tunnel::webhook_log::WebhookLogEntry,
    include_summary: bool,
) -> install_ui::TerminalLine {
    let time = tunnel_entry_time(&entry.ts);
    let prefix = index.map_or_else(
        || lpm_cli_ui::install_ui::terminal_line!("  {} ", install_ui::dim(time)),
        |idx| lpm_cli_ui::install_ui::terminal_line!("  #{:<3}", idx),
    );
    let summary = if include_summary {
        lpm_cli_ui::install_ui::terminal_line!(
            "  {}",
            lpm_common::sanitize_for_terminal(&entry.summary)
        )
    } else {
        install_ui::TerminalLine::new("")
    };
    lpm_cli_ui::install_ui::terminal_line!(
        "{} {} {:<35} {}  {}{}",
        prefix,
        style_http_method_fragment(&entry.method),
        install_ui::cyan(&entry.path),
        style_http_status_fragment(entry.status),
        install_ui::dim(&format!("{}ms", entry.ms)),
        summary
    )
}

fn tunnel_entry_time(ts: &str) -> &str {
    if ts.len() >= 19 { &ts[11..19] } else { ts }
}

fn style_http_method_fragment(method: &str) -> install_ui::TerminalFragment {
    HttpTone::of_method(method).paint(method)
}

/// The color a method or status class shows in, matching the browser
/// inspector's so a 304 stands apart from a 200 in both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpTone {
    Green,
    Blue,
    Cyan,
    Yellow,
    Magenta,
    Red,
    Dim,
}

impl HttpTone {
    fn of_method(method: &str) -> Self {
        match method {
            "GET" => Self::Green,
            "POST" => Self::Blue,
            "PUT" => Self::Yellow,
            "PATCH" => Self::Magenta,
            "DELETE" => Self::Red,
            _ => Self::Dim,
        }
    }

    fn of_status(status: u16) -> Self {
        match status / 100 {
            2 => Self::Green,
            3 => Self::Cyan,
            4 => Self::Yellow,
            5 => Self::Red,
            _ => Self::Dim,
        }
    }

    fn paint(self, text: &str) -> install_ui::TerminalFragment {
        match self {
            Self::Green => install_ui::status_ok(text),
            Self::Blue => install_ui::url(text),
            Self::Cyan => install_ui::cyan(text),
            Self::Yellow => install_ui::yellow(text),
            Self::Magenta => install_ui::magenta(text),
            Self::Red => install_ui::red(text),
            Self::Dim => install_ui::dim(text),
        }
    }
}

fn format_untrusted_block_line(indent: &str, line: &str) -> String {
    format!("{indent}{}", lpm_common::sanitize_terminal_inline(line))
}

fn style_http_status(status: u16) -> String {
    style_http_status_fragment(status).to_string()
}

fn style_http_status_fragment(status: u16) -> install_ui::TerminalFragment {
    HttpTone::of_status(status).paint(&status.to_string())
}

/// Parse a flag with a numeric value from the args list.
///
/// Supports both `--flag N` (two separate args) and `--flag=N` forms,
/// plus a short alias like `-n 5`.
fn parse_flag_usize(args: &[String], long: &str, short: &str) -> Option<usize> {
    for (i, arg) in args.iter().enumerate() {
        if (arg == long || arg == short) && i + 1 < args.len() {
            return args[i + 1].parse().ok();
        }
        // Handle --flag=value
        if let Some(val) = arg.strip_prefix(&format!("{long}=")) {
            return val.parse().ok();
        }
    }
    None
}

fn parse_flag_u16(args: &[String], long: &str, short: &str) -> Result<Option<u16>, LpmError> {
    for (index, arg) in args.iter().enumerate() {
        let value = if arg == long || arg == short {
            args.get(index + 1).map(String::as_str).ok_or_else(|| {
                LpmError::Tunnel(format!("{arg} requires a port between 1 and 65535"))
            })?
        } else if let Some(value) = arg.strip_prefix(&format!("{long}=")) {
            value
        } else {
            continue;
        };
        let port = value
            .parse::<u16>()
            .map_err(|_| LpmError::Tunnel(format!("{long} must be a port between 1 and 65535")))?;
        if port == 0 {
            return Err(LpmError::Tunnel(format!(
                "{long} must be a port between 1 and 65535"
            )));
        }
        return Ok(Some(port));
    }
    Ok(None)
}

/// Parse a flag with a string value from the args list.
fn parse_flag_str(args: &[String], flag: &str) -> Option<String> {
    for (i, arg) in args.iter().enumerate() {
        if arg == flag && i + 1 < args.len() {
            return Some(args[i + 1].clone());
        }
        if let Some(val) = arg.strip_prefix(&format!("{flag}=")) {
            return Some(val.to_string());
        }
    }
    None
}

/// Build a webhook filter from optional provider and status strings.
fn build_filter(
    provider: Option<&str>,
    status: Option<&str>,
) -> Option<lpm_tunnel::webhook_log::WebhookFilter> {
    if provider.is_none() && status.is_none() {
        return None;
    }

    let status_filter = status.map(|s| {
        use lpm_tunnel::webhook_log::StatusFilter;
        match s {
            "2xx" => StatusFilter::Class(2),
            "3xx" => StatusFilter::Class(3),
            "4xx" => StatusFilter::Class(4),
            "5xx" => StatusFilter::Class(5),
            "error" | "err" => StatusFilter::Range(400, 599),
            _ => {
                // Try exact status code
                if let Ok(code) = s.parse::<u16>() {
                    StatusFilter::Exact(code)
                } else {
                    StatusFilter::Range(400, 599)
                }
            }
        }
    });

    // Provider filter is a case-insensitive string match in the logger
    let provider_filter = provider.map(|p| {
        // Capitalize first letter for consistent matching against Display output
        let mut s = p.to_lowercase();
        if let Some(first) = s.get_mut(..1) {
            first.make_ascii_uppercase();
        }
        s
    });

    Some(lpm_tunnel::webhook_log::WebhookFilter {
        provider: provider_filter,
        status: status_filter,
    })
}

/// Print full detail for a single captured webhook (headers, body, response).
fn print_webhook_detail(webhook: &lpm_tunnel::webhook::CapturedWebhook, index: usize) {
    let status = style_http_status(webhook.response_status);

    let provider_display = webhook
        .provider
        .map_or_else(|| "unknown".to_string(), |p| p.to_string());

    install_ui::detail("");
    install_ui::phase_line(lpm_cli_ui::install_ui::terminal_line!(
        "Webhook #{}",
        install_ui::yellow(&index.to_string())
    ));
    install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
        "  {} {} {}",
        install_ui::section("Request:"),
        style_http_method_fragment(&webhook.method),
        install_ui::cyan(&webhook.path),
    ));
    install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
        "  {} {}",
        install_ui::dim("Provider:"),
        install_ui::yellow(&provider_display)
    ));
    install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
        "  {} {}",
        install_ui::section("Response:"),
        status,
    ));
    install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
        "  {} {}",
        install_ui::dim("Duration:"),
        install_ui::dim(&format!("{}ms", webhook.duration_ms))
    ));
    install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
        "  {} {}",
        install_ui::dim("Time:"),
        install_ui::dim(&webhook.timestamp.to_string())
    ));

    // Request headers
    if !webhook.request_headers.is_empty() {
        install_ui::detail("");
        install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
            "  {}",
            install_ui::section("Request Headers:")
        ));
        for (key, value) in &webhook.request_headers {
            // Mask sensitive values (auth tokens, signatures)
            let lower_key = key.to_lowercase();
            let display_value =
                if lower_key.contains("authorization") || lower_key.contains("secret") {
                    format!("{}...", &value[..value.len().min(12)])
                } else {
                    value.clone()
                };
            install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
                "    {}: {}",
                install_ui::dim(key),
                lpm_common::sanitize_for_terminal(&display_value)
            ));
        }
    }

    // Request body (truncated for large payloads)
    if !webhook.request_body.is_empty() {
        install_ui::detail("");
        install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
            "  {}",
            install_ui::section("Request Body:")
        ));
        // Try interpreting as UTF-8 for display
        let body_str = String::from_utf8_lossy(&webhook.request_body);
        // Try pretty-printing JSON
        if let Ok(json) = serde_json::from_slice::<serde_json::Value>(&webhook.request_body) {
            let pretty =
                serde_json::to_string_pretty(&json).unwrap_or_else(|_| body_str.to_string());
            let lines: Vec<&str> = pretty.lines().collect();
            let display_lines = if lines.len() > 40 {
                &lines[..40]
            } else {
                &lines
            };
            for line in display_lines {
                install_ui::detail_untrusted(&format_untrusted_block_line("    ", line));
            }
            if lines.len() > 40 {
                install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
                    "    {}",
                    install_ui::dim(&format!("... ({} more lines)", lines.len() - 40))
                ));
            }
        } else if body_str.len() > 2000 {
            let preview_end = body_str
                .char_indices()
                .nth(2000)
                .map_or(body_str.len(), |(index, _)| index);
            for line in body_str[..preview_end].lines() {
                install_ui::detail_untrusted(&format_untrusted_block_line("    ", line));
            }
            install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
                "    {}",
                install_ui::dim(&format!("... ({} bytes total)", webhook.request_body.len()))
            ));
        } else {
            for line in body_str.lines() {
                install_ui::detail_untrusted(&format_untrusted_block_line("    ", line));
            }
        }
    }

    // Signature diagnostic
    if let Some(ref diag) = webhook.signature_diagnostic {
        install_ui::detail("");
        install_ui::warn_untrusted(&format!(
            "Signature issue: {}",
            lpm_common::sanitize_terminal_inline(diag)
        ));
    }

    install_ui::detail("");
}

/// Validate a tunnel domain for claiming.
///
/// Valid format: `<subdomain>.<base>` where:
/// - subdomain is 3-63 chars, lowercase alphanumeric + hyphens, no leading/trailing hyphen
/// - base domain contains at least one dot (e.g., `lpm.fyi`, `lpm.llc`)
///
/// LPM.dev Registry limits most claims to 32 characters; only the account's
/// own username or organization slug, or an account URL held for it, can be
/// longer. It decides that, since only it knows which names are the account's.
fn is_valid_tunnel_domain(domain: &str) -> bool {
    let Some((subdomain, base)) = domain.split_once('.') else {
        return false;
    };
    subdomain.len() >= 3
		&& subdomain.len() <= 63
		&& subdomain
			.chars()
			.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
		&& !subdomain.starts_with('-')
		&& !subdomain.ends_with('-')
		// Base domain: contains at least one dot (e.g., "lpm.fyi")
		&& base.contains('.')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(directory: &Path, args: &[&str]) {
        let output = std::process::Command::new("git")
            .args(args)
            .current_dir(directory)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "git {args:?}: {output:?}");
    }

    fn capture_project(files: &[&str]) -> tempfile::TempDir {
        let project = tempfile::tempdir().unwrap();
        git(project.path(), &["init", "--quiet"]);
        // The check runs git with the user's own configuration, so a global
        // ignore file mustn't hide the files these tests make.
        let no_excludes = project.path().join(".git/no-excludes");
        std::fs::write(&no_excludes, b"").unwrap();
        git(
            project.path(),
            &["config", "core.excludesFile", no_excludes.to_str().unwrap()],
        );
        for name in files {
            let path = project.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"x").unwrap();
        }
        project
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_string()).collect()
    }

    /// Without a terminal to read keys from, the tunnel ends on the interrupt
    /// it is given, and on no other: inside `lpm dev` it is given none.
    #[tokio::test]
    async fn tunnel_controls_without_a_terminal_end_on_the_interrupt_they_are_given() {
        if std::io::stdin().is_terminal() {
            return;
        }

        let interrupted = tokio::time::timeout(
            Duration::from_secs(5),
            wait_for_tunnel_controls(None, || {}, std::future::ready(Ok(()))),
        )
        .await;
        let never_interrupted = tokio::time::timeout(
            Duration::from_millis(200),
            wait_for_tunnel_controls(None, || {}, std::future::pending()),
        )
        .await;

        assert!(matches!(interrupted, Ok(Ok(()))), "{interrupted:?}");
        assert!(never_interrupted.is_err(), "{never_interrupted:?}");
    }

    #[tokio::test]
    async fn tells_capture_files_git_tracks_from_those_it_neither_tracks_nor_ignores() {
        let project = capture_project(&[
            ".lpm/inspector.db",
            ".lpm/inspector.db-wal",
            ".lpm/inspector.db-shm",
            ".lpm/added-sources.json",
            ".lpm/inspector.db.d/notes.md",
        ]);
        git(
            project.path(),
            &["add", ".lpm/inspector.db", ".lpm/added-sources.json"],
        );

        let state = capture_git_state(project.path()).await.unwrap();

        assert_eq!(state.project_tracked, names(&[".lpm/inspector.db"]));
        assert!(state.lpm_tracked.is_empty());
        let mut unignored = state.unignored;
        unignored.sort();
        assert_eq!(unignored, names(&["inspector.db-shm", "inspector.db-wal"]));
    }

    #[tokio::test]
    async fn finds_capture_files_ignored_by_lpm_gitignore_kept_out() {
        let project = capture_project(&[".lpm/inspector.db", ".lpm/inspector.db-wal"]);
        std::fs::write(project.path().join(".lpm/.gitignore"), "inspector.db*\n").unwrap();

        let state = capture_git_state(project.path()).await.unwrap();

        assert_eq!(state, CaptureGitState::default());
        assert!(state.kept_out());
    }

    #[tokio::test]
    async fn names_tracked_capture_files_whatever_their_case() {
        let project = capture_project(&[".lpm/Inspector.DB"]);
        git(project.path(), &["add", ".lpm/Inspector.DB"]);

        let state = capture_git_state(project.path()).await.unwrap();

        assert_eq!(state.project_tracked, names(&[".lpm/Inspector.DB"]));
    }

    #[tokio::test]
    async fn names_tracked_capture_files_spelled_with_letters_filesystems_fold() {
        let respelled = [
            ".lpm/in\u{17F}pector.db",
            ".lpm/\u{131}nspector.db-wal",
            ".lpm/INSPECTOR.DB-shm",
        ];
        let project = capture_project(&respelled);
        std::fs::write(project.path().join(".lpm/connpector.db"), "{}").unwrap();
        for name in respelled.iter().chain([&".lpm/connpector.db"]) {
            git(project.path(), &["add", name]);
        }

        let state = capture_git_state(project.path()).await.unwrap();

        assert_eq!(
            state.project_tracked,
            names(&[
                ".lpm/INSPECTOR.DB-shm",
                ".lpm/in\u{17F}pector.db",
                ".lpm/\u{131}nspector.db-wal",
            ])
        );
    }

    #[tokio::test]
    async fn names_a_capture_tracked_under_another_spelling_of_the_project_s_directory() {
        let repository = capture_project(&["DIR/.lpm/inspector.db", "DIR/sub/.lpm/inspector.db"]);
        git(repository.path(), &["add", "DIR"]);
        let root = repository.path();
        std::fs::rename(root.join("DIR"), root.join("moving")).unwrap();
        std::fs::rename(root.join("moving"), root.join("dir")).unwrap();
        // On a disk that tells `DIR` from `dir`, the project is another directory.
        if !root.join("DIR").exists() {
            return;
        }

        let state = capture_git_state(&root.join("dir")).await.unwrap();

        assert_eq!(state.project_tracked, names(&["../DIR/.lpm/inspector.db"]));
        assert!(!state.kept_out());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn names_a_capture_tracked_under_an_ntfs_short_name() {
        use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};
        use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
        let short_name = |path: &Path| -> Option<String> {
            let long: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            let mut short = vec![0u16; 1024];
            // SAFETY: both buffers are valid for the lengths passed.
            let length =
                unsafe { GetShortPathNameW(long.as_ptr(), short.as_mut_ptr(), short.len() as u32) };
            let short = std::ffi::OsString::from_wide(&short[..length as usize]);
            Path::new(&short)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .filter(|name| length > 0 && name.contains('~'))
        };
        let project = capture_project(&[
            ".lpm/inspector.db",
            ".lpm/inspector.db-wal",
            ".lpm/added-sources.json",
        ]);
        let lpm_dir = project.path().join(".lpm");
        let (Some(lpm), Some(db), Some(sources)) = (
            short_name(&lpm_dir),
            short_name(&lpm_dir.join("inspector.db")),
            short_name(&lpm_dir.join("added-sources.json")),
        ) else {
            // The volume makes no short names.
            return;
        };
        let blob = std::process::Command::new("git")
            .args(["hash-object", "-w", ".lpm/inspector.db"])
            .current_dir(project.path())
            .output()
            .unwrap();
        assert!(blob.status.success(), "{blob:?}");
        let blob = String::from_utf8(blob.stdout).unwrap();
        // As a commit made where those were the names carries them.
        for entry in [
            format!("{lpm}/inspector.db-wal"),
            format!(".lpm/{db}"),
            format!(".lpm/{sources}"),
        ] {
            git(
                project.path(),
                &[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    &format!("100644,{},{entry}", blob.trim()),
                ],
            );
        }

        let state = capture_git_state(project.path()).await.unwrap();

        let mut tracked = state.project_tracked.clone();
        tracked.sort();
        assert_eq!(
            tracked,
            [format!(".lpm/{db}"), format!("{lpm}/inspector.db-wal")]
        );
        assert!(!state.kept_out());

        // A repository of `.lpm`'s own that tracks a capture by its short name.
        let lpm_project = capture_project(&[".lpm/inspector.db", ".lpm/added-sources.json"]);
        let lpm_dir = lpm_project.path().join(".lpm");
        let (Some(db), Some(sources)) = (
            short_name(&lpm_dir.join("inspector.db")),
            short_name(&lpm_dir.join("added-sources.json")),
        ) else {
            return;
        };
        git(&lpm_dir, &["init", "--quiet"]);
        let blob = std::process::Command::new("git")
            .args(["hash-object", "-w", "inspector.db"])
            .current_dir(&lpm_dir)
            .output()
            .unwrap();
        assert!(blob.status.success(), "{blob:?}");
        let blob = String::from_utf8(blob.stdout).unwrap();
        for entry in [&db, &sources] {
            git(
                &lpm_dir,
                &[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    &format!("100644,{},{entry}", blob.trim()),
                ],
            );
        }

        let state = capture_git_state(lpm_project.path()).await.unwrap();

        assert_eq!(state.lpm_tracked, [db]);
        assert!(!state.kept_out());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn names_a_capture_tracked_under_lpm_with_a_trailing_dot_or_space() {
        let project = capture_project(&[".lpm/inspector.db", ".lpm/inspector.db-wal"]);
        let blob = std::process::Command::new("git")
            .args(["hash-object", "-w", ".lpm/inspector.db"])
            .current_dir(project.path())
            .output()
            .unwrap();
        assert!(blob.status.success(), "{blob:?}");
        let blob = String::from_utf8(blob.stdout).unwrap();
        // As a commit made where `core.protectNTFS` was off carries them.
        for entry in [".lpm./inspector.db", ".lpm /inspector.db-wal"] {
            git(
                project.path(),
                &[
                    "-c",
                    "core.protectNTFS=false",
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    &format!("100644,{},{entry}", blob.trim()),
                ],
            );
        }

        let state = capture_git_state(project.path()).await.unwrap();

        let mut tracked = state.project_tracked.clone();
        tracked.sort();
        assert_eq!(
            tracked,
            names(&[".lpm /inspector.db-wal", ".lpm./inspector.db"])
        );
        assert!(!state.kept_out());
    }

    /// Runs the untrack command a warning gives, as a shell reads it, and
    /// returns what the project's index still tracks.
    #[cfg(unix)]
    fn run_untrack_command(project: &Path, warnings: &[String]) -> Vec<String> {
        let command = warnings
            .iter()
            .find_map(|warning| {
                warning
                    .split('`')
                    .skip(1)
                    .step_by(2)
                    .find(|part| part.starts_with("git "))
            })
            .unwrap_or_else(|| panic!("no command in {warnings:?}"));
        let ran = std::process::Command::new("sh")
            .args(["-c", command])
            .current_dir(project)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(ran.status.success(), "{command}: {ran:?}");
        let listed = std::process::Command::new("git")
            .args(["ls-files", "-z"])
            .current_dir(project)
            .output()
            .unwrap();
        let mut tracked: Vec<String> = listed
            .stdout
            .split(|byte| *byte == 0)
            .filter(|name| !name.is_empty())
            .map(|name| String::from_utf8_lossy(name).into_owned())
            .collect();
        tracked.sort();
        tracked
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_untrack_command_takes_the_tracked_captures_and_nothing_else() {
        let others = [
            ".lpm/companion-inspector.db",
            ".lpm/connpector.db",
            ".lpm/inspector.d",
            ".lpm/inspect\u{200C}.db",
            "inspector.db",
            "sub/.lpm/inspector.db",
        ];
        for captures in [
            &[".lpm/inspector.db", ".lpm/\u{131}nspector.db-wal"][..],
            &[
                ".lpm/INSPECTOR.DB-shm",
                ".lpm/Inspector.db-journal",
                ".lpm/inspector.db",
                ".lpm/inspector.db.bak",
                ".lpm/\u{131}nspector.db-wal",
                ".lpm/\u{131}nspector.dbx",
            ][..],
            &[
                ".lpm/INSPECTOR.DB-shm",
                ".lpm/Inspector.db-journal",
                ".lpm/inspector.db",
                ".lpm/inspector.db.bak",
                ".lpm/insp\u{200C}ector.db-wal",
                ".lpm/\u{FEFF}inspector.dbx",
            ][..],
        ] {
            let project = capture_project(&[captures, &others[..]].concat());
            git(project.path(), &["add", "-A"]);

            let state = capture_git_state(project.path()).await.unwrap();
            let mut tracked = state.project_tracked.clone();
            tracked.sort();
            assert_eq!(tracked, names(captures));
            let warnings = capture_warnings(Some(&state), false, CaptureStore::OwnerOnly);

            assert_eq!(
                run_untrack_command(project.path(), &warnings),
                names(&others),
                "{warnings:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_pattern_command_still_names_a_capture_tracked_by_a_short_name() {
        // `INSPEC~1.DB` stands for an NTFS short name the check found to be
        // a capture file on disk, which no capture pattern matches; a `$` in
        // its directory needs quoting in every shell.
        for directory in [".lpm", "app$dev/.lpm"] {
            let captures: Vec<String> = [
                "INSPEC~1.DB",
                "inspector.db",
                "inspector.db-journal",
                "inspector.db-shm",
                "inspector.db-wal",
                "inspector.db.bak",
            ]
            .iter()
            .map(|name| format!("{directory}/{name}"))
            .collect();
            let other = format!("{directory}/OTHER~1.DB");
            let mut files: Vec<&str> = captures.iter().map(String::as_str).collect();
            files.push(&other);
            let project = capture_project(&files);
            git(project.path(), &["add", "-A"]);
            let command = untrack_command(
                &captures,
                untrack_prefix(CaptureRepository::Project),
                NamedFrom::Here,
            );
            let warnings = [format!("run `{command}`")];

            assert!(command.contains("--ignore-unmatch"), "{command}");
            assert_eq!(
                run_untrack_command(project.path(), &warnings),
                [other],
                "{command}"
            );
        }
    }

    #[test]
    fn the_capture_pathspecs_leave_respellable_letters_to_wildcards() {
        let glob = lpm_common::project_git::respelling_glob(CAPTURE_NAME);
        let state = lpm_common::project_git::respelling_glob(lpm_common::PROJECT_STATE_DIR);
        assert_eq!(CAPTURES_PATHSPEC, format!(":(glob,icase){glob}"));
        assert_eq!(
            PROJECT_CAPTURES_QUERY[0],
            format!(":(top,glob,icase)**/{state}/{glob}")
        );
        // HFS+ leaves zero-width and directional marks out of names.
        assert!(is_capture_name(".lpm/inspector.d\u{200C}b-wal"));
        assert!(!is_capture_name(".lpm/inspect\u{200C}.db"));
    }

    #[tokio::test]
    async fn names_a_capture_the_project_tracks_under_another_case_of_lpm() {
        // As a repository committed on a case-insensitive disk carries it.
        let project = capture_project(&[".LPM/inspector.db"]);
        git(project.path(), &["add", ".LPM/inspector.db"]);
        // On a disk that tells `.LPM` from `.lpm`, it's another directory.
        if !project.path().join(".lpm").exists() {
            let state = capture_git_state(project.path()).await.unwrap();
            assert!(state.project_tracked.is_empty(), "{state:?}");
            return;
        }

        let state = capture_git_state(project.path()).await.unwrap();

        assert_eq!(state.project_tracked, names(&[".LPM/inspector.db"]));
        assert!(!state.kept_out());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn asks_a_repository_around_the_project_s_about_the_captures() {
        // An outer repository committed the capture before `app` became a
        // repository of its own, so its index still lists the file.
        let outer = capture_project(&["app/.lpm/inspector.db"]);
        git(outer.path(), &["add", "-f", "app/.lpm/inspector.db"]);
        let project = outer.path().join("app");
        git(&project, &["init", "--quiet"]);
        std::fs::write(project.join(".lpm/.gitignore"), "*\n").unwrap();

        let state = capture_git_state(&project).await.unwrap();

        assert!(state.project_tracked.is_empty(), "{state:?}");
        assert!(!state.kept_out(), "{state:?}");
        let warnings = capture_warnings(Some(&state), false, CaptureStore::OwnerOnly);
        assert!(!warnings[0].contains("git ignores it"), "{warnings:?}");
        let command = warnings
            .iter()
            .find_map(|warning| {
                warning
                    .split('`')
                    .skip(1)
                    .step_by(2)
                    .find(|part| part.starts_with("git "))
            })
            .unwrap_or_else(|| panic!("no command in {warnings:?}"));
        let ran = std::process::Command::new("sh")
            .args(["-c", command])
            .current_dir(&project)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(ran.status.success(), "{command}: {ran:?}");
        let listed = std::process::Command::new("git")
            .args(["ls-files", "--", "app/.lpm"])
            .current_dir(outer.path())
            .output()
            .unwrap();
        assert!(listed.stdout.is_empty(), "{command}: {listed:?}");
    }

    #[tokio::test]
    async fn asks_a_repository_inside_lpm_about_the_files_it_keeps() {
        let project = capture_project(&[".lpm/inspector.db"]);
        let lpm_dir = project.path().join(".lpm");
        git(&lpm_dir, &["init", "--quiet"]);
        git(&lpm_dir, &["add", "inspector.db"]);

        let state = capture_git_state(project.path()).await.unwrap();

        assert!(state.project_tracked.is_empty());
        assert_eq!(state.lpm_tracked, names(&["inspector.db"]));
        assert_eq!(
            untrack_command(
                &state.lpm_tracked,
                untrack_prefix(CaptureRepository::Lpm),
                NamedFrom::Here
            ),
            "git -C .lpm rm --cached -- inspector.db"
        );
    }

    #[tokio::test]
    async fn names_the_project_s_capture_and_a_repository_inside_lpm_s_alike() {
        let project = capture_project(&[".lpm/inspector.db"]);
        git(project.path(), &["add", ".lpm/inspector.db"]);
        let lpm_dir = project.path().join(".lpm");
        git(&lpm_dir, &["init", "--quiet"]);
        git(&lpm_dir, &["add", "inspector.db"]);

        let state = capture_git_state(project.path()).await.unwrap();

        assert_eq!(state.project_tracked, names(&[".lpm/inspector.db"]));
        assert_eq!(state.lpm_tracked, names(&["inspector.db"]));
        let warnings = capture_warnings(Some(&state), false, CaptureStore::OwnerOnly);
        assert!(
            warnings[1].contains(
                "run `git rm --cached -- .lpm/inspector.db` and \
                 `git -C .lpm rm --cached -- inspector.db`"
            ),
            "{warnings:?}"
        );
    }

    #[tokio::test]
    async fn names_a_capture_the_project_tracks_when_lpm_points_git_elsewhere() {
        let project = capture_project(&[".lpm/inspector.db"]);
        git(project.path(), &["add", ".lpm/inspector.db"]);
        // As a downloaded archive can carry: git inside `.lpm` uses the
        // project's repository with `.lpm` as its working tree.
        std::fs::write(project.path().join(".lpm/.git"), "gitdir: ../.git\n").unwrap();

        let state = capture_git_state(project.path()).await.unwrap();

        assert_eq!(state.project_tracked, names(&[".lpm/inspector.db"]));
        assert!(!state.kept_out());
    }

    #[tokio::test]
    async fn lists_a_capture_once_when_lpm_holds_an_empty_git_directory() {
        let project = capture_project(&[".lpm/inspector.db"]);
        git(project.path(), &["add", ".lpm/inspector.db"]);
        std::fs::create_dir(project.path().join(".lpm/.git")).unwrap();

        let state = capture_git_state(project.path()).await.unwrap();

        assert_eq!(state.project_tracked, names(&[".lpm/inspector.db"]));
        assert!(state.lpm_tracked.is_empty(), "{state:?}");
        assert!(state.unanswered.is_empty(), "{state:?}");
    }

    #[tokio::test]
    async fn says_nothing_of_git_entries_git_takes_for_no_repository() {
        for entry in ["empty directory", "gitdir:../elsewhere/.git\n"] {
            let project = tempfile::tempdir().unwrap();
            std::fs::create_dir(project.path().join(".lpm")).unwrap();
            std::fs::write(project.path().join(".lpm/inspector.db"), b"x").unwrap();
            let git_entry = project.path().join(".git");
            if entry == "empty directory" {
                std::fs::create_dir(&git_entry).unwrap();
            } else {
                std::fs::write(&git_entry, entry).unwrap();
            }

            assert_eq!(capture_git_state(project.path()).await, None, "{entry:?}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn says_when_git_refuses_to_answer_for_lpm() {
        let project = capture_project(&[".lpm/inspector.db"]);
        git(project.path(), &["add", ".lpm/inspector.db"]);
        // An `.lpm` that looks like a bare repository, which the check's
        // git refuses to use.
        let lpm_dir = project.path().join(".lpm");
        for directory in ["objects", "refs"] {
            std::fs::create_dir(lpm_dir.join(directory)).unwrap();
        }
        std::fs::write(lpm_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();

        let state = capture_git_state(project.path()).await.unwrap();

        assert!(state.lpm_unasked);
        assert_eq!(state.project_tracked, names(&[".lpm/inspector.db"]));
        assert!(!state.kept_out());
    }

    #[tokio::test]
    async fn says_nothing_of_git_outside_a_repository() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join(".lpm")).unwrap();
        std::fs::write(project.path().join(".lpm/inspector.db"), b"x").unwrap();

        assert_eq!(capture_git_state(project.path()).await, None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn runs_no_fsmonitor_program_from_the_repository() {
        let project = capture_project(&[".lpm/inspector.db"]);
        let marker = project.path().join("fsmonitor-ran");
        git(
            project.path(),
            &[
                "config",
                "core.fsmonitor",
                &format!("touch '{}'; false", marker.display()),
            ],
        );

        capture_git_state(project.path()).await;

        assert!(!marker.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn refuses_a_bare_repository_a_project_carries() {
        let project = tempfile::tempdir().unwrap();
        let web = project.path().join("web");
        for directory in ["objects", "refs", ".lpm"] {
            std::fs::create_dir_all(web.join(directory)).unwrap();
        }
        std::fs::write(web.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let marker = project.path().join("fsmonitor-ran");
        std::fs::write(
            web.join("config"),
            format!(
                "[core]\n\tbare = false\n\tworktree = .\n\tfsmonitor = touch '{}'; false\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::write(web.join(".lpm/inspector.db"), b"x").unwrap();

        // Git without `safe.bareRepository=explicit` would use it, so its
        // refusal here leaves the files unconfirmed.
        let state = capture_git_state(&web).await.unwrap();
        assert_eq!(state.unanswered, vec![CaptureRepository::Project]);
        assert!(state.lpm_unasked);
        assert!(!marker.exists());
    }

    /// Asks with canned answers, by whether a query is the project's,
    /// recording each query.
    async fn state_from_answers(
        project_dir: &Path,
        project: Result<CaptureGitFiles, CaptureGitFailure>,
        inside: Result<CaptureGitFiles, CaptureGitFailure>,
    ) -> (Option<CaptureGitState>, Vec<CaptureGitQuery>) {
        let answers = std::sync::Mutex::new((Some(project), Some(inside)));
        let asked = std::sync::Mutex::new(Vec::new());
        let state = capture_git_state_by(project_dir, |query| {
            let answer = {
                let mut answers = answers.lock().unwrap();
                if query.unignored {
                    answers.1.take()
                } else {
                    answers.0.take()
                }
            }
            .unwrap();
            asked.lock().unwrap().push(query);
            async move { answer }
        })
        .await;
        (state, asked.into_inner().unwrap())
    }

    fn files(tracked: &[&str], unignored: &[&str]) -> CaptureGitFiles {
        CaptureGitFiles {
            tracked: names(tracked),
            unignored: names(unignored),
        }
    }

    #[tokio::test]
    async fn asks_the_project_s_index_and_git_in_lpm_together() {
        let project = tempfile::tempdir().unwrap();
        let lpm_dir = project.path().join(".lpm");
        std::fs::create_dir(&lpm_dir).unwrap();

        let (state, mut asked) = state_from_answers(
            project.path(),
            Ok(files(&[".lpm/inspector.db"], &[])),
            Ok(files(&[".lpm/inspector.db"], &[".lpm/inspector.db-wal"])),
        )
        .await;

        asked.sort_by_key(|query| query.unignored);
        assert_eq!(
            asked,
            vec![
                CaptureGitQuery {
                    directory: project.path().to_path_buf(),
                    pathspecs: PROJECT_CAPTURES_QUERY,
                    unignored: false,
                    full_name: false,
                },
                CaptureGitQuery {
                    directory: lpm_dir,
                    pathspecs: LPM_CAPTURES_QUERY,
                    unignored: true,
                    full_name: true,
                },
            ]
        );
        // Git in `.lpm` names the project's files from its top, and the
        // project's query has them.
        assert_eq!(
            state,
            Some(CaptureGitState {
                project_tracked: names(&[".lpm/inspector.db"]),
                project_tracked_from_top: false,
                lpm_tracked: Vec::new(),
                around_tracked: Vec::new(),
                unignored: names(&["inspector.db-wal"]),
                lpm_unasked: false,
                unanswered: Vec::new(),
            })
        );
    }

    #[tokio::test]
    async fn keeps_the_project_s_names_for_its_tracked_files_when_both_answer() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join(".lpm")).unwrap();
        // Another spelling of the project's directory, as an index can hold.
        let respelled = format!(
            "../{}/.lpm/inspector.db",
            project.path().file_name().unwrap().to_str().unwrap()
        );

        let (state, _) = state_from_answers(
            project.path(),
            Ok(files(&[&respelled], &[])),
            Ok(files(&["Packages/App/.lpm/inspector.db"], &[])),
        )
        .await;

        assert_eq!(state.unwrap().project_tracked, names(&[&respelled]));
    }

    #[tokio::test]
    async fn counts_what_a_repository_of_lpm_s_own_tracks() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join(".lpm")).unwrap();

        let (state, _) = state_from_answers(
            project.path(),
            Err(CaptureGitFailure::NoRepository),
            Ok(files(&["inspector.db"], &["inspector.db-wal"])),
        )
        .await;

        let state = state.unwrap();
        assert_eq!(state.lpm_tracked, names(&["inspector.db"]));
        assert!(state.project_tracked.is_empty());
        assert_eq!(state.unignored, names(&["inspector.db-wal"]));
        assert!(state.unanswered.is_empty());
    }

    #[tokio::test]
    async fn says_nothing_of_git_outside_a_repository_when_neither_query_answers() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join(".lpm")).unwrap();

        for (project_answer, inside_answer) in [
            (
                Err(CaptureGitFailure::Unavailable),
                Err(CaptureGitFailure::Unavailable),
            ),
            (
                Err(CaptureGitFailure::NoRepository),
                Err(CaptureGitFailure::Unavailable),
            ),
            (
                Err(CaptureGitFailure::NoRepository),
                Err(CaptureGitFailure::NoRepository),
            ),
            (
                Err(CaptureGitFailure::NoRepository),
                Err(CaptureGitFailure::Stopped),
            ),
            (
                Err(CaptureGitFailure::Stopped),
                Err(CaptureGitFailure::Stopped),
            ),
        ] {
            let (state, _) =
                state_from_answers(project.path(), project_answer, inside_answer).await;
            assert_eq!(state, None);
        }

        // A repository git refused in `.lpm`, where the project's query found
        // none, is `.lpm`'s own, so it's asked to be checked.
        let (refused, _) = state_from_answers(
            project.path(),
            Err(CaptureGitFailure::NoRepository),
            Err(CaptureGitFailure::Refused),
        )
        .await;
        let refused = refused.unwrap();
        assert!(refused.lpm_unasked, "{refused:?}");
        assert!(refused.unanswered.is_empty(), "{refused:?}");

        // Git in `.lpm` answered, so only the project's query went unanswered,
        // and outside a repository there was nothing for it to find.
        let (answered, _) = state_from_answers(
            project.path(),
            Err(CaptureGitFailure::Unavailable),
            Ok(CaptureGitFiles::default()),
        )
        .await;
        let answered = answered.unwrap();
        assert!(answered.unanswered.is_empty(), "{answered:?}");
        assert!(answered.kept_out());
    }

    #[tokio::test]
    async fn names_lpm_s_own_repository_when_git_there_doesn_t_answer() {
        let project = tempfile::tempdir().unwrap();
        repository_entry(&project.path().join(".lpm"));

        let (state, _) = state_from_answers(
            project.path(),
            Err(CaptureGitFailure::NoRepository),
            Err(CaptureGitFailure::Unavailable),
        )
        .await;

        let state = state.unwrap();
        assert_eq!(state.unanswered, vec![CaptureRepository::Lpm]);
        let warnings = warnings_for(Some(state), false);
        assert!(
            warnings
                .iter()
                .any(|warning| warning.starts_with("git didn't answer in .lpm")),
            "{warnings:?}"
        );
    }

    #[tokio::test]
    async fn names_each_query_a_repository_leaves_unanswered_even_when_neither_answers() {
        let project = tempfile::tempdir().unwrap();
        repository_entry(project.path());
        std::fs::create_dir(project.path().join(".lpm")).unwrap();

        // As for a repository another user owns, run as root.
        let (refused, _) = state_from_answers(
            project.path(),
            Err(CaptureGitFailure::Refused),
            Err(CaptureGitFailure::Refused),
        )
        .await;
        let refused = refused.unwrap();
        assert_eq!(refused.unanswered, vec![CaptureRepository::Project]);
        assert!(refused.lpm_unasked);
        let warnings = warnings_for(Some(refused), false);
        assert!(
            warnings.iter().any(|warning| warning
                .starts_with("git didn't answer for the project's repository (it couldn't run, took over 2 s, refused,")),
            "{warnings:?}"
        );

        let (slow, _) = state_from_answers(
            project.path(),
            Err(CaptureGitFailure::Unavailable),
            Err(CaptureGitFailure::Unavailable),
        )
        .await;
        let slow = slow.unwrap();
        assert_eq!(
            slow.unanswered,
            vec![CaptureRepository::Project, CaptureRepository::Lpm]
        );
        assert!(!slow.kept_out());
        let warnings = warnings_for(Some(slow), false);
        assert!(
            warnings
                .iter()
                .any(|warning| warning.starts_with("git didn't answer in .lpm")),
            "{warnings:?}"
        );
    }

    #[tokio::test]
    async fn takes_a_project_inside_a_repository_s_subdirectory_as_in_that_repository() {
        let repository = tempfile::tempdir().unwrap();
        repository_entry(repository.path());
        let project = repository.path().join("packages/app");
        std::fs::create_dir_all(project.join(".lpm")).unwrap();

        // Git didn't run, so the `.git` entries are what's known.
        let (state, _) = state_from_answers(
            &project,
            Err(CaptureGitFailure::Unavailable),
            Err(CaptureGitFailure::Refused),
        )
        .await;

        assert_eq!(state.unwrap().unanswered, vec![CaptureRepository::Project]);
    }

    #[tokio::test]
    async fn takes_whose_index_a_capture_is_in_from_the_name_git_gives_it() {
        let project = tempfile::tempdir().unwrap();
        // Git looks past an empty `.git` directory, whatever it holds.
        std::fs::create_dir_all(project.path().join(".lpm/.git")).unwrap();

        for (listed, own) in [
            ("inspector.db", true),
            (".lpm/inspector.db", false),
            ("apps/web/.lpm/inspector.db", false),
        ] {
            let (state, _) = state_from_answers(
                project.path(),
                Err(CaptureGitFailure::Unavailable),
                Ok(files(&[listed], &[])),
            )
            .await;
            let state = state.unwrap();
            let (lpm_tracked, project_tracked) = if own {
                (names(&["inspector.db"]), Vec::new())
            } else {
                (Vec::new(), names(&[listed]))
            };
            assert_eq!(
                (state.lpm_tracked, state.project_tracked),
                (lpm_tracked, project_tracked),
                "{listed}"
            );
        }
    }

    #[tokio::test]
    async fn names_lpm_unanswered_where_git_there_stops_short_of_the_project_s_repository() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join(".lpm")).unwrap();

        // As at a filesystem boundary between the project and `.lpm`.
        for inside in [CaptureGitFailure::Stopped, CaptureGitFailure::NoRepository] {
            let (state, _) =
                state_from_answers(project.path(), Ok(CaptureGitFiles::default()), Err(inside))
                    .await;

            let state = state.unwrap();
            assert_eq!(state.unanswered, vec![CaptureRepository::Lpm]);
            assert!(!state.lpm_unasked);
            assert!(!state.kept_out());
            let warnings = warnings_for(Some(state), false);
            assert!(
                warnings.iter().any(|warning| warning
                    == "git didn't answer in .lpm (it couldn't run, took over 2 s, or stopped \
                        short of the project's repository, as at a filesystem boundary or a \
                        broken .git file), so check that git ignores and doesn't track \
                        .lpm/inspector.db*"),
                "{warnings:?}"
            );
        }
    }

    #[tokio::test]
    async fn reads_the_git_entries_where_git_stops_short_of_the_project_s_repository() {
        let repository = tempfile::tempdir().unwrap();
        repository_entry(repository.path());
        let project = repository.path().join("app");
        std::fs::create_dir_all(project.join(".lpm")).unwrap();

        let (state, _) = state_from_answers(
            &project,
            Err(CaptureGitFailure::Stopped),
            Err(CaptureGitFailure::Stopped),
        )
        .await;

        assert_eq!(
            state.unwrap().unanswered,
            vec![CaptureRepository::Project, CaptureRepository::Lpm]
        );
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(outside.path().join(".lpm")).unwrap();
        let (state, _) = state_from_answers(
            outside.path(),
            Err(CaptureGitFailure::Stopped),
            Err(CaptureGitFailure::Stopped),
        )
        .await;
        assert_eq!(state, None);
    }

    #[tokio::test]
    async fn asks_for_a_check_where_a_broken_git_file_stops_git_inside_a_repository() {
        let repository = capture_project(&["app/.lpm/inspector.db"]);
        git(repository.path(), &["add", "app/.lpm/inspector.db"]);
        let project = repository.path().join("app");
        for entry in ["not a pointer\n", "gitdir: \n", "gitdir: ../gone/.git\n"] {
            std::fs::write(project.join(".git"), entry).unwrap();

            let state = capture_git_state(&project).await.unwrap();

            assert_eq!(
                state.unanswered,
                vec![CaptureRepository::Project, CaptureRepository::Lpm],
                "{entry:?}"
            );
            let warnings = warnings_for(Some(state), false);
            assert!(!warnings[0].contains("git ignores it"), "{entry:?}");
            assert!(
                warnings[1].contains("a broken .git file"),
                "{entry:?}: {warnings:?}"
            );
        }
    }

    #[tokio::test]
    async fn says_nothing_of_git_for_an_lpm_git_entry_git_stops_at_or_looks_past() {
        for entry in ["gitdir: ../gone/.git\n", "HEAD only"] {
            let project = tempfile::tempdir().unwrap();
            let lpm_git = project.path().join(".lpm/.git");
            std::fs::create_dir_all(lpm_git.parent().unwrap()).unwrap();
            std::fs::write(project.path().join(".lpm/inspector.db"), b"x").unwrap();
            if entry == "HEAD only" {
                head_only_entry(&project.path().join(".lpm"));
            } else {
                std::fs::write(&lpm_git, entry).unwrap();
            }

            let state = capture_git_state(project.path()).await;

            assert_eq!(state, None, "{entry:?}");
            assert!(
                !warnings_for(state, false)[0].contains("git ignores it"),
                "{entry:?}"
            );
        }
    }

    #[tokio::test]
    async fn takes_lpm_for_a_repository_of_its_own_where_git_refused_or_couldn_t_run_there() {
        let project = tempfile::tempdir().unwrap();
        repository_entry(&project.path().join(".lpm"));

        for (inside, unanswered) in [
            (
                CaptureGitFailure::Unavailable,
                Some((vec![CaptureRepository::Lpm], false)),
            ),
            (CaptureGitFailure::Refused, Some((Vec::new(), true))),
            (CaptureGitFailure::Stopped, None),
            (CaptureGitFailure::NoRepository, None),
        ] {
            let (state, _) = state_from_answers(
                project.path(),
                Err(CaptureGitFailure::NoRepository),
                Err(inside),
            )
            .await;
            assert_eq!(
                state.map(|state| (state.unanswered, state.lpm_unasked)),
                unanswered
            );
        }
    }

    #[tokio::test]
    async fn asks_for_a_check_of_an_lpm_repository_git_refuses_outside_any_project_repository() {
        let project = tempfile::tempdir().unwrap();
        let lpm_dir = project.path().join(".lpm");
        std::fs::create_dir(&lpm_dir).unwrap();
        git(&lpm_dir, &["init", "--quiet"]);
        std::fs::write(lpm_dir.join("inspector.db"), b"x").unwrap();
        git(&lpm_dir, &["add", "inspector.db"]);
        // A repository whose format git doesn't know, which it refuses.
        git(&lpm_dir, &["config", "core.repositoryformatversion", "1"]);
        git(&lpm_dir, &["config", "extensions.lpmUnknown", "true"]);

        let state = capture_git_state(project.path()).await;

        let warnings = warnings_for(state, false);
        assert!(!warnings[0].contains("git ignores it"), "{warnings:?}");
        assert!(
            warnings.iter().any(|warning| warning
                == "git couldn't be asked about .lpm, so check that git ignores and doesn't \
                    track inspector.db*"),
            "{warnings:?}"
        );
    }

    #[tokio::test]
    async fn says_nothing_of_git_for_a_project_whose_own_git_file_points_nowhere_outside_any_repository()
     {
        for entry in ["gitdir: ../gone/.git\n", "gitdir: \n", "not a pointer\n"] {
            let project = tempfile::tempdir().unwrap();
            std::fs::create_dir(project.path().join(".lpm")).unwrap();
            std::fs::write(project.path().join(".lpm/inspector.db"), b"x").unwrap();
            std::fs::write(project.path().join(".git"), entry).unwrap();

            assert_eq!(capture_git_state(project.path()).await, None, "{entry:?}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn says_nothing_of_git_for_a_project_whose_own_git_file_it_can_t_read_outside_any_repository()
     {
        use std::os::unix::fs::PermissionsExt as _;

        if lpm_common::current_uid() == 0 {
            return;
        }
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join(".lpm")).unwrap();
        let git_file = project.path().join(".git");
        std::fs::write(&git_file, "gitdir: elsewhere\n").unwrap();
        std::fs::set_permissions(&git_file, std::fs::Permissions::from_mode(0o000)).unwrap();

        let state = capture_git_state(project.path()).await;

        std::fs::set_permissions(&git_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(state, None);
    }

    /// Makes `directory/.git` a git directory as `git init` leaves one:
    /// `HEAD`, `objects` and `refs`.
    fn repository_entry(directory: &Path) {
        for name in ["objects", "refs/heads"] {
            std::fs::create_dir_all(directory.join(".git").join(name)).unwrap();
        }
        std::fs::write(directory.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    }

    /// Makes `directory/.git` a directory holding only `HEAD`, which git
    /// looks past.
    fn head_only_entry(directory: &Path) {
        std::fs::create_dir_all(directory.join(".git")).unwrap();
        std::fs::write(directory.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    }

    #[tokio::test]
    async fn keeps_what_one_query_confirms_when_the_other_doesn_t_answer_in_time() {
        let project = tempfile::tempdir().unwrap();
        repository_entry(project.path());
        std::fs::create_dir(project.path().join(".lpm")).unwrap();

        let (tracked, _) = state_from_answers(
            project.path(),
            Ok(files(&[".lpm/inspector.db"], &[])),
            Err(CaptureGitFailure::Unavailable),
        )
        .await;
        let (quiet, _) = state_from_answers(
            project.path(),
            Err(CaptureGitFailure::Unavailable),
            Ok(CaptureGitFiles::default()),
        )
        .await;

        let tracked = tracked.unwrap();
        assert_eq!(tracked.project_tracked, names(&[".lpm/inspector.db"]));
        let warnings = warnings_for(Some(tracked), false);
        assert!(warnings[0].ends_with(")"), "{warnings:?}");
        assert!(
            warnings.iter().any(
                |warning| warning.starts_with("git tracks '.lpm/inspector.db'")
                    && warning.contains("git rm --cached")
            ),
            "{warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|warning| warning.starts_with("git didn't answer in .lpm")),
            "{warnings:?}"
        );
        let quiet = warnings_for(quiet, false);
        assert!(!quiet[0].contains("git ignores it"), "{quiet:?}");
        assert!(
            quiet.iter().any(
                |warning| warning.starts_with("git didn't answer for the project's repository")
            )
        );
    }

    #[tokio::test]
    async fn reports_what_git_in_lpm_finds_tracked_when_the_project_s_query_doesn_t_answer() {
        let project = tempfile::tempdir().unwrap();
        repository_entry(project.path());
        std::fs::create_dir(project.path().join(".lpm")).unwrap();

        let (state, _) = state_from_answers(
            project.path(),
            Err(CaptureGitFailure::Unavailable),
            Ok(files(&["Packages/App/.lpm/inspector.db"], &[])),
        )
        .await;

        let state = state.unwrap();
        assert_eq!(
            state.project_tracked,
            names(&["Packages/App/.lpm/inspector.db"])
        );
        assert_eq!(state.unanswered, vec![CaptureRepository::Project]);
        assert!(state.project_tracked_from_top);
        let warnings = warnings_for(Some(state), false);
        // Git in `.lpm` names the file from the repository's top, which may
        // spell the project's directory otherwise than the disk.
        let command = "`git rm --cached -- \":(top,literal)Packages/App/.lpm/inspector.db\"`";
        assert!(
            warnings.iter().any(
                |warning| warning.starts_with("git tracks '.lpm/inspector.db'")
                    && warning.contains(command)
            ),
            "{warnings:?}"
        );

        let (own, _) = state_from_answers(
            project.path(),
            Err(CaptureGitFailure::Unavailable),
            Ok(files(&["inspector.db"], &[])),
        )
        .await;

        let own = own.unwrap();
        assert!(own.project_tracked.is_empty(), "{own:?}");
        assert_eq!(own.lpm_tracked, names(&["inspector.db"]));
    }

    #[test]
    fn a_review_says_whether_a_tunnel_run_can_make_the_database_owner_only() {
        assert_eq!(review_warning(false, false), None);
        assert_eq!(review_warning(false, true), None);
        assert!(
            review_warning(true, false)
                .unwrap()
                .ends_with("makes it owner-only where file modes keep other users out")
        );
        let shared = review_warning(true, true).unwrap();
        assert!(
            shared.contains("its volume ignores ownership")
                && !shared.contains("makes it owner-only"),
            "{shared}"
        );
    }

    fn warnings_for(state: Option<CaptureGitState>, ignore_file_skipped: bool) -> Vec<String> {
        capture_warnings(state.as_ref(), ignore_file_skipped, CaptureStore::OwnerOnly)
    }

    fn state(
        project_tracked: &[&str],
        lpm_tracked: &[&str],
        unignored: &[&str],
    ) -> CaptureGitState {
        CaptureGitState {
            project_tracked: names(project_tracked),
            project_tracked_from_top: false,
            lpm_tracked: names(lpm_tracked),
            around_tracked: Vec::new(),
            unignored: names(unignored),
            lpm_unasked: false,
            unanswered: Vec::new(),
        }
    }

    #[test]
    fn says_git_ignores_captures_only_when_every_query_says_so() {
        assert!(warnings_for(Some(state(&[], &[], &[])), false)[0].ends_with("; git ignores it"));
        for unconfirmed in [
            None,
            Some(CaptureGitState {
                lpm_unasked: true,
                unanswered: Vec::new(),
                ..state(&[], &[], &[])
            }),
            Some(state(&[".lpm/inspector.db"], &[], &[])),
            Some(state(&[], &["inspector.db"], &[])),
            Some(state(&[], &[], &["inspector.db-wal"])),
            Some(CaptureGitState {
                unanswered: vec![CaptureRepository::Project],
                ..state(&[], &[], &[])
            }),
            Some(CaptureGitState {
                unanswered: vec![CaptureRepository::Lpm],
                ..state(&[], &[], &[])
            }),
        ] {
            assert!(
                !warnings_for(unconfirmed.clone(), false)[0].contains("git ignores it"),
                "{unconfirmed:?}"
            );
        }
    }

    #[test]
    fn says_when_git_couldnt_be_asked_about_lpm() {
        let warnings = warnings_for(
            Some(CaptureGitState {
                lpm_unasked: true,
                unanswered: Vec::new(),
                ..state(&[], &[], &[])
            }),
            false,
        );

        assert_eq!(warnings.len(), 2);
        assert!(warnings[1].starts_with("git couldn't be asked about .lpm"));
        assert_eq!(warnings_for(Some(state(&[], &[], &[])), false).len(), 1);
        assert_eq!(warnings_for(None, false).len(), 1);
    }

    #[test]
    fn names_tracked_captures_and_the_command_that_stops_tracking_them() {
        let warnings = warnings_for(Some(state(&[".lpm/inspector.db"], &[], &[])), false);

        assert_eq!(warnings.len(), 2);
        assert_eq!(
            warnings[1],
            "git tracks '.lpm/inspector.db', so captures there can be committed and stay in \
             its history; run `git rm --cached -- .lpm/inspector.db`, commit, and rotate any \
             credentials they held"
        );
    }

    #[test]
    fn advises_on_captures_git_neither_tracks_nor_ignores() {
        let added = warnings_for(Some(state(&[], &[], &["inspector.db-wal"])), false);
        let replaced = warnings_for(Some(state(&[], &[], &["inspector.db-wal"])), true);

        assert_eq!(
            added[1],
            "git doesn't ignore '.lpm/inspector.db-wal'; end .lpm/.gitignore with `*`, so git \
             ignores all of .lpm"
        );
        assert_eq!(
            replaced[1],
            "git doesn't ignore '.lpm/inspector.db-wal'; replace .lpm/.gitignore, which git \
             doesn't read as a file of the project's, with a file that holds `*`, so git ignores \
             all of .lpm"
        );
    }

    #[test]
    fn reports_a_capture_database_it_cant_open_yet_as_busy_with_its_own_advice() {
        let error = inspector_open_error(lpm_inspect::db::OpenError::Files(std::io::Error::new(
            std::io::ErrorKind::ResourceBusy,
            "inspector.db is open to other users, and another process has it open; retry",
        )));

        let LpmError::Io(error) = error else {
            panic!("{error:?}");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::ResourceBusy);
        assert_eq!(
            error.to_string(),
            "failed to open this project's .lpm/inspector.db: inspector.db is open to other \
             users, and another process has it open; retry"
        );
    }

    #[test]
    fn the_capture_warning_says_when_the_filesystem_leaves_captures_open_to_others() {
        let open = capture_warnings(None, false, CaptureStore::OpenToOthers);
        let owner_only = capture_warnings(None, false, CaptureStore::OwnerOnly);

        assert!(
            open[0].contains(
                "(open to other users, as this filesystem's file modes don't keep them out)"
            ),
            "{open:?}"
        );
        assert!(!open[0].contains("owner-only"), "{open:?}");
        assert!(owner_only[0].contains("(owner-only on Unix; project ACLs on Windows)"));
    }

    #[tokio::test]
    async fn reports_a_failed_clear_as_a_write() {
        let project = tempfile::tempdir().unwrap();
        let db = lpm_inspect::db::InspectorDb::open(project.path()).unwrap();
        rusqlite::Connection::open(project.path().join(".lpm/inspector.db"))
            .unwrap()
            .execute_batch("DROP TABLE requests_fts;")
            .unwrap();

        let error = clear_captures(&db).await.unwrap_err();

        assert_eq!(error.error_code(), "io");
        assert!(
            error
                .to_string()
                .contains("failed to clear .lpm/inspector.db: no such table: requests_fts"),
            "{error}"
        );
    }

    #[test]
    fn reports_inspector_database_reads_as_disk_errors() {
        let error = inspector_query_error("database disk image is malformed");

        assert_eq!(error.error_code(), "io");
        assert!(
            error
                .to_string()
                .contains("failed to read .lpm/inspector.db: database disk image is malformed")
        );
    }

    #[test]
    fn reports_inspector_database_writes_as_disk_errors() {
        let error = inspector_write_error("commit captures to .lpm/inspector.db", "disk I/O error");

        assert_eq!(error.error_code(), "io");
        assert!(
            error
                .to_string()
                .contains("failed to commit captures to .lpm/inspector.db: disk I/O error")
        );
    }

    #[test]
    fn lists_at_most_five_names_quoted() {
        let many: Vec<String> = (0..7)
            .map(|index| format!(".lpm/inspector.db{index}"))
            .collect();

        assert_eq!(
            listed(&many),
            "'.lpm/inspector.db0', '.lpm/inspector.db1', '.lpm/inspector.db2', \
             '.lpm/inspector.db3', '.lpm/inspector.db4' and 2 more"
        );
    }

    #[test]
    fn lists_names_with_other_characters_only_by_count() {
        assert_eq!(
            listed(&names(&[
                ".lpm/inspector.db",
                ".lpm/inspector.db\u{202e}bd.x",
                ".lpm/it\u{2019}s.db",
            ])),
            "'.lpm/inspector.db' and 2 more"
        );
        assert_eq!(listed(&names(&[".lpm/inspector db"])), "1 capture file");
        assert_eq!(
            listed(&names(&[".lpm/inspector db", ".lpm/inspector\u{200b}.db"])),
            "2 capture files"
        );
    }

    /// The patterns for the capture names in `directory`, as the command
    /// quotes them.
    fn quoted_capture_patterns(magic: &str, directory: &str) -> String {
        ["[iI]", "\u{131}"]
            .into_iter()
            .flat_map(|i| ["[sS]", "\u{17F}"].map(|s| (i, s)))
            .map(|(i, s)| {
                format!("\":({magic}){directory}{i}[nN]{s}[pP][eE][cC][tT][oO][rR].[dD][bB]*\"")
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn untracks_listed_names_or_the_capture_names_in_their_directories_past_the_list() {
        let names = |count: usize, prefix: &str| -> Vec<String> {
            (0..count)
                .map(|index| format!("{prefix}inspector.db{index}"))
                .collect()
        };

        assert_eq!(
            untrack_command(
                &names(5, ".lpm/"),
                untrack_prefix(CaptureRepository::Project),
                NamedFrom::Here
            ),
            "git rm --cached -- .lpm/inspector.db0 .lpm/inspector.db1 \
             .lpm/inspector.db2 .lpm/inspector.db3 .lpm/inspector.db4"
        );
        let mut respelled = names(5, ".lpm/");
        respelled.push("../DIR/.lpm/inspector.db".into());
        assert_eq!(
            untrack_command(
                &respelled,
                untrack_prefix(CaptureRepository::Project),
                NamedFrom::Here
            ),
            format!(
                "git rm --cached --ignore-unmatch -- {} {}",
                quoted_capture_patterns("glob", "../DIR/.lpm/"),
                quoted_capture_patterns("glob", ".lpm/")
            )
        );
        assert_eq!(
            untrack_command(
                &names(6, ""),
                untrack_prefix(CaptureRepository::Lpm),
                NamedFrom::Here
            ),
            format!(
                "git -C .lpm rm --cached --ignore-unmatch -- {}",
                quoted_capture_patterns("glob", "")
            )
        );
        assert_eq!(
            untrack_command(
                &names(6, "A/.lpm/"),
                untrack_prefix(CaptureRepository::Project),
                NamedFrom::Top
            ),
            format!(
                "git rm --cached --ignore-unmatch -- {}",
                quoted_capture_patterns("top,glob", "A/.lpm/")
            )
        );
    }

    #[test]
    fn untracks_a_name_by_itself_only_where_every_shell_reads_it_alike() {
        for name in [
            "in\u{17F}pector.db",
            "inspector db",
            "inspector\u{2019}.db",
            "inspector[1]*.db",
        ] {
            assert_eq!(
                untrack_command(
                    &names(&["inspector.db", name]),
                    untrack_prefix(CaptureRepository::Lpm),
                    NamedFrom::Here
                ),
                format!("git -C .lpm rm --cached -- inspector.db \":(literal){name}\""),
                "{name:?}"
            );
        }
        for name in [
            "inspector\u{201d}.db",
            "!'$(touch x)'.db",
            "inspector\".db",
            "%PATH%.db",
            "inspector\u{1b}[2J.db",
            "",
        ] {
            assert_eq!(
                untrack_command(
                    &names(&["inspector.db", name]),
                    untrack_prefix(CaptureRepository::Lpm),
                    NamedFrom::Here
                ),
                format!(
                    "git -C .lpm rm --cached --ignore-unmatch -- {}",
                    quoted_capture_patterns("glob", "")
                ),
                "{name:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn tells_an_lpm_gitignore_git_skips_from_one_it_reads() {
        let project = tempfile::tempdir().unwrap();
        let lpm_dir = project.path().join(".lpm");
        std::fs::create_dir(&lpm_dir).unwrap();
        assert!(!ignore_file_git_skips(project.path()));

        std::fs::write(lpm_dir.join(".gitignore"), "skills/\n").unwrap();
        assert!(!ignore_file_git_skips(project.path()));

        std::fs::remove_file(lpm_dir.join(".gitignore")).unwrap();
        std::fs::create_dir(lpm_dir.join(".gitignore")).unwrap();
        assert!(ignore_file_git_skips(project.path()));

        std::fs::remove_dir(lpm_dir.join(".gitignore")).unwrap();
        std::os::unix::fs::symlink(project.path().join("elsewhere"), lpm_dir.join(".gitignore"))
            .unwrap();
        assert!(ignore_file_git_skips(project.path()));
    }

    #[test]
    fn lists_a_conflicted_capture_file_once() {
        let files = parse_capture_git_files(
            b"M inspector.db\0M inspector.db\0M inspector.db\0? inspector.db-wal\0",
        );

        assert_eq!(files.tracked, names(&["inspector.db"]));
        assert_eq!(files.unignored, names(&["inspector.db-wal"]));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn gives_up_on_a_slow_repository_and_stops_its_git() {
        let directory = tempfile::tempdir().unwrap();
        let pid_file = directory.path().join("pid");
        let started = std::time::Instant::now();
        let mut command = tokio::process::Command::new("sh");
        command
            .arg("-c")
            .arg("echo $$ > \"$1\"; exec sleep 5")
            .arg("sh")
            .arg(&pid_file);

        let state = capture_git_output(command, std::time::Duration::from_millis(300)).await;

        assert_eq!(state, Err(CaptureGitFailure::Unavailable));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        let pid = std::fs::read_to_string(&pid_file).unwrap();
        let stopped = |pid: &str| {
            let output = std::process::Command::new("ps")
                .args(["-o", "stat=", "-p", pid.trim()])
                .output()
                .unwrap();
            let status = String::from_utf8_lossy(&output.stdout);
            // Gone, or killed and not yet reaped.
            status.trim().is_empty() || status.trim_start().starts_with('Z')
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !stopped(&pid) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(stopped(&pid), "the slow command is still running");
    }

    #[test]
    fn non_interactive_tunnel_auth_output_never_contains_the_secret() {
        let output = tunnel_auth_header_summary("super-secret", false);

        assert!(!output.contains("super-secret"));
        assert!(!output.contains("http://"));
        assert!(!output.contains("https://"));
    }

    // ── Tunnel domain validation ──

    #[test]
    fn valid_tunnel_domains() {
        assert!(is_valid_tunnel_domain("acme-api.lpm.llc"));
        assert!(is_valid_tunnel_domain("my-app.lpm.fyi"));
        assert!(is_valid_tunnel_domain("a1b2c3.lpm.fyi"));
    }

    #[test]
    fn invalid_tunnel_domain_uppercase() {
        assert!(!is_valid_tunnel_domain("ACME.lpm.llc"));
    }

    #[test]
    fn invalid_tunnel_domain_leading_hyphen() {
        assert!(!is_valid_tunnel_domain("-bad.lpm.llc"));
    }

    #[test]
    fn invalid_tunnel_domain_trailing_hyphen() {
        assert!(!is_valid_tunnel_domain("bad-.lpm.llc"));
    }

    #[test]
    fn tunnel_request_line_renders_method_path_status_and_duration() {
        lpm_common::color::set_enabled(false);
        let webhook = lpm_tunnel::webhook::CapturedWebhook {
            id: "req_1".to_string(),
            timestamp: "2026-05-31T00:00:00Z".to_string(),
            method: "POST".to_string(),
            path: "/hooks/stripe".to_string(),
            request_headers: std::collections::HashMap::new(),
            request_body: Vec::new(),
            response_status: 201,
            response_headers: std::collections::HashMap::new(),
            response_body: Vec::new(),
            duration_ms: 42,
            provider: None,
            summary: String::new(),
            signature_diagnostic: None,
            auto_acked: false,
            response_body_incomplete: false,
        };

        assert_eq!(
            format_tunnel_request(&webhook).to_string(),
            "  → POST /hooks/stripe 201 42ms"
        );
    }

    #[test]
    fn tunnel_status_formatter_plain_content_is_stable() {
        assert_eq!(
            console::strip_ansi_codes(&style_http_status(200)).into_owned(),
            "200"
        );
        assert_eq!(
            console::strip_ansi_codes(&style_http_status(404)).into_owned(),
            "404"
        );
        assert_eq!(
            console::strip_ansi_codes(&style_http_status(500)).into_owned(),
            "500"
        );
    }

    #[test]
    fn tunnel_log_entry_formats_as_slim_detail_row() {
        lpm_common::color::set_enabled(false);
        let entry = lpm_tunnel::webhook_log::WebhookLogEntry {
            id: "wh_1".to_string(),
            ts: "2026-05-31T12:34:56Z".to_string(),
            method: "POST".to_string(),
            path: "/hooks".to_string(),
            status: 500,
            ms: 37,
            provider: Some("Stripe".to_string()),
            summary: "Stripe: payment".to_string(),
            req_size: 10,
            res_size: 20,
        };

        assert_eq!(
            console::strip_ansi_codes(format_tunnel_log_entry(Some(2), &entry, true).as_ref())
                .into_owned(),
            "  #2   POST /hooks                              500  37ms  Stripe: payment"
        );
    }

    #[test]
    fn tunnel_footer_names_open_and_quit_keys() {
        lpm_common::color::set_enabled(false);

        assert_eq!(
            format_tunnel_footer(true).to_string(),
            "  press o to open inspector, q to quit"
        );
        assert_eq!(format_tunnel_footer(false).to_string(), "  press q to quit");
    }

    #[test]
    fn tunnel_controls_map_keys_to_actions() {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

        assert_eq!(
            tunnel_control_from_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE)),
            TunnelControl::Quit
        );
        assert_eq!(
            tunnel_control_from_key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::NONE)),
            TunnelControl::OpenInspector
        );
        assert_eq!(
            tunnel_control_from_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            TunnelControl::Quit
        );
        assert_eq!(
            tunnel_control_from_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            TunnelControl::Ignore
        );
    }

    #[cfg(unix)]
    #[test]
    fn recorded_owner_state_tells_running_reused_and_exited_recorders_apart() {
        use lpm_inspect::db::OwnerState;

        let pid = std::process::id();
        let identity = lpm_runner::ports::process_identity_for_pid(pid).unwrap();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let child_identity = lpm_runner::ports::process_identity_for_pid(child.id()).unwrap();
        let child_running = recorded_owner_state(child.id(), child_identity.as_str());
        child.kill().unwrap();
        child.wait().unwrap();

        assert_eq!(
            recorded_owner_state(pid, identity.as_str()),
            OwnerState::Running
        );
        assert_eq!(
            recorded_owner_state(pid, "an earlier process given this pid"),
            OwnerState::Gone
        );
        assert_eq!(child_running, OwnerState::Running);
        assert_eq!(
            recorded_owner_state(child.id(), child_identity.as_str()),
            OwnerState::Gone
        );
    }

    /// The terminal side of a fresh pseudo-terminal, closed on drop.
    #[cfg(unix)]
    struct PseudoTerminal {
        controller: std::os::fd::OwnedFd,
        terminal: std::os::fd::OwnedFd,
    }

    #[cfg(unix)]
    impl PseudoTerminal {
        fn open() -> Self {
            use std::os::fd::FromRawFd;
            // SAFETY: each call is checked, and each returned fd is owned once.
            unsafe {
                let controller = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
                assert!(controller >= 0, "{}", std::io::Error::last_os_error());
                let controller = std::os::fd::OwnedFd::from_raw_fd(controller);
                let raw = std::os::fd::AsRawFd::as_raw_fd(&controller);
                assert_eq!(libc::grantpt(raw), 0);
                assert_eq!(libc::unlockpt(raw), 0);
                let name = libc::ptsname(raw);
                assert!(!name.is_null());
                let terminal = libc::open(name, libc::O_RDWR | libc::O_NOCTTY);
                assert!(terminal >= 0, "{}", std::io::Error::last_os_error());
                Self {
                    controller,
                    terminal: std::os::fd::OwnedFd::from_raw_fd(terminal),
                }
            }
        }

        fn attributes(&self) -> libc::termios {
            let mut attributes = std::mem::MaybeUninit::<libc::termios>::uninit();
            // SAFETY: tcgetattr initializes `attributes` when it returns 0.
            unsafe {
                assert_eq!(
                    libc::tcgetattr(
                        std::os::fd::AsRawFd::as_raw_fd(&self.terminal),
                        attributes.as_mut_ptr()
                    ),
                    0
                );
                attributes.assume_init()
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn tunnel_key_mode_reads_single_keys_but_keeps_newlines_returning_the_carriage() {
        let pty = PseudoTerminal::open();
        let before = pty.attributes();
        assert_ne!(before.c_oflag & libc::OPOST, 0);
        assert_ne!(before.c_lflag & libc::ICANON, 0);

        let guard =
            TunnelKeyModeGuard::enter_on(std::os::fd::AsRawFd::as_raw_fd(&pty.terminal)).unwrap();
        let during = pty.attributes();
        drop(guard);
        let after = pty.attributes();

        assert_eq!(during.c_lflag & (libc::ICANON | libc::ECHO), 0);
        assert_eq!(
            during.c_oflag & (libc::OPOST | libc::ONLCR),
            libc::OPOST | libc::ONLCR,
            "request lines printed while keys are read must still return the carriage"
        );
        assert_ne!(
            during.c_lflag & libc::ISIG,
            0,
            "Ctrl+C must still interrupt"
        );
        // The kernel sets PENDIN itself when canonical mode comes back on.
        assert_eq!(
            (after.c_lflag & !libc::PENDIN, after.c_oflag, after.c_iflag),
            (
                before.c_lflag & !libc::PENDIN,
                before.c_oflag,
                before.c_iflag
            )
        );
        drop(pty.controller);
    }

    #[test]
    fn replay_port_parser_rejects_values_outside_the_tcp_port_range() {
        for invalid in ["0", "-1", "70000"] {
            let error =
                parse_flag_u16(&["--port".to_string(), invalid.to_string()], "--port", "-p")
                    .unwrap_err();
            assert!(
                error.to_string().contains("between 1 and 65535"),
                "unexpected error for {invalid}: {error}"
            );
        }
    }

    #[test]
    fn replay_port_parser_accepts_the_complete_tcp_port_range() {
        assert_eq!(
            parse_flag_u16(&["--port=1".to_string()], "--port", "-p").unwrap(),
            Some(1)
        );
        assert_eq!(
            parse_flag_u16(&["-p".to_string(), "65535".to_string()], "--port", "-p").unwrap(),
            Some(65535)
        );
    }

    #[test]
    fn local_action_validation_rejects_missing_and_unknown_flags() {
        let missing = validate_local_action_args("inspect", &["--last".to_string()]).unwrap_err();
        assert!(missing.to_string().contains("requires a value"));

        let unknown =
            validate_local_action_args("inspect", &["--not-a-real-flag".to_string()]).unwrap_err();
        assert!(unknown.to_string().contains("not valid"));
    }

    #[test]
    fn local_action_validation_preserves_replay_last_without_a_value() {
        validate_local_action_args(
            "replay",
            &[
                "--last".to_string(),
                "--port".to_string(),
                "4000".to_string(),
            ],
        )
        .unwrap();
    }

    #[test]
    fn active_dev_target_selection_requires_exactly_one_session() {
        let session = |port| lpm_runner::dev_session::ActiveDevSession {
            lpm_pid: 1,
            owner_pid: Some(2),
            project_dir: std::path::PathBuf::from(format!("/project-{port}")),
            service: None,
            target: lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, port),
        };

        let found = |sessions: Vec<_>, complete| lpm_runner::dev_session::ActiveSessions {
            sessions,
            complete,
        };

        let none = select_active_target(&found(vec![], true)).unwrap_err();
        assert!(none.to_string().contains("no active `lpm dev` endpoint"));

        let one = select_active_target(&found(vec![session(5173)], true)).unwrap();
        assert_eq!(one.port, 5173);

        let multiple =
            select_active_target(&found(vec![session(5173), session(5174)], true)).unwrap_err();
        assert!(multiple.to_string().contains("multiple active"));
        assert!(multiple.to_string().contains("5173, 5174"));
    }

    #[test]
    fn an_incomplete_scan_never_picks_the_one_verified_session_to_share() {
        let session = lpm_runner::dev_session::ActiveDevSession {
            lpm_pid: 1,
            owner_pid: Some(2),
            project_dir: std::path::PathBuf::from("/project"),
            service: None,
            target: lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, 5173),
        };
        let uncertain = lpm_runner::dev_session::ActiveSessions {
            sessions: vec![session],
            complete: false,
        };

        let error = select_active_target(&uncertain).unwrap_err();

        assert!(
            error.to_string().contains("could not verify every running"),
            "{error}"
        );
        assert_eq!(observer_replay_target(&uncertain).port, 0);
    }

    #[test]
    fn inspector_observer_uses_the_only_active_dev_target() {
        let session = |port| lpm_runner::dev_session::ActiveDevSession {
            lpm_pid: 1,
            owner_pid: Some(2),
            project_dir: std::path::PathBuf::from(format!("/project-{port}")),
            service: None,
            target: lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, port),
        };

        let found = |sessions| lpm_runner::dev_session::ActiveSessions {
            sessions,
            complete: true,
        };
        assert_eq!(observer_replay_target(&found(vec![])).port, 0);
        assert_eq!(
            observer_replay_target(&found(vec![session(5173)])).port,
            5173
        );
        assert_eq!(
            observer_replay_target(&found(vec![session(5173), session(5174)])).port,
            0
        );
    }

    #[test]
    fn explicit_tunnel_target_rejects_port_zero() {
        let error = resolve_local_target(Some(0)).unwrap_err();
        assert!(error.to_string().contains("between 1 and 65535"));
    }

    #[test]
    fn tunnel_ready_json_preserves_the_complete_local_endpoint() {
        let session = lpm_tunnel::TunnelSession {
            tunnel_url: "https://acme.lpm.fyi".to_string(),
            domain: "acme.lpm.fyi".to_string(),
            session_id: "session-1".to_string(),
            local_port: 5173,
            plan: Some("pro".to_string()),
            base_domain: Some("lpm.fyi".to_string()),
            domain_kind: Some("account".to_string()),
            limits: None,
        };

        let output = tunnel_ready_json(
            &session,
            "http://[::1]:5173/app/",
            None,
            None,
            Some("http://127.0.0.1:4400/#token=redacted"),
            false,
        );

        assert_eq!(output["local_port"], 5173);
        assert_eq!(output["local_url"], "http://[::1]:5173/app/");
        insta::assert_json_snapshot!(output, @r###"
        {
          "success": true,
          "tunnel_url": "https://acme.lpm.fyi",
          "domain": "acme.lpm.fyi",
          "local_port": 5173,
          "local_url": "http://[::1]:5173/app/",
          "session_id": "session-1",
          "plan": "pro",
          "base_domain": "lpm.fyi",
          "domain_kind": "account",
          "limits": null,
          "usage": null,
          "tunnel_auth": null,
          "inspector_url": "http://127.0.0.1:4400/#token=redacted",
          "auto_ack": false
        }
        "###);
    }

    #[tokio::test]
    async fn numeric_tunnel_action_rejects_port_zero_before_starting() {
        let temp = tempfile::tempdir().unwrap();
        let error = run(
            &lpm_registry::RegistryClient::new(),
            "0",
            None,
            None,
            None,
            None,
            false,
            temp.path(),
            &[],
            false,
            true,
            None,
            false,
            None,
            None,
        )
        .await
        .unwrap_err();

        assert!(error.to_string().contains("between 1 and 65535"));
    }

    #[tokio::test]
    async fn inspect_ui_state_opens_the_selected_project_database() {
        let project = tempfile::tempdir().unwrap();
        let writer = lpm_inspect::state::InspectorState::with_db(
            3000,
            lpm_inspect::db::InspectorDb::open(project.path()).unwrap(),
        );
        let webhook = lpm_tunnel::webhook::CapturedWebhook {
            id: "selected-project".to_string(),
            timestamp: "2026-07-26T12:00:00Z".to_string(),
            method: "POST".to_string(),
            path: "/selected".to_string(),
            request_headers: std::collections::HashMap::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: std::collections::HashMap::new(),
            response_body: Vec::new(),
            duration_ms: 1,
            provider: None,
            summary: String::new(),
            signature_diagnostic: None,
            auto_acked: false,
            response_body_incomplete: false,
        };
        writer.push(webhook.clone()).await;
        writer.flush().await.unwrap();

        let observer = project_inspector_state(project.path(), false).unwrap();
        let mut observed = observer.get_all_persisted().await.unwrap();

        assert_eq!(
            observer.db().unwrap().db_path,
            project.path().join(".lpm/inspector.db")
        );
        assert_eq!(observed.len(), 1);
        assert_eq!(observed.pop().unwrap().id, webhook.id);
    }

    #[test]
    fn invalid_tunnel_domain_too_short() {
        assert!(!is_valid_tunnel_domain("ab.lpm.llc"));
    }

    #[test]
    fn invalid_tunnel_domain_too_long() {
        let long = "a".repeat(64);
        assert!(!is_valid_tunnel_domain(&format!("{long}.lpm.llc")));
    }

    #[test]
    fn tunnel_domain_as_long_as_an_account_url_is_left_to_the_registry() {
        let account_url = format!("{}-ab3k9mzq", "a".repeat(39));
        assert_eq!(account_url.len(), 48);
        assert!(is_valid_tunnel_domain(&format!("{account_url}.lpm.fyi")));
        assert!(is_valid_tunnel_domain(&format!(
            "{}.lpm.llc",
            "a".repeat(63)
        )));
    }

    #[test]
    fn invalid_tunnel_domain_no_base() {
        assert!(!is_valid_tunnel_domain("no-base"));
    }

    #[test]
    fn invalid_tunnel_domain_single_level_base() {
        // "acme.com" — base is "com" which has no dot
        assert!(!is_valid_tunnel_domain("acme.com"));
    }

    #[test]
    fn tunnel_detail_rows_match_slim_ready_block_spacing() {
        lpm_common::color::set_enabled(false);

        assert_eq!(
            format_tunnel_detail("public URL", "https://acme-api.lpm.fyi").to_string(),
            "    public URL  https://acme-api.lpm.fyi"
        );
        assert_eq!(
            format_tunnel_detail("inspector", "http://127.0.0.1:4512").to_string(),
            "    inspector   http://127.0.0.1:4512"
        );
        assert_eq!(
            format_tunnel_detail("session", "stripe-test").to_string(),
            "    session     stripe-test"
        );
    }

    #[test]
    fn tunnel_fields_and_multiline_blocks_cannot_inject_terminal_controls() {
        lpm_common::color::set_enabled(false);
        let malicious = "safe\nforged\rrewritten\u{8}\u{1b}[2J\u{1b}]52;c;AAAA\u{7}end";

        assert_eq!(
            format_tunnel_detail("session", malicious).to_string(),
            "    session     safe?forged?rewritten?end"
        );
        assert_eq!(
            format_untrusted_block_line("    ", malicious),
            "    safe?forged?rewritten?end"
        );
        assert_eq!(
            style_http_method_fragment(malicious).to_string(),
            "safe?forged?rewritten?end"
        );
    }

    #[test]
    fn tunnel_limit_summary_includes_account_and_relay_caps() {
        let limits = lpm_tunnel::TunnelLimitMetadata {
            max_concurrent: Some(1),
            request_rate_limit_per_minute: Some(4_000),
            per_ip_rate_limit_per_minute: Some(600),
            max_request_body_bytes: Some(10 * 1024 * 1024),
            max_custom_domains: Some(0),
            tunnel_auth_available: Some(false),
        };

        assert_eq!(
            tunnel_limit_summary(Some(&limits)).as_deref(),
            Some("1 tunnel · 4,000/min · 10 MiB body · 0 custom domains · 600/min/IP")
        );
    }

    #[test]
    fn tunnel_limit_summary_displays_unlimited_request_rate() {
        let limits = lpm_tunnel::TunnelLimitMetadata {
            max_concurrent: Some(3),
            request_rate_limit_per_minute: Some(20_000),
            per_ip_rate_limit_per_minute: Some(600),
            max_request_body_bytes: Some(100 * 1024 * 1024),
            max_custom_domains: Some(3),
            tunnel_auth_available: Some(true),
        };

        assert_eq!(
            tunnel_limit_summary(Some(&limits)).as_deref(),
            Some("3 tunnels · 20,000/min · 100 MiB body · 3 custom domains · 600/min/IP")
        );
    }

    #[test]
    fn http_tones_tell_each_method_and_status_class_apart() {
        let statuses = [101, 200, 204, 301, 304, 404, 422, 500, 502].map(HttpTone::of_status);
        let methods =
            ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"].map(HttpTone::of_method);

        assert_eq!(
            statuses,
            [
                HttpTone::Dim,
                HttpTone::Green,
                HttpTone::Green,
                HttpTone::Cyan,
                HttpTone::Cyan,
                HttpTone::Yellow,
                HttpTone::Yellow,
                HttpTone::Red,
                HttpTone::Red,
            ]
        );
        assert_eq!(
            methods,
            [
                HttpTone::Green,
                HttpTone::Blue,
                HttpTone::Yellow,
                HttpTone::Magenta,
                HttpTone::Red,
                HttpTone::Dim,
                HttpTone::Dim,
            ]
        );
    }

    #[test]
    fn tunnel_usage_summary_shows_hard_stop_and_overage() {
        let usage = lpm_tunnel::TunnelUsageMetadata {
            accepted_requests: Some(100_250),
            included_requests: Some(100_000),
            overage_requests: Some(250),
            overage_enabled: Some(true),
            ..Default::default()
        };
        assert_eq!(
            tunnel_usage_summary(Some(&usage)).as_deref(),
            Some("100,250 / 100,000 requests · 250 overage · overage on")
        );
    }

    // ── Flag parsing ──

    #[test]
    fn parse_flag_usize_long_form() {
        let args: Vec<String> = vec!["--last".into(), "25".into()];
        assert_eq!(parse_flag_usize(&args, "--last", "-n"), Some(25));
    }

    #[test]
    fn parse_flag_usize_short_form() {
        let args: Vec<String> = vec!["-n".into(), "10".into()];
        assert_eq!(parse_flag_usize(&args, "--last", "-n"), Some(10));
    }

    #[test]
    fn parse_flag_usize_equals_form() {
        let args: Vec<String> = vec!["--last=42".into()];
        assert_eq!(parse_flag_usize(&args, "--last", "-n"), Some(42));
    }

    #[test]
    fn parse_flag_usize_missing() {
        let args: Vec<String> = vec!["--filter".into(), "stripe".into()];
        assert_eq!(parse_flag_usize(&args, "--last", "-n"), None);
    }

    #[test]
    fn parse_flag_str_long_form() {
        let args: Vec<String> = vec!["--filter".into(), "stripe".into()];
        assert_eq!(parse_flag_str(&args, "--filter"), Some("stripe".into()));
    }

    #[test]
    fn parse_flag_str_equals_form() {
        let args: Vec<String> = vec!["--filter=github".into()];
        assert_eq!(parse_flag_str(&args, "--filter"), Some("github".into()));
    }

    #[test]
    fn parse_flag_str_missing() {
        let args: Vec<String> = vec!["--last".into(), "5".into()];
        assert_eq!(parse_flag_str(&args, "--filter"), None);
    }

    #[test]
    fn local_action_args_prepends_second_positional_before_trailing_args() {
        let args: Vec<String> = vec!["--port".into(), "4100".into()];
        assert_eq!(
            local_action_args(Some("3"), &args),
            vec!["3".to_string(), "--port".to_string(), "4100".to_string()]
        );
    }

    #[test]
    fn local_action_args_preserves_trailing_args_when_second_positional_missing() {
        let args: Vec<String> = vec!["--last".into(), "5".into()];
        assert_eq!(local_action_args(None, &args), args);
    }

    // ── Filter building ──

    #[test]
    fn build_filter_none_when_no_criteria() {
        assert!(build_filter(None, None).is_none());
    }

    #[test]
    fn build_filter_provider_only() {
        let filter = build_filter(Some("stripe"), None).unwrap();
        assert_eq!(filter.provider, Some("Stripe".to_string()));
        assert!(filter.status.is_none());
    }

    #[test]
    fn build_filter_status_class() {
        let filter = build_filter(None, Some("5xx")).unwrap();
        assert!(filter.provider.is_none());
        assert!(matches!(
            filter.status,
            Some(lpm_tunnel::webhook_log::StatusFilter::Class(5))
        ));
    }

    #[test]
    fn build_filter_status_exact() {
        let filter = build_filter(None, Some("404")).unwrap();
        assert!(matches!(
            filter.status,
            Some(lpm_tunnel::webhook_log::StatusFilter::Exact(404))
        ));
    }

    #[test]
    fn build_filter_status_error_alias() {
        let filter = build_filter(None, Some("error")).unwrap();
        assert!(matches!(
            filter.status,
            Some(lpm_tunnel::webhook_log::StatusFilter::Range(400, 599))
        ));
    }

    #[test]
    fn build_filter_provider_and_status() {
        let filter = build_filter(Some("github"), Some("2xx")).unwrap();
        assert_eq!(filter.provider, Some("Github".to_string()));
        assert!(matches!(
            filter.status,
            Some(lpm_tunnel::webhook_log::StatusFilter::Class(2))
        ));
    }

    #[tokio::test]
    async fn tunnel_review_helpers_mask_preexisting_captures_and_fail_closed() {
        let secret = "preexisting-tunnel-review-secret-4455";
        let patterns = lpm_common::secret_mask::PatternSet::build(&[
            lpm_common::secret_mask::SecretInput::value("WEBHOOK_SECRET", secret),
        ]);
        let protected = lpm_runner::script::ProjectMaskingState::Protected(Some(patterns));
        let fail_closed = lpm_runner::script::ProjectMaskingState::FailClosed {
            kind: lpm_runner::script::ProjectMaskingFailClosedKind::VaultUnavailableOrDamaged,
            reason: "damaged".into(),
        };

        let mut entries = vec![lpm_tunnel::webhook_log::WebhookLogEntry {
            id: "req-1".into(),
            ts: "2026-12-14T00:00:00Z".into(),
            method: "POST".into(),
            path: format!("/hook?token={secret}"),
            status: 200,
            ms: 12,
            provider: None,
            summary: format!("summary={secret}"),
            req_size: 10,
            res_size: 10,
        }];
        mask_webhook_log_entries(&mut entries, &protected);
        assert_eq!(entries[0].path, "/hook?token=[hidden:WEBHOOK_SECRET]");
        assert_eq!(entries[0].summary, "summary=[hidden:WEBHOOK_SECRET]");

        let mut fc_entries = vec![lpm_tunnel::webhook_log::WebhookLogEntry {
            id: "req-2".into(),
            ts: "2026-12-14T00:00:00Z".into(),
            method: "POST".into(),
            path: format!("/hook?token={secret}"),
            status: 200,
            ms: 12,
            provider: None,
            summary: format!("summary={secret}"),
            req_size: 10,
            res_size: 10,
        }];
        mask_webhook_log_entries(&mut fc_entries, &fail_closed);
        assert_eq!(
            fc_entries[0].path,
            lpm_inspect::mask::FAIL_CLOSED_CAPTURE_PLACEHOLDER
        );
        assert_eq!(
            fc_entries[0].summary,
            lpm_inspect::mask::FAIL_CLOSED_CAPTURE_PLACEHOLDER
        );

        let raw_webhook = lpm_tunnel::webhook::CapturedWebhook {
            id: "req-detail".into(),
            timestamp: "2026-12-14T00:00:00Z".into(),
            method: "POST".into(),
            path: format!("/detail?k={secret}"),
            request_headers: std::collections::HashMap::from([(
                "authorization".into(),
                format!("Bearer {secret}"),
            )]),
            request_body: format!("req={secret}").into_bytes(),
            response_status: 200,
            response_headers: std::collections::HashMap::new(),
            response_body: format!("res={secret}").into_bytes(),
            duration_ms: 5,
            provider: None,
            summary: format!("sum={secret}"),
            signature_diagnostic: None,
            auto_acked: false,
            response_body_incomplete: false,
        };
        let masked_detail = mask_captured_webhook_for_review(raw_webhook.clone(), &protected).await;
        assert_eq!(masked_detail.path, "/detail?k=[hidden:WEBHOOK_SECRET]");
        assert_eq!(
            masked_detail.request_headers["authorization"],
            "Bearer [hidden:WEBHOOK_SECRET]"
        );
        assert_eq!(masked_detail.request_body, b"req=[hidden:WEBHOOK_SECRET]");
        assert_eq!(masked_detail.response_body, b"res=[hidden:WEBHOOK_SECRET]");

        let redacted_detail = mask_captured_webhook_for_review(raw_webhook, &fail_closed).await;
        assert_eq!(
            redacted_detail.path,
            lpm_inspect::mask::FAIL_CLOSED_CAPTURE_PLACEHOLDER
        );
        assert_eq!(
            redacted_detail.request_body,
            lpm_inspect::mask::FAIL_CLOSED_CAPTURE_PLACEHOLDER.as_bytes()
        );
    }
}
