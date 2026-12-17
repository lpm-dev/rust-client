//! Managed session tunnel protocol, state model, and child-process supervisor.
//!
//! The macOS menu spawns `<lpm> internal-session-tunnel` as a managed child so
//! `lpm-sessions` stays free of Tokio, Keychain, and TLS linkage while reusing
//! the CLI's full relay, auth, secret-masking, and Inspector stack.

use lpm_common::LpmRoot;
use lpm_runner::dev_session::DevSessionId;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::io::{BufRead, BufReader, Read};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Hidden CLI subcommand that hosts one menubar-managed tunnel.
pub const INTERNAL_TUNNEL_ARGUMENT: &str = "internal-session-tunnel";
/// Upgrade URL shown when the relay rejects a tunnel with `plan_required`.
pub const PRICING_URL: &str = "https://lpm.dev/pricing";
/// Billing URL shown when the relay rejects a tunnel with `billing_inactive`.
pub const BILLING_URL: &str = "https://lpm.dev/dashboard/settings/billing";

const MAX_EVENT_LINE_BYTES: usize = 16 * 1024;

/// Single-line JSON events emitted over the private stdout pipe from
/// `lpm internal-session-tunnel` to the menubar process.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SessionTunnelEvent {
    Connecting,
    Ready {
        domain: String,
        tunnel_url: String,
        protected: bool,
        /// Token-bearing visitor URL when `protected` is true; kept in memory only.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access_url: Option<String>,
        /// Authenticated loopback Inspector URL (`http://127.0.0.1:<port>/#token=...`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        inspector_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        plan: Option<String>,
    },
    Stats {
        requests: u64,
        server_errors: u64,
        open_websockets: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        latest_error_id: Option<String>,
    },
    Reconnecting {
        message: String,
    },
    Error {
        code: String,
        message: String,
    },
    Stopped,
}

impl fmt::Debug for SessionTunnelEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connecting => f.write_str("Connecting"),
            Self::Ready {
                domain,
                tunnel_url,
                protected,
                access_url,
                inspector_url,
                plan,
            } => f
                .debug_struct("Ready")
                .field("domain", domain)
                .field("tunnel_url", tunnel_url)
                .field("protected", protected)
                .field("access_url", &access_url.as_ref().map(|_| "<redacted>"))
                .field(
                    "inspector_url",
                    &inspector_url.as_ref().map(|_| "<redacted>"),
                )
                .field("plan", plan)
                .finish(),
            Self::Stats {
                requests,
                server_errors,
                open_websockets,
                latest_error_id,
            } => f
                .debug_struct("Stats")
                .field("requests", requests)
                .field("server_errors", server_errors)
                .field("open_websockets", open_websockets)
                .field("latest_error_id", latest_error_id)
                .finish(),
            Self::Reconnecting { message } => f
                .debug_struct("Reconnecting")
                .field("message", message)
                .finish(),
            Self::Error { code, message } => f
                .debug_struct("Error")
                .field("code", code)
                .field("message", message)
                .finish(),
            Self::Stopped => f.write_str("Stopped"),
        }
    }
}

/// Classified failure surfaced in the Sessions popover when a tunnel cannot start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelFailure {
    UpgradeToPro {
        message: String,
        pricing_url: &'static str,
    },
    BillingInactive {
        message: String,
        billing_url: &'static str,
    },
    AuthRequired {
        message: String,
    },
    Other {
        message: String,
    },
}

impl TunnelFailure {
    pub fn classify(code: &str, raw_message: &str) -> Self {
        let message = lpm_common::sanitize_server_text(raw_message, 220);
        match code {
            "plan_required" => Self::UpgradeToPro {
                message: if message.is_empty() {
                    "Tunnels require an LPM Pro plan or a claimed organization domain.".to_string()
                } else {
                    message
                },
                pricing_url: PRICING_URL,
            },
            "billing_inactive" => Self::BillingInactive {
                message: if message.is_empty() {
                    "Your LPM billing subscription is inactive.".to_string()
                } else {
                    message
                },
                billing_url: BILLING_URL,
            },
            "auth_required" | "session_expired" | "account_not_found" => Self::AuthRequired {
                message: if message.is_empty() {
                    "Sign in with `lpm login` in your terminal to start a tunnel.".to_string()
                } else {
                    message
                },
            },
            _ => Self::Other {
                message: if message.is_empty() {
                    "Could not start the tunnel.".to_string()
                } else {
                    message
                },
            },
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::UpgradeToPro { message, .. }
            | Self::BillingInactive { message, .. }
            | Self::AuthRequired { message }
            | Self::Other { message } => message,
        }
    }
}

/// Live state of one menubar-managed tunnel.
#[derive(Clone, PartialEq, Eq)]
pub enum ManagedTunnelPhase {
    Starting,
    Active,
    Reconnecting(String),
    Failed(TunnelFailure),
}

impl fmt::Debug for ManagedTunnelPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Starting => f.write_str("Starting"),
            Self::Active => f.write_str("Active"),
            Self::Reconnecting(msg) => f.debug_tuple("Reconnecting").field(msg).finish(),
            Self::Failed(err) => f.debug_tuple("Failed").field(err).finish(),
        }
    }
}

/// In-memory view state for a tunnel started from the Sessions menu.
#[derive(Clone, PartialEq, Eq)]
pub struct ManagedTunnel {
    pub session_id: DevSessionId,
    pub generation: u64,
    pub protected: bool,
    pub phase: ManagedTunnelPhase,
    pub domain: Option<String>,
    pub tunnel_url: Option<String>,
    /// Secret-bearing `?auth=` URL (kept in memory only; never persisted or logged).
    pub access_url: Option<String>,
    /// Secret-bearing `#token=` loopback Inspector URL (kept in memory only; never persisted or logged).
    pub inspector_url: Option<String>,
    pub requests: u64,
    pub server_errors: u64,
    pub open_websockets: u64,
    pub latest_error_id: Option<String>,
}

impl fmt::Debug for ManagedTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedTunnel")
            .field("session_id", &self.session_id)
            .field("generation", &self.generation)
            .field("protected", &self.protected)
            .field("phase", &self.phase)
            .field("domain", &self.domain)
            .field("tunnel_url", &self.tunnel_url)
            .field(
                "access_url",
                &self.access_url.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "inspector_url",
                &self.inspector_url.as_ref().map(|_| "<redacted>"),
            )
            .field("requests", &self.requests)
            .field("server_errors", &self.server_errors)
            .field("open_websockets", &self.open_websockets)
            .field("latest_error_id", &self.latest_error_id)
            .finish()
    }
}

impl ManagedTunnel {
    pub fn starting(session_id: DevSessionId, generation: u64, protected: bool) -> Self {
        Self {
            session_id,
            generation,
            protected,
            phase: ManagedTunnelPhase::Starting,
            domain: None,
            tunnel_url: None,
            access_url: None,
            inspector_url: None,
            requests: 0,
            server_errors: 0,
            open_websockets: 0,
            latest_error_id: None,
        }
    }

    pub fn is_live(&self) -> bool {
        matches!(
            self.phase,
            ManagedTunnelPhase::Starting
                | ManagedTunnelPhase::Active
                | ManagedTunnelPhase::Reconnecting(_)
        )
    }

    /// Applies an event emitted by the child tunnel process.
    /// Returns `true` if the tunnel has stopped and should be removed.
    pub fn apply(&mut self, event: SessionTunnelEvent) -> bool {
        match event {
            SessionTunnelEvent::Connecting => {
                if !matches!(self.phase, ManagedTunnelPhase::Active) {
                    self.phase = ManagedTunnelPhase::Starting;
                }
                false
            }
            SessionTunnelEvent::Ready {
                domain,
                tunnel_url,
                protected,
                access_url,
                inspector_url,
                ..
            } => {
                let Some(safe_domain) = crate::qr::safe_public_domain(&domain) else {
                    self.phase = ManagedTunnelPhase::Failed(TunnelFailure::Other {
                        message: "The relay returned an invalid tunnel domain.".to_string(),
                    });
                    self.domain = None;
                    self.tunnel_url = None;
                    self.access_url = None;
                    self.inspector_url = None;
                    return false;
                };
                let Some(valid_url) = validate_https_tunnel_url(&tunnel_url) else {
                    self.phase = ManagedTunnelPhase::Failed(TunnelFailure::Other {
                        message: "The relay returned an invalid tunnel URL.".to_string(),
                    });
                    self.domain = None;
                    self.tunnel_url = None;
                    self.access_url = None;
                    self.inspector_url = None;
                    return false;
                };
                self.protected = protected;
                self.domain = Some(safe_domain.to_string());
                self.tunnel_url = Some(valid_url);
                self.access_url = access_url.and_then(|u| validate_https_tunnel_url(&u));
                self.inspector_url =
                    inspector_url.and_then(|u| validate_loopback_inspector_url(&u));
                self.phase = ManagedTunnelPhase::Active;
                false
            }
            SessionTunnelEvent::Stats {
                requests,
                server_errors,
                open_websockets,
                latest_error_id,
            } => {
                self.requests = requests;
                self.server_errors = server_errors;
                self.open_websockets = open_websockets;
                if let Some(id) = latest_error_id
                    && is_valid_capture_id(&id)
                {
                    self.latest_error_id = Some(id);
                }
                false
            }
            SessionTunnelEvent::Reconnecting { message } => {
                self.phase = ManagedTunnelPhase::Reconnecting(lpm_common::sanitize_server_text(
                    &message, 160,
                ));
                false
            }
            SessionTunnelEvent::Error { code, message } => {
                self.phase = ManagedTunnelPhase::Failed(TunnelFailure::classify(&code, &message));
                self.access_url = None;
                self.inspector_url = None;
                false
            }
            SessionTunnelEvent::Stopped => true,
        }
    }

    /// Builds the authenticated Inspector deep-link to the latest 5xx capture,
    /// falling back to the base Inspector URL if no capture ID is recorded.
    pub fn error_inspector_url(&self) -> Option<String> {
        let base = self.inspector_url.as_deref()?;
        if let Some(id) = self.latest_error_id.as_deref()
            && let Some(deep) = inspector_error_url(base, id)
        {
            return Some(deep);
        }
        validate_loopback_inspector_url(base)
    }
}

/// Validates that `raw` is a loopback HTTP Inspector launch URL (`http://127.0.0.1:<port>/#token=...`).
pub fn validate_loopback_inspector_url(raw: &str) -> Option<String> {
    let rest = raw.strip_prefix("http://")?;
    let (host_port, tail) = rest.split_once('/')?;
    let (host, port_str) = host_port.rsplit_once(':')?;
    if host != "127.0.0.1" && host != "localhost" {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    if !tail.starts_with("#token=") {
        return None;
    }
    let token = &tail["#token=".len()..];
    if token.is_empty() || token.len() > 128 || !token.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    Some(raw.to_string())
}

fn validate_https_tunnel_url(raw: &str) -> Option<String> {
    let rest = raw.strip_prefix("https://")?;
    let host_part = rest.split(['/', '?', '#']).next()?;
    crate::qr::safe_public_domain(host_part)?;
    if raw
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    Some(raw.to_string())
}

pub fn is_valid_capture_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Appends `&request=<id>` to a verified loopback Inspector URL.
pub fn inspector_error_url(inspector_url: &str, request_id: &str) -> Option<String> {
    let valid = validate_loopback_inspector_url(inspector_url)?;
    if !is_valid_capture_id(request_id) {
        return None;
    }
    Some(format!("{valid}&request={request_id}"))
}

/// Reads one bounded line (`<= MAX_EVENT_LINE_BYTES`) from `reader`, returning
/// `Ok(None)` on EOF and skipping oversized lines safely without OOM.
pub fn read_bounded_event_line(reader: &mut impl BufRead) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    let mut oversized = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if buf.is_empty() && !oversized {
                return Ok(None);
            }
            break;
        }
        if let Some(newline_pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..newline_pos];
            if !oversized && buf.len() + chunk.len() <= MAX_EVENT_LINE_BYTES {
                buf.extend_from_slice(chunk);
            } else {
                oversized = true;
            }
            reader.consume(newline_pos + 1);
            break;
        }
        let len = available.len();
        if !oversized && buf.len() + len <= MAX_EVENT_LINE_BYTES {
            buf.extend_from_slice(available);
        } else {
            oversized = true;
        }
        reader.consume(len);
    }
    if oversized {
        return Ok(Some(String::new()));
    }
    while buf.last().is_some_and(|&b| b == b'\r') {
        buf.pop();
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

struct RunningTunnel {
    run_id: u64,
    stdin: Option<ChildStdin>,
    child: Arc<Mutex<Option<Child>>>,
    stopped_by_supervisor: Arc<AtomicBool>,
}

/// Manages child `lpm internal-session-tunnel` processes for the macOS menu.
pub struct ManagedTunnelSupervisor {
    root: LpmRoot,
    next_run_id: u64,
    running: HashMap<DevSessionId, RunningTunnel>,
}

impl ManagedTunnelSupervisor {
    pub fn new(root: LpmRoot) -> Self {
        Self {
            root,
            next_run_id: 0,
            running: HashMap::new(),
        }
    }

    /// Starts a managed tunnel child for `(session_id, generation)` and streams
    /// parsed [`SessionTunnelEvent`]s to `on_event`. Stops any prior managed
    /// tunnel for the same `session_id`.
    pub fn start(
        &mut self,
        session_id: DevSessionId,
        generation: u64,
        public: bool,
        on_event: impl Fn(DevSessionId, u64, SessionTunnelEvent) + Send + 'static,
    ) -> Result<u64, String> {
        self.stop(&session_id);

        let exe = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .map_err(|error| format!("could not locate the lpm executable: {error}"))?;

        let mut command = Command::new(&exe);
        command
            .arg(INTERNAL_TUNNEL_ARGUMENT)
            .arg("--session-id")
            .arg(session_id.as_str())
            .arg("--generation")
            .arg(generation.to_string());
        if public {
            command.arg("--public");
        }
        command
            .env("LPM_HOME", self.root.root())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = command
            .spawn()
            .map_err(|error| format!("could not start tunnel process: {error}"))?;
        let stdin = child.stdin.take();
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "tunnel process provided no event pipe".to_string())?;

        self.next_run_id = self.next_run_id.wrapping_add(1);
        let run_id = self.next_run_id;
        let child_slot = Arc::new(Mutex::new(Some(child)));
        let reader_child = Arc::clone(&child_slot);
        let stopped_by_supervisor = Arc::new(AtomicBool::new(false));
        let reader_stopped = Arc::clone(&stopped_by_supervisor);
        let event_session_id = session_id.clone();

        self.running.insert(
            session_id.clone(),
            RunningTunnel {
                run_id,
                stdin,
                child: child_slot,
                stopped_by_supervisor,
            },
        );

        let spawned = std::thread::Builder::new()
            .name("lpm-sessions-tunnel-reader".to_string())
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                let mut saw_error = false;
                while let Ok(Some(line)) = read_bounded_event_line(&mut reader) {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Ok(event) = serde_json::from_str::<SessionTunnelEvent>(trimmed) {
                        if matches!(event, SessionTunnelEvent::Error { .. }) {
                            saw_error = true;
                        }
                        on_event(event_session_id.clone(), run_id, event);
                    }
                }
                let exit_ok = reader_child
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take()
                    .and_then(|mut child| child.wait().ok())
                    .is_some_and(|status| status.success());
                if !saw_error {
                    if exit_ok || reader_stopped.load(Ordering::Acquire) {
                        on_event(event_session_id, run_id, SessionTunnelEvent::Stopped);
                    } else {
                        on_event(
                            event_session_id,
                            run_id,
                            SessionTunnelEvent::Error {
                                code: "tunnel_exited".to_string(),
                                message: "The tunnel process stopped unexpectedly.".to_string(),
                            },
                        );
                    }
                }
            });

        if let Err(error) = spawned {
            self.stop(&session_id);
            return Err(format!("could not watch tunnel process output: {error}"));
        }

        Ok(run_id)
    }

    /// Stops the managed tunnel for `session_id` without blocking the caller.
    pub fn stop(&mut self, session_id: &DevSessionId) {
        if let Some(running) = self.running.remove(session_id) {
            terminate_in_background(running);
        }
    }

    /// Stops every managed tunnel process (called on menu exit).
    pub fn stop_all(&mut self) {
        for (_, running) in self.running.drain() {
            terminate_in_background(running);
        }
    }

    /// Removes the tracking slot once a run finishes on its own.
    pub fn forget_if_run(&mut self, session_id: &DevSessionId, run_id: u64) {
        if self
            .running
            .get(session_id)
            .is_some_and(|r| r.run_id == run_id)
        {
            self.running.remove(session_id);
        }
    }
}

impl Drop for ManagedTunnelSupervisor {
    fn drop(&mut self) {
        self.stop_all();
    }
}

fn terminate_in_background(mut running: RunningTunnel) {
    running.stopped_by_supervisor.store(true, Ordering::Release);
    // Closing stdin immediately signals the child's stdin-EOF watcher to cancel cleanly.
    drop(running.stdin.take());
    let child_slot = running.child;
    let spawn_result = std::thread::Builder::new()
        .name("lpm-sessions-tunnel-stop".to_string())
        .spawn({
            let child_slot = Arc::clone(&child_slot);
            move || {
                let mut guard = child_slot
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let Some(mut child) = guard.take() else {
                    return;
                };
                drop(guard);
                #[cfg(unix)]
                {
                    let pid = child.id() as libc::pid_t;
                    if pid > 0 {
                        // SAFETY: `pid` is the live child PID owned by this handle (not yet waited).
                        unsafe {
                            libc::kill(pid, libc::SIGTERM);
                        }
                    }
                }
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
                loop {
                    match child.try_wait() {
                        Ok(Some(_)) | Err(_) => return,
                        Ok(None) if std::time::Instant::now() >= deadline => {
                            let _ = child.kill();
                            let _ = child.wait();
                            return;
                        }
                        Ok(None) => std::thread::sleep(std::time::Duration::from_millis(25)),
                    }
                }
            }
        });
    if spawn_result.is_err()
        && let Some(mut child) = child_slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    {
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// Reads until stdin reaches EOF (parent died or closed pipe), then runs `on_eof`.
pub fn watch_stdin_eof(on_eof: impl FnOnce() + Send + 'static) {
    let _ = std::thread::Builder::new()
        .name("lpm-session-tunnel-stdin".to_string())
        .spawn(move || {
            let mut stdin = std::io::stdin().lock();
            let mut buf = [0u8; 64];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => {
                        on_eof();
                        return;
                    }
                    Ok(_) => {}
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_id() -> DevSessionId {
        DevSessionId::try_from("c".repeat(32)).unwrap()
    }

    #[test]
    fn debug_formatting_never_leaks_access_or_inspector_tokens() {
        let ready = SessionTunnelEvent::Ready {
            domain: "docs.lpm.fyi".to_string(),
            tunnel_url: "https://docs.lpm.fyi".to_string(),
            protected: true,
            access_url: Some("https://docs.lpm.fyi?auth=supersecrettoken123".to_string()),
            inspector_url: Some("http://127.0.0.1:54321/#token=inspectorsecret456".to_string()),
            plan: Some("pro".to_string()),
        };
        let event_debug = format!("{ready:?}");
        assert!(!event_debug.contains("supersecrettoken123"));
        assert!(!event_debug.contains("inspectorsecret456"));

        let mut managed = ManagedTunnel::starting(sample_id(), 1, true);
        managed.apply(ready);
        let managed_debug = format!("{managed:?}");
        assert!(!managed_debug.contains("supersecrettoken123"));
        assert!(!managed_debug.contains("inspectorsecret456"));
    }

    #[test]
    fn inspector_error_url_validates_loopback_origin_and_safe_capture_id() {
        let base = "http://127.0.0.1:54321/#token=0123456789abcdef";
        assert_eq!(
            inspector_error_url(base, "req_42-abc").as_deref(),
            Some("http://127.0.0.1:54321/#token=0123456789abcdef&request=req_42-abc")
        );
        assert!(inspector_error_url("https://evil.example/#token=abcd", "req_1").is_none());
        assert!(inspector_error_url("http://127.0.0.1:0/#token=abcd", "req_1").is_none());
        assert!(inspector_error_url(base, "../etc/passwd").is_none());
        assert!(inspector_error_url(base, "req&evil=1").is_none());
    }

    #[test]
    fn classify_tunnel_error_routes_plan_required_to_pricing_and_billing_to_billing() {
        assert_eq!(
            TunnelFailure::classify("plan_required", "Upgrade needed"),
            TunnelFailure::UpgradeToPro {
                message: "Upgrade needed".to_string(),
                pricing_url: PRICING_URL,
            }
        );
        assert_eq!(
            TunnelFailure::classify("billing_inactive", "Card expired"),
            TunnelFailure::BillingInactive {
                message: "Card expired".to_string(),
                billing_url: BILLING_URL,
            }
        );
        assert!(matches!(
            TunnelFailure::classify("auth_required", "Please log in"),
            TunnelFailure::AuthRequired { .. }
        ));
    }

    #[test]
    fn read_bounded_event_line_skips_oversized_lines_without_oom() {
        let huge = format!(
            "{}\n{{\"event\":\"connecting\"}}\n",
            "x".repeat(MAX_EVENT_LINE_BYTES + 100)
        );
        let mut cursor = std::io::Cursor::new(huge.into_bytes());
        assert_eq!(
            read_bounded_event_line(&mut cursor).unwrap().as_deref(),
            Some("")
        );
        assert_eq!(
            read_bounded_event_line(&mut cursor).unwrap().as_deref(),
            Some("{\"event\":\"connecting\"}")
        );
        assert_eq!(read_bounded_event_line(&mut cursor).unwrap(), None);
    }

    #[test]
    fn session_tunnel_event_round_trips_jsonl() {
        let stats = SessionTunnelEvent::Stats {
            requests: 42,
            server_errors: 1,
            open_websockets: 2,
            latest_error_id: Some("cap-99".to_string()),
        };
        let encoded = serde_json::to_string(&stats).unwrap();
        assert!(!encoded.contains('\n'));
        let decoded: SessionTunnelEvent = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, stats);
    }

    #[test]
    fn managed_tunnel_ready_rejects_non_public_or_http_urls_and_fails_closed() {
        let mut managed = ManagedTunnel::starting(sample_id(), 1, true);
        managed.apply(SessionTunnelEvent::Ready {
            domain: "localhost".to_string(),
            tunnel_url: "https://localhost".to_string(),
            protected: true,
            access_url: Some("https://localhost?auth=secret".to_string()),
            inspector_url: Some("http://127.0.0.1:54321/#token=abcd".to_string()),
            plan: None,
        });
        assert!(matches!(managed.phase, ManagedTunnelPhase::Failed(_)));
        assert!(managed.tunnel_url.is_none());
        assert!(managed.access_url.is_none());

        let mut http_managed = ManagedTunnel::starting(sample_id(), 1, false);
        http_managed.apply(SessionTunnelEvent::Ready {
            domain: "docs.lpm.fyi".to_string(),
            tunnel_url: "http://docs.lpm.fyi".to_string(),
            protected: false,
            access_url: None,
            inspector_url: None,
            plan: None,
        });
        assert!(matches!(http_managed.phase, ManagedTunnelPhase::Failed(_)));
        assert!(http_managed.tunnel_url.is_none());
    }

    #[test]
    fn managed_tunnel_stats_ignores_invalid_capture_ids_and_falls_back_to_base_inspector_url() {
        let mut managed = ManagedTunnel::starting(sample_id(), 1, true);
        managed.apply(SessionTunnelEvent::Ready {
            domain: "docs.lpm.fyi".to_string(),
            tunnel_url: "https://docs.lpm.fyi".to_string(),
            protected: true,
            access_url: Some("https://docs.lpm.fyi?auth=tok123".to_string()),
            inspector_url: Some("http://127.0.0.1:54321/#token=0123456789abcdef".to_string()),
            plan: Some("pro".to_string()),
        });
        managed.apply(SessionTunnelEvent::Stats {
            requests: 5,
            server_errors: 1,
            open_websockets: 0,
            latest_error_id: Some("../../escape".to_string()),
        });
        assert!(managed.latest_error_id.is_none());
        assert_eq!(
            managed.error_inspector_url().as_deref(),
            Some("http://127.0.0.1:54321/#token=0123456789abcdef")
        );

        managed.apply(SessionTunnelEvent::Stats {
            requests: 6,
            server_errors: 2,
            open_websockets: 1,
            latest_error_id: Some("cap_2".to_string()),
        });
        assert_eq!(
            managed.error_inspector_url().as_deref(),
            Some("http://127.0.0.1:54321/#token=0123456789abcdef&request=cap_2")
        );
    }
}
