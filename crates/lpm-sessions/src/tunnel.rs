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
use std::io::{BufRead, BufReader, ErrorKind, Read};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Hidden CLI subcommand that hosts one menubar-managed tunnel.
pub const INTERNAL_TUNNEL_ARGUMENT: &str = "internal-session-tunnel";
/// Query parameter accepted by the tunnel relay for protected access links.
pub const TUNNEL_AUTH_QUERY_PARAM: &str = "__tunnel_auth";
/// Upgrade URL shown when the relay rejects a tunnel with `plan_required`.
pub const PRICING_URL: &str = "https://lpm.dev/pricing";
/// Billing URL shown when the relay rejects a tunnel with `billing_inactive`.
pub const BILLING_URL: &str = "https://lpm.dev/dashboard/settings/billing";

const MAX_EVENT_LINE_BYTES: usize = 16 * 1024;
const MAX_CAPTURE_WARNINGS: usize = 4;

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
        /// Token-bearing visitor URL (`/?__tunnel_auth=...`) when `protected` is true; kept in memory only.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access_url: Option<String>,
        /// Authenticated loopback Inspector URL (`http://127.0.0.1:<port>/#token=...`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        inspector_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        plan: Option<String>,
        /// Actionable persistence warnings (tracked by git, unignored, or open to other users).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        capture_warnings: Vec<String>,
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
                capture_warnings,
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
                .field("capture_warnings", &capture_warnings.len())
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

/// Classified failure surfaced in the Sessions popover when a tunnel cannot start or stops.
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
        retryable: bool,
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
            _ => {
                let retryable = !matches!(
                    code,
                    "https_target"
                        | "non_loopback_target"
                        | "session_not_running"
                        | "session_ended"
                        | "session_changed"
                        | "session_no_primary"
                        | "duplicate_session"
                        | "contested_port"
                        | "invalid_session_id"
                        | "invalid_relay_url"
                );
                Self::Other {
                    message: if message.is_empty() {
                        "Could not start the tunnel.".to_string()
                    } else {
                        message
                    },
                    retryable,
                }
            }
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::UpgradeToPro { message, .. }
            | Self::BillingInactive { message, .. }
            | Self::AuthRequired { message }
            | Self::Other { message, .. } => message,
        }
    }

    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Other {
                retryable: true,
                ..
            }
        )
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

/// Effect of applying a [`SessionTunnelEvent`] to a [`ManagedTunnel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApplyOutcome {
    /// Whether any state field changed.
    pub changed: bool,
    /// Whether controls/layout changed (requiring a full view rebuild rather than an in-place metric update).
    pub structural: bool,
    /// Whether the tunnel stopped cleanly and its entry should be removed.
    pub remove: bool,
    /// Whether the tunnel entered a client-rejected failure state and its child should be stopped.
    pub stop_child: bool,
}

/// In-memory view state for a tunnel started from the Sessions menu.
#[derive(Clone, PartialEq, Eq)]
pub struct ManagedTunnel {
    pub session_id: DevSessionId,
    pub generation: u64,
    pub protected: bool,
    pub phase: ManagedTunnelPhase,
    pub was_active: bool,
    pub domain: Option<String>,
    pub tunnel_url: Option<String>,
    /// Secret-bearing `/?__tunnel_auth=` URL (kept in memory only; never persisted or logged).
    pub access_url: Option<String>,
    /// Secret-bearing `#token=` loopback Inspector URL (kept in memory only; never persisted or logged).
    pub inspector_url: Option<String>,
    pub capture_warnings: Vec<String>,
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
            .field("was_active", &self.was_active)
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
            .field("capture_warnings", &self.capture_warnings.len())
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
            was_active: false,
            domain: None,
            tunnel_url: None,
            access_url: None,
            inspector_url: None,
            capture_warnings: Vec::new(),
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
    pub fn apply(&mut self, event: SessionTunnelEvent) -> ApplyOutcome {
        // Once in `Failed`, keep the failure visible until the user dismisses,
        // retries, or the owning session exits/restarts.
        if matches!(self.phase, ManagedTunnelPhase::Failed(_)) {
            return ApplyOutcome {
                changed: false,
                structural: false,
                remove: false,
                stop_child: false,
            };
        }

        match event {
            SessionTunnelEvent::Connecting => {
                if !matches!(self.phase, ManagedTunnelPhase::Starting) {
                    self.phase = ManagedTunnelPhase::Starting;
                    return ApplyOutcome {
                        changed: true,
                        structural: true,
                        remove: false,
                        stop_child: false,
                    };
                }
                ApplyOutcome {
                    changed: false,
                    structural: false,
                    remove: false,
                    stop_child: false,
                }
            }
            SessionTunnelEvent::Ready {
                domain,
                tunnel_url,
                protected,
                access_url,
                inspector_url,
                capture_warnings,
                ..
            } => {
                let Some((safe_domain, canonical_url)) =
                    canonical_tunnel_origin(&domain, &tunnel_url)
                else {
                    self.fail_closed("The relay returned an invalid tunnel URL.");
                    return ApplyOutcome {
                        changed: true,
                        structural: true,
                        remove: false,
                        stop_child: true,
                    };
                };
                let valid_access = match (protected, access_url.as_deref()) {
                    (true, Some(raw)) => match validate_access_url(&safe_domain, raw) {
                        Some(valid) => Some(valid),
                        None => {
                            self.fail_closed("The tunnel returned an invalid access link.");
                            return ApplyOutcome {
                                changed: true,
                                structural: true,
                                remove: false,
                                stop_child: true,
                            };
                        }
                    },
                    (true, None) => {
                        self.fail_closed("Protected tunnel did not provide an access link.");
                        return ApplyOutcome {
                            changed: true,
                            structural: true,
                            remove: false,
                            stop_child: true,
                        };
                    }
                    (false, None) => None,
                    (false, Some(_)) => {
                        self.fail_closed("Public tunnel unexpectedly included an access link.");
                        return ApplyOutcome {
                            changed: true,
                            structural: true,
                            remove: false,
                            stop_child: true,
                        };
                    }
                };
                self.protected = protected;
                self.was_active = true;
                self.domain = Some(safe_domain);
                self.tunnel_url = Some(canonical_url);
                self.access_url = valid_access;
                self.inspector_url =
                    inspector_url.and_then(|u| validate_loopback_inspector_url(&u));
                self.capture_warnings = capture_warnings
                    .into_iter()
                    .take(MAX_CAPTURE_WARNINGS)
                    .map(|w| lpm_common::sanitize_server_text(&w, 400))
                    .filter(|w| !w.is_empty())
                    .collect();
                self.phase = ManagedTunnelPhase::Active;
                ApplyOutcome {
                    changed: true,
                    structural: true,
                    remove: false,
                    stop_child: false,
                }
            }
            SessionTunnelEvent::Stats {
                requests,
                server_errors,
                open_websockets,
                latest_error_id,
            } => {
                let valid_error_id = latest_error_id.filter(|id| is_valid_capture_id(id));
                let next_error_id = valid_error_id.or_else(|| self.latest_error_id.clone());
                let changed = self.requests != requests
                    || self.server_errors != server_errors
                    || self.open_websockets != open_websockets
                    || self.latest_error_id != next_error_id;
                if !changed {
                    return ApplyOutcome {
                        changed: false,
                        structural: false,
                        remove: false,
                        stop_child: false,
                    };
                }
                let structural = (self.server_errors == 0) != (server_errors == 0)
                    || (self.open_websockets == 0) != (open_websockets == 0);
                self.requests = requests;
                self.server_errors = server_errors;
                self.open_websockets = open_websockets;
                self.latest_error_id = next_error_id;
                ApplyOutcome {
                    changed: true,
                    structural,
                    remove: false,
                    stop_child: false,
                }
            }
            SessionTunnelEvent::Reconnecting { message } => {
                // Drop visitor URLs while disconnected: a reconnect may assign
                // a new domain, so sharing or scanning the previous URL is stale.
                // Local Inspector stays reachable independently.
                self.domain = None;
                self.tunnel_url = None;
                self.access_url = None;
                self.open_websockets = 0;
                self.phase = ManagedTunnelPhase::Reconnecting(lpm_common::sanitize_server_text(
                    &message, 160,
                ));
                ApplyOutcome {
                    changed: true,
                    structural: true,
                    remove: false,
                    stop_child: false,
                }
            }
            SessionTunnelEvent::Error { code, message } => {
                self.phase = ManagedTunnelPhase::Failed(TunnelFailure::classify(&code, &message));
                self.domain = None;
                self.tunnel_url = None;
                self.access_url = None;
                self.inspector_url = None;
                ApplyOutcome {
                    changed: true,
                    structural: true,
                    remove: false,
                    stop_child: false,
                }
            }
            SessionTunnelEvent::Stopped => ApplyOutcome {
                changed: true,
                structural: true,
                remove: true,
                stop_child: false,
            },
        }
    }

    fn fail_closed(&mut self, message: &str) {
        self.phase = ManagedTunnelPhase::Failed(TunnelFailure::Other {
            message: message.to_string(),
            retryable: false,
        });
        self.domain = None;
        self.tunnel_url = None;
        self.access_url = None;
        self.inspector_url = None;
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

/// Validates that `domain` is a safe public domain and `tunnel_url` is strictly
/// the canonical HTTPS origin `https://<domain>` (allowing at most one trailing `/`).
/// Returns `(normalized_domain, "https://<normalized_domain>")`.
pub fn canonical_tunnel_origin(domain: &str, tunnel_url: &str) -> Option<(String, String)> {
    let safe_domain = crate::qr::safe_public_domain(domain)?;
    if !tunnel_url.is_ascii()
        || tunnel_url
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    let rest = tunnel_url.strip_prefix("https://")?;
    let host_only = rest.strip_suffix('/').unwrap_or(rest);
    if host_only.contains(['/', '?', '#', '@', ':']) {
        return None;
    }
    let url_domain = crate::qr::safe_public_domain(host_only)?;
    if !url_domain.eq_ignore_ascii_case(safe_domain) {
        return None;
    }
    let normalized = safe_domain.to_ascii_lowercase();
    Some((normalized.clone(), format!("https://{normalized}")))
}

/// Builds a canonical protected visitor access URL `https://<domain>/?__tunnel_auth=<hex>`.
pub fn build_protected_access_url(canonical_origin: &str, token_hex: &str) -> Option<String> {
    let domain = canonical_origin.strip_prefix("https://")?;
    let safe_domain = crate::qr::safe_public_domain(domain)?;
    if !is_valid_auth_token(token_hex) {
        return None;
    }
    let url = format!(
        "https://{}/?{}={}",
        safe_domain.to_ascii_lowercase(),
        TUNNEL_AUTH_QUERY_PARAM,
        token_hex
    );
    validate_access_url(safe_domain, &url)
}

/// Validates that `raw` is strictly `https://<safe_domain>/?__tunnel_auth=<ascii-hex>`.
pub fn validate_access_url(safe_domain: &str, raw: &str) -> Option<String> {
    let safe_domain = crate::qr::safe_public_domain(safe_domain)?;
    let expected_prefix = format!(
        "https://{}/?{}=",
        safe_domain.to_ascii_lowercase(),
        TUNNEL_AUTH_QUERY_PARAM
    );
    let token = raw.strip_prefix(&expected_prefix)?;
    if !is_valid_auth_token(token) {
        return None;
    }
    Some(raw.to_string())
}

fn is_valid_auth_token(token: &str) -> bool {
    !token.is_empty() && token.len() <= 128 && token.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validates that `raw` is a pinned IPv4 loopback HTTP Inspector launch URL
/// (`http://127.0.0.1:<port>/#token=...`). `localhost` is rejected because
/// `lpm-inspect` binds only `127.0.0.1` and `localhost` can resolve to `::1`.
pub fn validate_loopback_inspector_url(raw: &str) -> Option<String> {
    let rest = raw.strip_prefix("http://127.0.0.1:")?;
    let (port_str, tail) = rest.split_once('/')?;
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    let token = tail.strip_prefix("#token=")?;
    if token.is_empty() || token.len() > 128 || !token.bytes().all(|b| b.is_ascii_alphanumeric()) {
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

/// Reads one bounded line (`<= MAX_EVENT_LINE_BYTES`) from `reader` into `buf`,
/// retrying `EINTR`, returning `Ok(None)` on EOF, and discarding oversized lines
/// safely without OOM.
pub fn read_bounded_event_line_into(
    reader: &mut impl BufRead,
    buf: &mut Vec<u8>,
) -> std::io::Result<Option<String>> {
    buf.clear();
    let mut oversized = false;
    loop {
        let available = match reader.fill_buf() {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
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
    Ok(Some(String::from_utf8_lossy(buf).into_owned()))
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
    exe: Option<PathBuf>,
    next_run_id: u64,
    running: HashMap<DevSessionId, RunningTunnel>,
}

impl ManagedTunnelSupervisor {
    pub fn new(root: LpmRoot) -> Self {
        let exe = std::env::current_exe().and_then(std::fs::canonicalize).ok();
        Self {
            root,
            exe,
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

        let exe = match &self.exe {
            Some(path) if path.exists() => path.clone(),
            _ => {
                let resolved = std::env::current_exe()
                    .and_then(std::fs::canonicalize)
                    .map_err(|error| format!("could not locate the lpm executable: {error}"))?;
                self.exe = Some(resolved.clone());
                resolved
            }
        };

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
            .current_dir("/")
            .env("LPM_HOME", self.root.root())
            .env_remove("LPM_SESSIONS_READY_FD")
            .env_remove("LPM_TOKEN")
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
                let mut line_buf = Vec::with_capacity(512);
                let mut saw_error = false;
                while let Ok(Some(line)) = read_bounded_event_line_into(&mut reader, &mut line_buf)
                {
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
                let taken = reader_child
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take();
                let exit_ok = taken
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

    /// Stops every managed tunnel process and waits boundedly for clean shutdown
    /// before returning (used during menu exit so live tunnels are not orphaned).
    pub fn stop_all(&mut self) {
        let mut active: Vec<Child> = Vec::new();
        for (_, mut running) in self.running.drain() {
            running.stopped_by_supervisor.store(true, Ordering::Release);
            drop(running.stdin.take());
            if let Some(child) = running
                .child
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take()
            {
                active.push(child);
            }
        }
        if active.is_empty() {
            return;
        }
        let stdin_deadline = Instant::now() + Duration::from_millis(1_000);
        wait_children_until(&mut active, stdin_deadline);
        if active.is_empty() {
            return;
        }
        for child in &active {
            send_sigterm(child);
        }
        let term_deadline = Instant::now() + Duration::from_millis(1_500);
        wait_children_until(&mut active, term_deadline);
        for mut child in active {
            let _ = child.kill();
            let _ = child.wait();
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

fn send_sigterm(child: &Child) {
    #[cfg(unix)]
    {
        let pid = child.id() as libc::pid_t;
        if pid > 0 {
            // SAFETY: `pid` is the live child PID owned by this handle (not yet reaped).
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = child;
    }
}

fn wait_children_until(active: &mut Vec<Child>, deadline: Instant) {
    while !active.is_empty() {
        active.retain_mut(|child| matches!(child.try_wait(), Ok(None)));
        if active.is_empty() || Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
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

                // Give stdin-EOF graceful shutdown a short head start before sending SIGTERM
                // so capture flushes can complete without racing signal delivery.
                let stdin_grace = Instant::now() + Duration::from_millis(1_500);
                while Instant::now() < stdin_grace {
                    match child.try_wait() {
                        Ok(Some(_)) | Err(_) => return,
                        Ok(None) => std::thread::sleep(Duration::from_millis(25)),
                    }
                }

                send_sigterm(&child);
                let kill_deadline = Instant::now() + Duration::from_secs(5);
                loop {
                    match child.try_wait() {
                        Ok(Some(_)) | Err(_) => return,
                        Ok(None) if Instant::now() >= kill_deadline => {
                            let _ = child.kill();
                            let _ = child.wait();
                            return;
                        }
                        Ok(None) => std::thread::sleep(Duration::from_millis(25)),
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

/// Spawns a watcher thread that reads until stdin reaches EOF (parent died or
/// closed pipe), retrying `EINTR`, then runs `on_eof`.
pub fn watch_stdin_eof(on_eof: impl FnOnce() + Send + 'static) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("lpm-session-tunnel-stdin".to_string())
        .spawn(move || {
            let mut stdin = std::io::stdin().lock();
            let mut buf = [0u8; 64];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) => {
                        on_eof();
                        return;
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => {
                        on_eof();
                        return;
                    }
                }
            }
        })
        .map(|_| ())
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
            access_url: Some(
                "https://docs.lpm.fyi/?__tunnel_auth=0123456789abcdef0123456789abcdef".to_string(),
            ),
            inspector_url: Some("http://127.0.0.1:54321/#token=inspectorsecret456".to_string()),
            plan: Some("pro".to_string()),
            capture_warnings: Vec::new(),
        };
        let event_debug = format!("{ready:?}");
        assert!(!event_debug.contains("0123456789abcdef0123456789abcdef"));
        assert!(!event_debug.contains("inspectorsecret456"));

        let mut managed = ManagedTunnel::starting(sample_id(), 1, true);
        managed.apply(ready);
        let managed_debug = format!("{managed:?}");
        assert!(!managed_debug.contains("0123456789abcdef0123456789abcdef"));
        assert!(!managed_debug.contains("inspectorsecret456"));
    }

    #[test]
    fn protected_access_url_uses_relay_tunnel_auth_query_param() {
        let origin = "https://docs.lpm.fyi";
        let token = "deadbeef0123456789abcdef";
        let built = build_protected_access_url(origin, token).expect("valid protected access URL");
        assert_eq!(
            built,
            "https://docs.lpm.fyi/?__tunnel_auth=deadbeef0123456789abcdef"
        );
        assert!(validate_access_url("docs.lpm.fyi", &built).is_some());
        assert!(
            validate_access_url("docs.lpm.fyi", "https://docs.lpm.fyi?auth=deadbeef").is_none(),
            "legacy ?auth= query param must be rejected"
        );
        assert!(
            validate_access_url(
                "docs.lpm.fyi",
                "https://evil.example/?__tunnel_auth=deadbeef"
            )
            .is_none(),
            "mismatched host in access_url must be rejected"
        );
        assert!(
            validate_access_url("localhost", "https://localhost/?__tunnel_auth=deadbeef").is_none(),
            "unsafe domain passed directly to validate_access_url must be rejected"
        );
    }

    #[test]
    fn inspector_error_url_pins_127_0_0_1_and_safe_capture_id() {
        let base = "http://127.0.0.1:54321/#token=0123456789abcdef";
        assert_eq!(
            inspector_error_url(base, "req_42-abc").as_deref(),
            Some("http://127.0.0.1:54321/#token=0123456789abcdef&request=req_42-abc")
        );
        assert!(
            inspector_error_url("http://localhost:54321/#token=abcd", "req_1").is_none(),
            "localhost must be rejected to prevent ::1 hijack"
        );
        assert!(inspector_error_url("https://evil.example/#token=abcd", "req_1").is_none());
        assert!(inspector_error_url("http://127.0.0.1:0/#token=abcd", "req_1").is_none());
        assert!(inspector_error_url(base, "../etc/passwd").is_none());
        assert!(inspector_error_url(base, "req&evil=1").is_none());
    }

    #[test]
    fn classify_tunnel_error_distinguishes_upgrade_billing_auth_and_retryability() {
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
        assert!(!TunnelFailure::classify("https_target", "HTTPS not supported").is_retryable());
        assert!(!TunnelFailure::classify("session_ended", "Session ended").is_retryable());
        assert!(TunnelFailure::classify("tunnel_error", "Transient disconnect").is_retryable());
    }

    #[test]
    fn read_bounded_event_line_skips_oversized_lines_and_retries_eintr() {
        struct EintrOnceReader {
            inner: std::io::Cursor<Vec<u8>>,
            interrupted: bool,
        }
        impl Read for EintrOnceReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(std::io::Error::new(ErrorKind::Interrupted, "eintr"));
                }
                self.inner.read(buf)
            }
        }

        let payload = format!(
            "{}\n{{\"event\":\"connecting\"}}\n",
            "x".repeat(MAX_EVENT_LINE_BYTES + 100)
        );
        let mut reader = BufReader::new(EintrOnceReader {
            inner: std::io::Cursor::new(payload.into_bytes()),
            interrupted: false,
        });
        let mut buf = Vec::new();
        assert_eq!(
            read_bounded_event_line_into(&mut reader, &mut buf)
                .unwrap()
                .as_deref(),
            Some("")
        );
        assert_eq!(
            read_bounded_event_line_into(&mut reader, &mut buf)
                .unwrap()
                .as_deref(),
            Some("{\"event\":\"connecting\"}")
        );
        assert_eq!(
            read_bounded_event_line_into(&mut reader, &mut buf).unwrap(),
            None
        );
    }

    #[test]
    fn session_tunnel_ready_and_stats_round_trip_jsonl() {
        let ready = SessionTunnelEvent::Ready {
            domain: "docs.lpm.fyi".to_string(),
            tunnel_url: "https://docs.lpm.fyi".to_string(),
            protected: true,
            access_url: Some("https://docs.lpm.fyi/?__tunnel_auth=abcd1234".to_string()),
            inspector_url: Some("http://127.0.0.1:54321/#token=abcd1234".to_string()),
            plan: Some("pro".to_string()),
            capture_warnings: vec!["git tracks .lpm/inspector.db".to_string()],
        };
        let encoded = serde_json::to_string(&ready).unwrap();
        assert!(!encoded.contains('\n'));
        let decoded: SessionTunnelEvent = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, ready);

        let stats = SessionTunnelEvent::Stats {
            requests: 42,
            server_errors: 1,
            open_websockets: 2,
            latest_error_id: Some("cap-99".to_string()),
        };
        let encoded = serde_json::to_string(&stats).unwrap();
        let decoded: SessionTunnelEvent = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, stats);
    }

    #[test]
    fn managed_tunnel_ready_enforces_canonical_host_binding_and_stays_failed_after_rejection() {
        let mut mismatched = ManagedTunnel::starting(sample_id(), 1, false);
        let outcome = mismatched.apply(SessionTunnelEvent::Ready {
            domain: "docs.lpm.fyi".to_string(),
            tunnel_url: "https://evil.example".to_string(),
            protected: false,
            access_url: None,
            inspector_url: Some("http://127.0.0.1:54321/#token=abcd".to_string()),
            plan: None,
            capture_warnings: Vec::new(),
        });
        assert!(outcome.stop_child);
        assert!(matches!(mismatched.phase, ManagedTunnelPhase::Failed(_)));

        // Subsequent Stopped or Reconnecting events must not clear or resurrect the Failed card.
        let after_stop = mismatched.apply(SessionTunnelEvent::Stopped);
        assert!(!after_stop.remove);
        assert!(!after_stop.changed);
        assert!(matches!(mismatched.phase, ManagedTunnelPhase::Failed(_)));

        let mut query_bearing = ManagedTunnel::starting(sample_id(), 1, false);
        let outcome = query_bearing.apply(SessionTunnelEvent::Ready {
            domain: "docs.lpm.fyi".to_string(),
            tunnel_url: "https://docs.lpm.fyi/?injected=1".to_string(),
            protected: false,
            access_url: None,
            inspector_url: None,
            plan: None,
            capture_warnings: Vec::new(),
        });
        assert!(outcome.stop_child);
        assert!(matches!(query_bearing.phase, ManagedTunnelPhase::Failed(_)));
    }

    #[test]
    fn reconnecting_clears_visitor_urls_while_preserving_local_inspector_access() {
        let mut managed = ManagedTunnel::starting(sample_id(), 1, true);
        managed.apply(SessionTunnelEvent::Ready {
            domain: "docs.lpm.fyi".to_string(),
            tunnel_url: "https://docs.lpm.fyi".to_string(),
            protected: true,
            access_url: Some("https://docs.lpm.fyi/?__tunnel_auth=abcdef012345".to_string()),
            inspector_url: Some("http://127.0.0.1:54321/#token=0123456789abcdef".to_string()),
            plan: Some("pro".to_string()),
            capture_warnings: Vec::new(),
        });
        assert!(managed.was_active);
        assert!(managed.tunnel_url.is_some());
        assert!(managed.access_url.is_some());

        let outcome = managed.apply(SessionTunnelEvent::Reconnecting {
            message: "reconnecting in 2s".to_string(),
        });
        assert!(outcome.structural);
        assert!(managed.domain.is_none());
        assert!(managed.tunnel_url.is_none());
        assert!(managed.access_url.is_none());
        assert_eq!(
            managed.inspector_url.as_deref(),
            Some("http://127.0.0.1:54321/#token=0123456789abcdef")
        );
        assert!(managed.was_active);
    }

    #[test]
    fn managed_tunnel_stats_distinguishes_in_place_metric_updates_from_structural_changes() {
        let mut managed = ManagedTunnel::starting(sample_id(), 1, true);
        managed.apply(SessionTunnelEvent::Ready {
            domain: "docs.lpm.fyi".to_string(),
            tunnel_url: "https://docs.lpm.fyi".to_string(),
            protected: true,
            access_url: Some("https://docs.lpm.fyi/?__tunnel_auth=abcdef012345".to_string()),
            inspector_url: Some("http://127.0.0.1:54321/#token=0123456789abcdef".to_string()),
            plan: Some("pro".to_string()),
            capture_warnings: Vec::new(),
        });

        // Ordinary request count increment: changed but non-structural (no rebuild needed).
        let req_only = managed.apply(SessionTunnelEvent::Stats {
            requests: 5,
            server_errors: 0,
            open_websockets: 0,
            latest_error_id: None,
        });
        assert!(req_only.changed);
        assert!(!req_only.structural);

        // Identical stats: no change at all.
        let dup = managed.apply(SessionTunnelEvent::Stats {
            requests: 5,
            server_errors: 0,
            open_websockets: 0,
            latest_error_id: None,
        });
        assert!(!dup.changed);
        assert!(!dup.structural);

        // First server error (0 -> 1) is structural (adds clickable error badge).
        let first_err = managed.apply(SessionTunnelEvent::Stats {
            requests: 6,
            server_errors: 1,
            open_websockets: 0,
            latest_error_id: Some("../../escape".to_string()),
        });
        assert!(first_err.changed);
        assert!(first_err.structural);
        assert!(managed.latest_error_id.is_none());
        assert_eq!(
            managed.error_inspector_url().as_deref(),
            Some("http://127.0.0.1:54321/#token=0123456789abcdef")
        );

        // Subsequent 5xx updates the error ID in place without a structural rebuild.
        let valid_err = managed.apply(SessionTunnelEvent::Stats {
            requests: 7,
            server_errors: 2,
            open_websockets: 0,
            latest_error_id: Some("cap_2".to_string()),
        });
        assert!(valid_err.changed);
        assert!(!valid_err.structural);
        assert_eq!(
            managed.error_inspector_url().as_deref(),
            Some("http://127.0.0.1:54321/#token=0123456789abcdef&request=cap_2")
        );
    }
}
