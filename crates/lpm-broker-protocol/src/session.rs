//! Versioned Level-3 session, Vault management (`.manage`), and Agent-to-Relay
//! grant/lifecycle protocol messages.
//!
//! Secret-bearing fields (`session_token`, `proxy_token`, `proxy_url`,
//! `standin_env`, `upstream_password`, `real_secret`, `intermediate_key_der`,
//! `proxy_authorization`) use [`Zeroizing`] and custom [`fmt::Debug`]
//! implementations that never print secret values.

use std::collections::BTreeMap;
use std::fmt;

use lpm_env_companion::brokered::{
    HttpBinding, MAX_BINDING_LIFETIME_SECS, MIN_BINDING_LIFETIME_SECS, PgConnectionMode,
    PostgresqlBinding,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::messages::{
    BrokerError, EnvironmentClass, HomeScope, RequestMode, opt_zeroizing_string, zeroizing_bytes,
    zeroizing_string, zeroizing_string_map,
};
use crate::{PORT_BLOCK_END, PORT_BLOCK_START, is_in_port_block};

/// Maximum byte length of a [`SessionId`].
pub const MAX_SESSION_ID_LEN: usize = 64;
/// Maximum byte length of a [`WindowId`] or alert identifier.
pub const MAX_IDENTIFIER_LEN: usize = 128;
/// Maximum number of bindings allowed in a single session grant.
pub const MAX_BINDINGS_PER_SESSION: usize = 64;
/// Maximum number of log entries returned in a single [`SessionLogResponse`].
pub const MAX_SESSION_LOG_QUERY_LIMIT: u32 = 1_000;
/// Maximum byte length of a non-secret log field (`host`, `path_prefix`, `summary`).
pub const MAX_LOG_FIELD_BYTES: usize = 256;
/// Prefix and random suffix length of a 256-bit PostgreSQL session token (`lpms_<43 base64url>`).
pub const PG_SESSION_TOKEN_PREFIX: &str = "lpms_";
pub const PG_SESSION_TOKEN_RANDOM_CHARS: usize = 43;

/// Returns true iff `c` is a disallowed control or Unicode bidi/format
/// character that could spoof UI approval labels or inject terminal escapes.
pub fn is_disallowed_ui_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// Returns true iff `token` matches the exact 256-bit PostgreSQL session token format.
pub fn is_valid_pg_session_token(token: &str) -> bool {
    let Some(suffix) = token.strip_prefix(PG_SESSION_TOKEN_PREFIX) else {
        return false;
    };
    suffix.len() == PG_SESSION_TOKEN_RANDOM_CHARS
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validated opaque session identifier (`1..=64` ASCII `[A-Za-z0-9_-]`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct SessionId(String);

impl<'de> Deserialize<'de> for SessionId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

impl SessionId {
    pub fn new(raw: impl Into<String>) -> Result<Self, String> {
        let value = raw.into();
        if value.is_empty()
            || value.len() > MAX_SESSION_ID_LEN
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("session_id must be 1..=64 ASCII [A-Za-z0-9_-] characters".to_owned());
        }
        Ok(Self(value))
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// CLI request to open (or resume PostgreSQL bindings of) a Level-3 credential
/// broker session for one project environment.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenSessionRequest {
    pub home: HomeScope,
    pub vault_id: String,
    pub environment: String,
    /// Optional normalized worktree or project root path for display, audit,
    /// and worktree-scoped approval window matching.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_root: Option<String>,
    /// Optional command label (for example `lpm dev` or `lpm exec`) for Vault UI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_label: Option<String>,
    /// Optional subset of binding IDs to open; `None` opens all active bindings
    /// for `(vault_id, environment)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_ids: Option<Vec<String>>,
    /// Requested session lifetime in seconds; validated inside `60..=43_200` (12 h).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_lifetime_secs: Option<u64>,
    /// Preferred local ports (`binding_id -> port`) when resuming PostgreSQL
    /// bindings after an Agent restart. Every port must be inside `23552..=23615`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub resume_ports: BTreeMap<String, u16>,
    /// Existing PostgreSQL session tokens (`binding_id -> lpms_<43 base64url>`)
    /// preserved across an Agent restart so running children keep authenticating
    /// with their already-injected `DATABASE_URL` password.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        with = "zeroizing_string_map"
    )]
    pub resume_pg_tokens: BTreeMap<String, Zeroizing<String>>,
    /// Optional existing session ID that a CLI is trying to resume after an
    /// Agent restart. If the session held HTTPS bindings and the Agent restarted,
    /// the Agent returns `BrokerErrorCode::RestartRequired`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_session_id: Option<SessionId>,
    /// True if the CLI's prior session carried HTTPS API bindings.
    #[serde(default)]
    pub resume_had_https: bool,
    #[serde(default)]
    pub mode: RequestMode,
}

impl fmt::Debug for OpenSessionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenSessionRequest")
            .field("home", &self.home)
            .field("vault_id", &self.vault_id)
            .field("environment", &self.environment)
            .field("project_root", &self.project_root)
            .field("command_label", &self.command_label)
            .field("binding_ids", &self.binding_ids)
            .field("requested_lifetime_secs", &self.requested_lifetime_secs)
            .field("resume_ports", &self.resume_ports)
            .field(
                "resume_pg_token_binding_ids",
                &self.resume_pg_tokens.keys().collect::<Vec<_>>(),
            )
            .field("resume_session_id", &self.resume_session_id)
            .field("resume_had_https", &self.resume_had_https)
            .field("mode", &self.mode)
            .finish()
    }
}

impl OpenSessionRequest {
    pub fn validate(&self) -> Result<(), String> {
        self.home.validate()?;
        if !crate::policy::is_valid_vault_id(&self.vault_id) {
            return Err("invalid vault_id in OpenSessionRequest".to_owned());
        }
        lpm_env::resolver::validate_env_name(&self.environment)
            .map_err(|err| format!("invalid environment name: {err}"))?;
        if let Some(root) = &self.project_root
            && (root.len() > 512 || root.chars().any(is_disallowed_ui_char))
        {
            return Err(
                "project_root exceeds 512 bytes or contains control/bidi characters".to_owned(),
            );
        }
        if let Some(label) = &self.command_label
            && (label.len() > 256 || label.chars().any(is_disallowed_ui_char))
        {
            return Err(
                "command_label exceeds 256 bytes or contains control/bidi characters".to_owned(),
            );
        }
        if let Some(ids) = &self.binding_ids {
            if ids.len() > MAX_BINDINGS_PER_SESSION {
                return Err(format!(
                    "binding_ids exceeds session limit ({MAX_BINDINGS_PER_SESSION})"
                ));
            }
            for id in ids {
                if id.is_empty()
                    || id.len() > MAX_IDENTIFIER_LEN
                    || id.chars().any(char::is_control)
                {
                    return Err("invalid binding_id in binding_ids".to_owned());
                }
            }
        }
        if self.resume_ports.len() > MAX_BINDINGS_PER_SESSION {
            return Err(format!(
                "resume_ports exceeds session limit ({MAX_BINDINGS_PER_SESSION})"
            ));
        }
        for (binding_id, &port) in &self.resume_ports {
            if binding_id.is_empty() || binding_id.len() > MAX_IDENTIFIER_LEN {
                return Err("invalid binding_id in resume_ports".to_owned());
            }
            if !is_in_port_block(port) {
                return Err(format!(
                    "resume port {port} for {binding_id} is outside {PORT_BLOCK_START}..={PORT_BLOCK_END}"
                ));
            }
        }
        if !self.resume_pg_tokens.is_empty() {
            if self.resume_session_id.is_none() {
                return Err("resume_pg_tokens requires resume_session_id".to_owned());
            }
            if self.resume_pg_tokens.len() > MAX_BINDINGS_PER_SESSION {
                return Err(format!(
                    "resume_pg_tokens exceeds session limit ({MAX_BINDINGS_PER_SESSION})"
                ));
            }
            for (binding_id, token) in &self.resume_pg_tokens {
                if binding_id.is_empty()
                    || binding_id.len() > MAX_IDENTIFIER_LEN
                    || binding_id.chars().any(char::is_control)
                {
                    return Err("invalid binding_id in resume_pg_tokens".to_owned());
                }
                if !is_valid_pg_session_token(token) {
                    return Err(format!("invalid PostgreSQL resume token for {binding_id}"));
                }
            }
        }
        if let Some(secs) = self.requested_lifetime_secs
            && !(MIN_BINDING_LIFETIME_SECS..=MAX_BINDING_LIFETIME_SECS).contains(&secs)
        {
            return Err(format!(
                "requested_lifetime_secs {secs} outside {MIN_BINDING_LIFETIME_SECS}..={MAX_BINDING_LIFETIME_SECS}"
            ));
        }
        Ok(())
    }
}

/// Stand-in PostgreSQL connection details returned to the CLI for one binding.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PgStandinGrant {
    pub binding_id: String,
    pub env_key: String,
    pub local_port: u16,
    #[serde(with = "zeroizing_string")]
    pub session_token: Zeroizing<String>,
    /// Environment variable overrides (`DATABASE_URL` or `DB_HOST`/`DB_PORT`/`DB_PASSWORD`).
    #[serde(with = "zeroizing_string_map")]
    pub standin_env: BTreeMap<String, Zeroizing<String>>,
    pub connection_mode: PgConnectionMode,
    /// Non-secret upstream label for CLI banners (e.g. `pooler.supabase.com:6543`).
    pub target_label: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl fmt::Debug for PgStandinGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgStandinGrant")
            .field("binding_id", &self.binding_id)
            .field("env_key", &self.env_key)
            .field("local_port", &self.local_port)
            .field("session_token", &"[REDACTED]")
            .field(
                "standin_env_keys",
                &self.standin_env.keys().collect::<Vec<_>>(),
            )
            .field("connection_mode", &self.connection_mode)
            .field("target_label", &self.target_label)
            .field("warnings", &self.warnings)
            .finish()
    }
}

/// Stand-in HTTPS proxy details returned to the CLI when a session has HTTPS bindings.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HttpProxyGrant {
    pub local_port: u16,
    #[serde(with = "zeroizing_string")]
    pub proxy_url: Zeroizing<String>,
    #[serde(with = "zeroizing_string")]
    pub proxy_token: Zeroizing<String>,
    /// Public ephemeral per-session root CA PEM (private key was discarded).
    pub root_cert_pem: String,
    /// Bound hostnames that the CLI removes from `NO_PROXY` / `no_proxy`.
    pub bound_hosts: Vec<String>,
    /// Mapping `env_key -> format-preserving stand-in` for the child process.
    pub standins: BTreeMap<String, String>,
}

impl fmt::Debug for HttpProxyGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpProxyGrant")
            .field("local_port", &self.local_port)
            .field("proxy_url", &"[REDACTED]")
            .field("proxy_token", &"[REDACTED]")
            .field("root_cert_pem_len", &self.root_cert_pem.len())
            .field("bound_hosts", &self.bound_hosts)
            .field("standin_keys", &self.standins.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// Active Level-3 session returned by [`OpenSessionResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenedSession {
    pub session_id: SessionId,
    pub vault_id: String,
    pub environment: String,
    pub environment_class: EnvironmentClass,
    pub bindings_generation: u64,
    pub expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pg_grants: Vec<PgStandinGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_proxy: Option<HttpProxyGrant>,
    /// Whether the project's Node startup proxy preload switch is enabled.
    #[serde(default = "default_true")]
    pub preload_enabled: bool,
}

#[inline]
const fn default_true() -> bool {
    true
}

/// Reply to [`OpenSessionRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenSessionResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<OpenedSession>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<BrokerError>,
}

/// Request to extend a live session's lease within its 12-hour wall-clock cap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RenewSessionRequest {
    pub session_id: SessionId,
}

/// Reply to [`RenewSessionRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RenewSessionResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<BrokerError>,
}

/// Request to end a live session cleanly when the CLI command exits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CloseSessionRequest {
    pub session_id: SessionId,
    #[serde(default)]
    pub cancel_queries: bool,
}

/// Reply to [`CloseSessionRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CloseSessionResponse {
    pub ok: bool,
    pub existed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<BrokerError>,
}

/// Request to check whether a session is still live.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionStatusRequest {
    pub session_id: SessionId,
}

/// Why a previously known session is no longer active.
///
/// Allows the CLI to distinguish an explicit revocation or expiry (never
/// silently re-opened) from an Agent restart where the session table is empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionEndReason {
    Revoked,
    Expired,
    Closed,
}

/// Reply to [`SessionStatusRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionStatusResponse {
    pub ok: bool,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_reason: Option<SessionEndReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default)]
    pub relay_throttled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<BrokerError>,
}

/// Request to cancel in-flight PostgreSQL queries for a session while the Agent is alive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CancelSessionQueriesRequest {
    pub session_id: SessionId,
}

/// Reply to [`CancelSessionQueriesRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CancelSessionQueriesResponse {
    pub ok: bool,
    pub cancelled_connections: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<BrokerError>,
}

/// Query for structured non-secret session audit log entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionLogQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// Single secret-free entry in the Agent's structured session log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BrokerSessionLogEntry {
    pub timestamp_ms: u64,
    pub session_id: SessionId,
    pub vault_id: String,
    pub kind: SessionLogEntryKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_class: Option<u16>,
    #[serde(default)]
    pub bytes: u64,
    #[serde(default)]
    pub duration_ms: u64,
    pub outcome: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionLogEntryKind {
    HttpRequest,
    PgDatabaseTouched,
    PassthroughFallback,
    KeychainWrite,
    SecurityAlert,
}

/// Reply to [`SessionLogQuery`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionLogResponse {
    pub ok: bool,
    #[serde(default)]
    pub entries: Vec<BrokerSessionLogEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<BrokerError>,
}

/// macOS desktop / power lifecycle events forwarded by the Agent host to
/// `lpm-broker-core`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemLifecycleEvent {
    ScreenLocked,
    ScreenUnlocked,
    SystemWillSleep,
    SystemDidWake,
    FastUserSwitchedOut,
    SessionLoggingOut,
}

/// Summary of an active approval window for Vault's Sessions panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApprovalWindowSummary {
    pub window_id: String,
    pub vault_id: String,
    pub environment_class: EnvironmentClass,
    pub app_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_qualifier: Option<String>,
    pub approved_at_ms: u64,
    pub last_used_at_ms: u64,
    pub idle_expires_at_ms: u64,
    pub hard_expires_at_ms: u64,
}

/// Summary of an active Level-3 session for Vault's Sessions panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActiveSessionSummary {
    pub session_id: SessionId,
    pub vault_id: String,
    pub environment: String,
    pub environment_class: EnvironmentClass,
    pub app_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_qualifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_label: Option<String>,
    pub opened_at_ms: u64,
    pub last_used_at_ms: u64,
    pub expires_at_ms: u64,
    pub pg_binding_count: u32,
    pub http_binding_count: u32,
    #[serde(default)]
    pub touched_databases: Vec<String>,
    #[serde(default)]
    pub binding_use_counts: BTreeMap<String, u64>,
}

/// Persistent security alert surfaced in Vault's Sessions panel and badges even
/// when macOS notification permission is denied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BrokerSecurityAlert {
    pub alert_id: String,
    pub timestamp_ms: u64,
    pub vault_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_id: Option<String>,
    pub kind: String,
    pub summary: String,
    pub holds_binding: bool,
    pub acknowledged: bool,
}

/// Management requests sent exclusively over `dev.lpm.vault.agent.manage` from
/// `LPM Vault.app`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManageRequest {
    ListState,
    RevokeWindow {
        window_id: String,
    },
    RevokeAllWindows {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_id: Option<String>,
    },
    RevokeSession {
        session_id: SessionId,
    },
    RevokeAllSessions {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_id: Option<String>,
    },
    PreApproveWindow {
        home: HomeScope,
        vault_id: String,
        desktop_session_id: String,
        environment_class: EnvironmentClass,
        app_label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_qualifier: Option<String>,
        generation: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration_secs: Option<u64>,
    },
    ReleaseHeldBinding {
        vault_id: String,
        binding_id: String,
    },
    InvalidateVault {
        vault_id: String,
        new_generation: u64,
    },
    NotifySystemEvent {
        event: SystemLifecycleEvent,
    },
    ClearLockedScreenCache {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_id: Option<String>,
    },
    AcknowledgeAlert {
        alert_id: String,
    },
    BeginUpdateDrain,
}

/// Snapshot of live Agent state returned by [`ManageRequest::ListState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentStateSnapshot {
    pub windows: Vec<ApprovalWindowSummary>,
    pub sessions: Vec<ActiveSessionSummary>,
    pub alerts: Vec<BrokerSecurityAlert>,
    pub observed_hosts_by_vault: BTreeMap<String, Vec<String>>,
    pub held_bindings: BTreeMap<String, Vec<String>>,
    pub locked_cache_projects: u32,
    pub locked_cache_bytes: u64,
    pub screen_locked: bool,
    pub update_draining: bool,
    pub relay_throttled: bool,
    pub used_ports: u32,
    pub held_ports: u32,
}

/// Reply to [`ManageRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManageResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<AgentStateSnapshot>,
    #[serde(default)]
    pub revoked_session_ids: Vec<SessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_window_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<BrokerError>,
}

// ---------------------------------------------------------------------------
// Agent <-> Relay protocol (fixed-shape session grants only; zero Keychain ops)
// ---------------------------------------------------------------------------

/// Ephemeral two-level P-256 session CA material generated by the Agent, kept
/// in locked memory, and handed to the Relay so a Relay restart preserves the
/// running app's root CA trust.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelaySessionCaMaterial {
    pub root_cert_pem: String,
    pub intermediate_cert_pem: String,
    #[serde(with = "zeroizing_bytes")]
    pub intermediate_key_der: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for RelaySessionCaMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelaySessionCaMaterial")
            .field("root_cert_pem_len", &self.root_cert_pem.len())
            .field(
                "intermediate_cert_pem_len",
                &self.intermediate_cert_pem.len(),
            )
            .field("intermediate_key_der_len", &self.intermediate_key_der.len())
            .finish()
    }
}

/// Optional chained corporate HTTPS proxy handed to the Relay.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayChainedProxy {
    pub host: String,
    pub port: u16,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_zeroizing_string"
    )]
    pub proxy_authorization: Option<Zeroizing<String>>,
}

impl fmt::Debug for RelayChainedProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayChainedProxy")
            .field("host", &self.host)
            .field("port", &self.port)
            .field(
                "proxy_authorization",
                &self.proxy_authorization.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Fixed-shape PostgreSQL binding grant pushed from Agent to Relay.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayPgBindingGrant {
    pub binding_id: String,
    pub env_key: String,
    pub binding: PostgresqlBinding,
    #[serde(with = "zeroizing_bytes")]
    pub upstream_password: Zeroizing<Vec<u8>>,
    pub local_port: u16,
    #[serde(with = "zeroizing_string")]
    pub session_token: Zeroizing<String>,
    pub max_connections: u32,
    #[serde(default)]
    pub initial_scram_plus_pin: bool,
    /// Credential-group key used to serialize end checks and enforce the
    /// single-failure `28P01` circuit breaker across overlapping sessions.
    pub credential_group_key: String,
}

impl fmt::Debug for RelayPgBindingGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayPgBindingGrant")
            .field("binding_id", &self.binding_id)
            .field("env_key", &self.env_key)
            .field("local_port", &self.local_port)
            .field("upstream_password_len", &self.upstream_password.len())
            .field("session_token", &"[REDACTED]")
            .field("max_connections", &self.max_connections)
            .field("initial_scram_plus_pin", &self.initial_scram_plus_pin)
            .field("credential_group_key", &self.credential_group_key)
            .finish()
    }
}

/// Fixed-shape HTTP API key binding grant pushed from Agent to Relay.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayHttpBindingGrant {
    pub binding_id: String,
    pub env_key: String,
    pub binding: HttpBinding,
    #[serde(with = "zeroizing_bytes")]
    pub real_secret: Zeroizing<Vec<u8>>,
    pub standin: String,
}

impl fmt::Debug for RelayHttpBindingGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayHttpBindingGrant")
            .field("binding_id", &self.binding_id)
            .field("env_key", &self.env_key)
            .field("real_secret_len", &self.real_secret.len())
            .field("standin_len", &self.standin.len())
            .finish()
    }
}

/// Fixed-shape HTTPS session grant pushed from Agent to Relay.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayHttpSessionGrant {
    pub local_port: u16,
    #[serde(with = "zeroizing_string")]
    pub proxy_token: Zeroizing<String>,
    pub ca_material: RelaySessionCaMaterial,
    pub bindings: Vec<RelayHttpBindingGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chained_proxy: Option<RelayChainedProxy>,
}

impl fmt::Debug for RelayHttpSessionGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayHttpSessionGrant")
            .field("local_port", &self.local_port)
            .field("proxy_token", &"[REDACTED]")
            .field("ca_material", &self.ca_material)
            .field("binding_count", &self.bindings.len())
            .field("chained_proxy", &self.chained_proxy)
            .finish()
    }
}

/// Agent-to-Relay request to activate (or re-activate after Relay restart) one session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayGrantRequest {
    pub session_id: SessionId,
    pub vault_id: String,
    pub environment: String,
    pub lifetime_secs: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pg_bindings: Vec<RelayPgBindingGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_session: Option<RelayHttpSessionGrant>,
}

impl RelayGrantRequest {
    pub fn validate(&self) -> Result<(), String> {
        if !crate::policy::is_valid_vault_id(&self.vault_id) {
            return Err("invalid vault_id in RelayGrantRequest".to_owned());
        }
        lpm_env::resolver::validate_env_name(&self.environment)
            .map_err(|err| format!("invalid environment name: {err}"))?;
        if !(MIN_BINDING_LIFETIME_SECS..=MAX_BINDING_LIFETIME_SECS).contains(&self.lifetime_secs) {
            return Err(format!(
                "lifetime_secs {} outside {MIN_BINDING_LIFETIME_SECS}..={MAX_BINDING_LIFETIME_SECS}",
                self.lifetime_secs
            ));
        }
        if self.pg_bindings.is_empty() && self.http_session.is_none() {
            return Err(
                "RelayGrantRequest must include at least one PG binding or HTTP session".to_owned(),
            );
        }
        if self.pg_bindings.len() > MAX_BINDINGS_PER_SESSION {
            return Err("pg_bindings exceeds session limit".to_owned());
        }
        let mut seen_binding_ids = std::collections::BTreeSet::new();
        let mut seen_env_keys = std::collections::BTreeSet::new();
        let mut seen_pg_ports = std::collections::BTreeSet::new();
        for pg in &self.pg_bindings {
            if pg.binding_id.is_empty() || pg.binding_id.len() > MAX_IDENTIFIER_LEN {
                return Err("PG binding_id is invalid".to_owned());
            }
            if !seen_binding_ids.insert(pg.binding_id.as_str()) {
                return Err(format!("duplicate binding_id {:?}", pg.binding_id));
            }
            if !seen_env_keys.insert(pg.env_key.as_str()) {
                return Err(format!("duplicate env_key {:?}", pg.env_key));
            }
            if !is_in_port_block(pg.local_port) {
                return Err(format!(
                    "PG port {} outside {PORT_BLOCK_START}..={PORT_BLOCK_END}",
                    pg.local_port
                ));
            }
            if !seen_pg_ports.insert(pg.local_port) {
                return Err(format!("duplicate PG local_port {}", pg.local_port));
            }
            if pg.session_token.len() < 16 {
                return Err("PG session_token too short".to_owned());
            }
        }
        if let Some(http) = &self.http_session {
            if !is_in_port_block(http.local_port) {
                return Err(format!(
                    "HTTP port {} outside {PORT_BLOCK_START}..={PORT_BLOCK_END}",
                    http.local_port
                ));
            }
            if seen_pg_ports.contains(&http.local_port) {
                return Err(format!(
                    "HTTP local_port {} collides with a PG binding port",
                    http.local_port
                ));
            }
            if http.bindings.is_empty() || http.bindings.len() > MAX_BINDINGS_PER_SESSION {
                return Err("HTTP session binding count invalid".to_owned());
            }
            for b in &http.bindings {
                if b.binding_id.is_empty() || b.binding_id.len() > MAX_IDENTIFIER_LEN {
                    return Err("HTTP binding_id is invalid".to_owned());
                }
                if !seen_binding_ids.insert(b.binding_id.as_str()) {
                    return Err(format!("duplicate binding_id {:?}", b.binding_id));
                }
                if !seen_env_keys.insert(b.env_key.as_str()) {
                    return Err(format!("duplicate env_key {:?}", b.env_key));
                }
            }
            if http.proxy_token.len() != 64
                || !http
                    .proxy_token
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err("HTTP proxy_token must be 64 lowercase hex characters".to_owned());
            }
        }
        Ok(())
    }
}

/// Relay reply to [`RelayGrantRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayGrantResponse {
    pub ok: bool,
    #[serde(default)]
    pub pg_ports: BTreeMap<String, u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduling_priority: Option<i32>,
    #[serde(default)]
    pub relay_throttled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<BrokerError>,
}

/// Agent-to-Relay request to revoke a session within the 100 ms budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayRevokeRequest {
    pub session_id: SessionId,
    #[serde(default = "default_true")]
    pub run_end_checks: bool,
    #[serde(default = "default_true")]
    pub cancel_queries: bool,
}

/// Relay reply to [`RelayRevokeRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayRevokeResponse {
    pub ok: bool,
    pub existed: bool,
    pub drain_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<BrokerError>,
}

/// Session lease held unanswered by the XPC Relay while any session is open so
/// macOS keeps Relay scheduling priority at 31; replying signals drain complete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayLeaseRequest {
    pub lease_id: String,
}

/// Reply sent by the Relay once all sessions have drained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayLeaseResponse {
    pub lease_id: String,
    pub drained: bool,
    pub active_sessions: u32,
}

/// Relay health report including OS scheduling priority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayHealthResponse {
    pub active_sessions: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduling_priority: Option<i32>,
    pub relay_throttled: bool,
    pub pg_sessions: u32,
    pub http_sessions: u32,
}

/// Secret-free telemetry and security events emitted by the Relay and validated
/// by the Agent before recording.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum RelayEvent {
    HttpRequest {
        timestamp_ms: u64,
        session_id: SessionId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        binding_key: Option<String>,
        host: String,
        method: String,
        path_prefix: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status_class: Option<u16>,
        bytes: u64,
        duration_ms: u64,
        outcome: String,
    },
    ObservedConnectHost {
        session_id: SessionId,
        host: String,
    },
    PassthroughFallback {
        timestamp_ms: u64,
        session_id: SessionId,
        host: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        binding_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_hint: Option<String>,
    },
    PgDatabaseTouched {
        timestamp_ms: u64,
        session_id: SessionId,
        binding_id: String,
        database: String,
    },
    PgPrivilegeReport {
        session_id: SessionId,
        binding_id: String,
        warnings: Vec<String>,
    },
    PgEndCheckAlert {
        timestamp_ms: u64,
        session_id: SessionId,
        binding_id: String,
        kind: String,
        summary: String,
        hold_binding: bool,
    },
    HealthSample {
        scheduling_priority: i32,
        relay_throttled: bool,
    },
}

/// Top-level wire request sent strictly from Agent to Relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RelayWireRequest {
    Grant(Box<RelayGrantRequest>),
    Revoke(RelayRevokeRequest),
    RevokeAll,
    #[serde(rename_all = "camelCase")]
    CancelQueries {
        session_id: SessionId,
    },
    Lease(RelayLeaseRequest),
    Health,
    #[serde(rename_all = "camelCase")]
    PollEvents {
        max_events: u32,
    },
}

/// Top-level wire response sent strictly from Relay to Agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RelayWireResponse {
    Grant(RelayGrantResponse),
    Revoke(RelayRevokeResponse),
    #[serde(rename_all = "camelCase")]
    RevokeAll {
        revoked_count: u32,
        drain_ms: u64,
    },
    #[serde(rename_all = "camelCase")]
    CancelQueries {
        ok: bool,
        cancelled_connections: u32,
    },
    Lease(RelayLeaseResponse),
    Health(RelayHealthResponse),
    #[serde(rename_all = "camelCase")]
    Events {
        events: Vec<RelayEvent>,
    },
}

/// Read-only CLI request for authoritative broker binding metadata for one
/// project environment without opening a credential session or releasing secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InspectBindingsRequest {
    pub home: HomeScope,
    pub vault_id: String,
    pub environment: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

impl InspectBindingsRequest {
    pub fn validate(&self) -> Result<(), String> {
        self.home.validate()?;
        if !crate::policy::is_valid_vault_id(&self.vault_id) {
            return Err("invalid vault_id".to_owned());
        }
        if self.environment.is_empty()
            || self.environment.len() > 64
            || self.environment == "."
            || self.environment == ".."
            || !self
                .environment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err("invalid environment name".to_owned());
        }
        if let Some(key) = &self.key
            && (key.is_empty()
                || key.len() > 256
                || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        {
            return Err("invalid key name".to_owned());
        }
        Ok(())
    }
}

/// Strictly allowlisted safe metadata projection of one Through LPM binding
/// returned by the Agent from `ProjectBindingsRecord`. Omits all secrets,
/// session tokens, and unread/unenforced policy fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BindingMetadataProjection {
    pub binding_id: String,
    pub generation: u64,
    pub environment: String,
    pub key: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_id: Option<String>,
    pub label: String,
    pub hidden_form: String,
    pub placeholder_shape: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_reason: Option<String>,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub placements_summary: Vec<String>,
    pub path_policy_summary: String,
    #[serde(default)]
    pub is_admin_class: bool,
}

/// Reply to [`InspectBindingsRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InspectBindingsResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment_class: Option<EnvironmentClass>,
    #[serde(default)]
    pub bindings: Vec<BindingMetadataProjection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<BrokerError>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::{decode_payload, encode_payload};

    #[test]
    fn debug_formatting_redacts_session_and_relay_secrets() {
        let mut standin_env = BTreeMap::new();
        standin_env.insert(
            "DATABASE_URL".to_owned(),
            Zeroizing::new("postgresql://postgres:lpms_SECRET_PG_TOKEN@127.0.0.1:23552/db".into()),
        );
        let pg = PgStandinGrant {
            binding_id: "pg-1".to_owned(),
            env_key: "DATABASE_URL".to_owned(),
            local_port: 23552,
            session_token: Zeroizing::new("lpms_SECRET_PG_TOKEN".to_owned()),
            standin_env,
            connection_mode: PgConnectionMode::Direct,
            target_label: "db.example.com:5432".to_owned(),
            warnings: vec![],
        };
        let pg_dbg = format!("{pg:?}");
        assert!(!pg_dbg.contains("SECRET_PG_TOKEN"));
        assert!(pg_dbg.contains("[REDACTED]"));

        let http = HttpProxyGrant {
            local_port: 23553,
            proxy_url: Zeroizing::new("http://lpm:SECRET_HTTP_PROXY_TOKEN@127.0.0.1:23553".into()),
            proxy_token: Zeroizing::new("SECRET_HTTP_PROXY_TOKEN".to_owned()),
            root_cert_pem: "-----BEGIN CERTIFICATE-----\n".to_owned(),
            bound_hosts: vec!["api.openai.com".to_owned()],
            standins: BTreeMap::from([("OPENAI_API_KEY".to_owned(), "standin_abc".to_owned())]),
        };
        let http_dbg = format!("{http:?}");
        assert!(!http_dbg.contains("SECRET_HTTP_PROXY_TOKEN"));

        let ca = RelaySessionCaMaterial {
            root_cert_pem: "root".to_owned(),
            intermediate_cert_pem: "inter".to_owned(),
            intermediate_key_der: Zeroizing::new(b"PRIVATE_CA_KEY_BYTES".to_vec()),
        };
        let ca_dbg = format!("{ca:?}");
        assert!(!ca_dbg.contains("PRIVATE_CA_KEY_BYTES"));
    }

    #[test]
    fn session_id_and_open_session_request_enforce_port_block_and_lifetime_bounds() {
        assert!(SessionId::new("").is_err());
        assert!(SessionId::new("bad/id").is_err());
        assert!(SessionId::new("sess_01-abc").is_ok());

        let mut req = OpenSessionRequest {
            home: HomeScope {
                home_digest: "a".repeat(64),
                credential_scope: None,
            },
            vault_id: "proj-1".to_owned(),
            environment: "default".to_owned(),
            project_root: None,
            command_label: Some("lpm dev".to_owned()),
            binding_ids: None,
            requested_lifetime_secs: Some(3600),
            resume_ports: BTreeMap::from([("pg-1".to_owned(), 23552)]),
            resume_pg_tokens: BTreeMap::new(),
            resume_session_id: None,
            resume_had_https: false,
            mode: RequestMode::Normal,
        };
        assert!(req.validate().is_ok());

        req.resume_ports.insert("pg-1".to_owned(), 5432);
        assert!(req.validate().is_err());

        req.resume_ports.insert("pg-1".to_owned(), 23552);
        req.requested_lifetime_secs = Some(MAX_BINDING_LIFETIME_SECS + 1);
        assert!(req.validate().is_err());

        // resume_pg_tokens requires resume_session_id, enforces token syntax, and redacts Debug.
        req.requested_lifetime_secs = Some(3600);
        let valid_tok = format!("lpms_{}", "A".repeat(43));
        req.resume_pg_tokens
            .insert("pg-1".to_owned(), Zeroizing::new(valid_tok.clone()));
        assert!(req.validate().is_err());

        req.resume_session_id = Some(SessionId::new("ses_prev").unwrap());
        assert!(req.validate().is_ok());
        assert!(!format!("{req:?}").contains(&valid_tok));

        req.resume_pg_tokens
            .insert("pg-1".to_owned(), Zeroizing::new("short-token".to_owned()));
        assert!(req.validate().is_err());

        // Bidi, line/paragraph separator, zero-width, and tag characters in UI labels must be rejected.
        req.resume_pg_tokens.clear();
        for bad in [
            "lpm run build\u{202E}evil",
            "lpm run\u{2028}spoof",
            "lpm run\u{2029}spoof",
            "lpm\u{200B}run",
            "lpm\u{E0041}run",
        ] {
            req.command_label = Some(bad.to_owned());
            assert!(req.validate().is_err(), "expected rejection for {bad:?}");
        }
    }

    #[test]
    fn relay_wire_messages_round_trip_without_losing_fields() {
        let req = RelayWireRequest::Lease(RelayLeaseRequest {
            lease_id: "lease-1".to_owned(),
        });
        let encoded = encode_payload(&req).expect("encode");
        let decoded: RelayWireRequest = decode_payload(&encoded).expect("decode");
        assert_eq!(decoded, req);
    }
}
