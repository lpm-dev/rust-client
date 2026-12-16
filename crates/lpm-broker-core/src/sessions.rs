//! Level-3 broker session lifecycle, Relay restart re-grant synthesis,
//! Agent restart PG resume vs HTTPS restart-required enforcement, validated
//! session activity log, persistent security alerts, held bindings, and
//! non-secret mutating `OperationId` replay deduplication.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use lpm_broker_protocol::{
    ActiveSessionSummary, BrokerError, BrokerErrorCode, BrokerSecurityAlert, BrokerSessionLogEntry,
    CloseSessionResponse, EnvironmentClass, HttpProxyGrant, MAX_LOG_FIELD_BYTES,
    MAX_SESSION_LOG_QUERY_LIMIT, OpenSessionRequest, OpenedSession, OperationId, PgStandinGrant,
    RelayChainedProxy, RelayEvent, RelayGrantRequest, RelayHttpBindingGrant, RelayHttpSessionGrant,
    RelayPgBindingGrant, RelayRevokeRequest, RenewSessionResponse, SessionEndReason, SessionId,
    SessionLogEntryKind, SessionLogQuery, SessionStatusResponse, TypedKeychainResult,
    classify_environment, is_valid_pg_session_token,
};
use lpm_env_companion::brokered::{
    HttpBinding, MAX_BINDING_LIFETIME_SECS, MIN_BINDING_LIFETIME_SECS, PostgresqlBinding,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::ca::{generate_session_ca, normalize_permitted_hosts};
use crate::mlock::LockedBytes;
use crate::ports::{PortAllocError, PortBlockAllocator};
use crate::standin::{
    build_pg_standin_env, generate_http_placeholder, generate_http_proxy_token, generate_opaque_id,
    generate_pg_session_token,
};

/// Maximum wall-clock lifetime of any Level-3 session (12 hours).
pub const MAX_SESSION_LIFETIME_MS: u64 = MAX_BINDING_LIFETIME_SECS * 1_000;
/// Default renewable liveness lease for a Level-3 session (5 minutes).
///
/// The CLI renews periodically while running; if the CLI crashes or is killed,
/// the session expires after one missed lease window instead of holding ports
/// for the full 12-hour hard cap.
pub const DEFAULT_SESSION_LEASE_SECS: u64 = 5 * 60;
pub const DEFAULT_SESSION_LEASE_MS: u64 = DEFAULT_SESSION_LEASE_SECS * 1_000;
/// Minimum wall-clock jump while `sleeping_since_ms` is armed that proves the
/// host actually suspended (ignoring short pre-sleep ticks between
/// `NSWorkspace.willSleepNotification` and CPU suspension).
const SLEEP_GAP_THRESHOLD_MS: u64 = 60_000;
/// Default per-binding concurrent PostgreSQL connection cap.
pub const DEFAULT_PG_MAX_CONNECTIONS: u32 = 32;
/// Maximum structured log entries retained in the Agent ring buffer.
pub const MAX_SESSION_LOG_ENTRIES: usize = 2_000;
/// Maximum persistent security alerts retained in memory.
pub const MAX_SECURITY_ALERTS: usize = 256;
/// Maximum observed CONNECT hosts tracked per vault.
pub const MAX_OBSERVED_HOSTS_PER_VAULT: usize = 256;
/// Maximum touched databases tracked per session.
pub const MAX_TOUCHED_DATABASES_PER_SESSION: usize = 64;
/// Retention window for ended-session tombstones (12 hours, so a revoked or
/// expired session can never be silently resumed by a CLI auto-resume loop).
pub const ENDED_SESSION_TOMBSTONE_MS: u64 = 12 * 60 * 60 * 1_000;
/// Retention window for ended-session secret scrubbers while off-path PG end
/// checks complete (120 seconds).
pub const ENDED_SESSION_SCRUB_WINDOW_MS: u64 = 120_000;
/// Maximum ended-session tombstones retained in memory.
pub const MAX_ENDED_SESSION_TOMBSTONES: usize = 1_024;
/// TTL for `OperationId` replay cache entries (5 minutes).
pub const REPLAY_CACHE_TTL_MS: u64 = 5 * 60 * 1_000;
/// Maximum cached `OperationId` outcomes.
pub const MAX_REPLAY_CACHE_ENTRIES: usize = 1_024;

/// Decrypted PostgreSQL binding input prepared by the Agent host for session open.
#[derive(Clone)]
pub struct ResolvedPgBinding {
    pub binding_id: String,
    pub env_key: String,
    pub binding: PostgresqlBinding,
    pub upstream_password: Zeroizing<Vec<u8>>,
    pub max_connections: Option<u32>,
    pub lifetime_secs: Option<u64>,
    pub initial_scram_plus_pin: bool,
}

/// Decrypted HTTPS binding input prepared by the Agent host for session open.
#[derive(Clone)]
pub struct ResolvedHttpBinding {
    pub binding_id: String,
    pub env_key: String,
    pub binding: HttpBinding,
    pub real_secret: Zeroizing<Vec<u8>>,
    pub lifetime_secs: Option<u64>,
}

/// Approval policy under which a session is being opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionApprovalMode {
    /// Project requires a live, scope-matched approval window (`window_id` MUST
    /// be present and verified against `WindowManager`).
    #[default]
    RequireWindow,
    /// Project has approval turned off; no window ID is required.
    ApprovalOff,
}

/// Caller metadata bound to a newly opened session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionOpenMetadata {
    #[serde(default)]
    pub desktop_session_id: String,
    pub app_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_qualifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_id: Option<String>,
    #[serde(default)]
    pub approval_mode: SessionApprovalMode,
    pub bindings_generation: u64,
    #[serde(default)]
    pub sensitive_environments: BTreeSet<String>,
    #[serde(default = "default_true")]
    pub preload_enabled: bool,
}

#[inline]
const fn default_true() -> bool {
    true
}

/// Result of preparing a new Level-3 session before pushing its grant to the Relay.
#[derive(Debug, Clone)]
pub struct PreparedSessionOpen {
    pub opened: OpenedSession,
    pub relay_grant: RelayGrantRequest,
}

/// Persisted non-secret tombstone for an ended session so revoked/expired/closed
/// sessions can never be silently resumed after an Agent restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PersistedEndedSession {
    pub session_id: SessionId,
    #[serde(default)]
    pub home_digest: String,
    pub vault_id: String,
    pub reason: SessionEndReason,
    pub ended_at_ms: u64,
    pub hard_expires_at_ms: u64,
    /// Non-secret PG binding IDs owned by the ended session so asynchronous
    /// post-revoke end-check alerts arriving after an Agent restart can still
    /// verify ownership and apply `hold_binding`.
    #[serde(default)]
    pub pg_binding_ids: Vec<String>,
}

/// Persisted non-secret hard deadline and PG session-token digests for an
/// active session so repeated Agent restarts + PG resumes can never extend past
/// the original 12-hour cap and can only preserve authentic prior PG tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PersistedSessionDeadline {
    pub session_id: SessionId,
    pub hard_expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pg_token_digests: BTreeMap<String, String>,
}

/// Non-secret held-binding, alert, tombstone, and session-deadline state
/// persisted by the Agent host across restarts and updates.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PersistentBrokerState {
    #[serde(default)]
    pub held_bindings: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub alerts: Vec<BrokerSecurityAlert>,
    #[serde(default)]
    pub ended_sessions: Vec<PersistedEndedSession>,
    #[serde(default)]
    pub active_session_deadlines: Vec<PersistedSessionDeadline>,
}

struct LockedPgGrant {
    binding_id: String,
    env_key: String,
    binding: PostgresqlBinding,
    upstream_password: LockedBytes,
    local_port: u16,
    session_token: LockedBytes,
    max_connections: u32,
    initial_scram_plus_pin: bool,
    credential_group_key: String,
}

struct LockedHttpBindingGrant {
    binding_id: String,
    env_key: String,
    binding: HttpBinding,
    real_secret: LockedBytes,
    standin: String,
}

struct LockedChainedProxy {
    host: String,
    port: u16,
    proxy_authorization: Option<LockedBytes>,
}

struct LockedHttpSessionGrant {
    local_port: u16,
    proxy_token: LockedBytes,
    root_cert_pem: String,
    intermediate_cert_pem: String,
    intermediate_key_der: LockedBytes,
    bindings: Vec<LockedHttpBindingGrant>,
    chained_proxy: Option<LockedChainedProxy>,
}

struct LockedRelayGrant {
    session_id: SessionId,
    vault_id: String,
    environment: String,
    pg_bindings: Vec<LockedPgGrant>,
    http_session: Option<LockedHttpSessionGrant>,
}

impl LockedRelayGrant {
    fn from_grant(grant: &RelayGrantRequest) -> Self {
        let pg_bindings = grant
            .pg_bindings
            .iter()
            .map(|pg| LockedPgGrant {
                binding_id: pg.binding_id.clone(),
                env_key: pg.env_key.clone(),
                binding: pg.binding.clone(),
                upstream_password: LockedBytes::from_slice(&pg.upstream_password),
                local_port: pg.local_port,
                session_token: LockedBytes::from_slice(pg.session_token.as_bytes()),
                max_connections: pg.max_connections,
                initial_scram_plus_pin: pg.initial_scram_plus_pin,
                credential_group_key: pg.credential_group_key.clone(),
            })
            .collect();
        let http_session = grant
            .http_session
            .as_ref()
            .map(|http| LockedHttpSessionGrant {
                local_port: http.local_port,
                proxy_token: LockedBytes::from_slice(http.proxy_token.as_bytes()),
                root_cert_pem: http.ca_material.root_cert_pem.clone(),
                intermediate_cert_pem: http.ca_material.intermediate_cert_pem.clone(),
                intermediate_key_der: LockedBytes::from_slice(
                    &http.ca_material.intermediate_key_der,
                ),
                bindings: http
                    .bindings
                    .iter()
                    .map(|b| LockedHttpBindingGrant {
                        binding_id: b.binding_id.clone(),
                        env_key: b.env_key.clone(),
                        binding: b.binding.clone(),
                        real_secret: LockedBytes::from_slice(&b.real_secret),
                        standin: b.standin.clone(),
                    })
                    .collect(),
                chained_proxy: http.chained_proxy.as_ref().map(|cp| LockedChainedProxy {
                    host: cp.host.clone(),
                    port: cp.port,
                    proxy_authorization: cp
                        .proxy_authorization
                        .as_ref()
                        .map(|a| LockedBytes::from_slice(a.as_bytes())),
                }),
            });
        Self {
            session_id: grant.session_id.clone(),
            vault_id: grant.vault_id.clone(),
            environment: grant.environment.clone(),
            pg_bindings,
            http_session,
        }
    }

    fn to_relay_grant(&self, lifetime_secs: u64) -> RelayGrantRequest {
        let pg_bindings = self
            .pg_bindings
            .iter()
            .map(|pg| RelayPgBindingGrant {
                binding_id: pg.binding_id.clone(),
                env_key: pg.env_key.clone(),
                binding: pg.binding.clone(),
                upstream_password: Zeroizing::new(pg.upstream_password.as_slice().to_vec()),
                local_port: pg.local_port,
                session_token: Zeroizing::new(
                    String::from_utf8_lossy(pg.session_token.as_slice()).into_owned(),
                ),
                max_connections: pg.max_connections,
                initial_scram_plus_pin: pg.initial_scram_plus_pin,
                credential_group_key: pg.credential_group_key.clone(),
            })
            .collect();
        let http_session = self
            .http_session
            .as_ref()
            .map(|http| RelayHttpSessionGrant {
                local_port: http.local_port,
                proxy_token: Zeroizing::new(
                    String::from_utf8_lossy(http.proxy_token.as_slice()).into_owned(),
                ),
                ca_material: lpm_broker_protocol::RelaySessionCaMaterial {
                    root_cert_pem: http.root_cert_pem.clone(),
                    intermediate_cert_pem: http.intermediate_cert_pem.clone(),
                    intermediate_key_der: Zeroizing::new(
                        http.intermediate_key_der.as_slice().to_vec(),
                    ),
                },
                bindings: http
                    .bindings
                    .iter()
                    .map(|b| RelayHttpBindingGrant {
                        binding_id: b.binding_id.clone(),
                        env_key: b.env_key.clone(),
                        binding: b.binding.clone(),
                        real_secret: Zeroizing::new(b.real_secret.as_slice().to_vec()),
                        standin: b.standin.clone(),
                    })
                    .collect(),
                chained_proxy: http.chained_proxy.as_ref().map(|cp| RelayChainedProxy {
                    host: cp.host.clone(),
                    port: cp.port,
                    proxy_authorization: cp.proxy_authorization.as_ref().map(|a| {
                        Zeroizing::new(String::from_utf8_lossy(a.as_slice()).into_owned())
                    }),
                }),
            });
        RelayGrantRequest {
            session_id: self.session_id.clone(),
            vault_id: self.vault_id.clone(),
            environment: self.environment.clone(),
            lifetime_secs,
            pg_bindings,
            http_session,
        }
    }

    fn known_secrets(&self) -> Vec<&[u8]> {
        let mut out = Vec::new();
        for pg in &self.pg_bindings {
            if !pg.upstream_password.is_empty() {
                out.push(pg.upstream_password.as_slice());
            }
            if !pg.session_token.is_empty() {
                out.push(pg.session_token.as_slice());
            }
        }
        if let Some(http) = &self.http_session {
            if !http.proxy_token.is_empty() {
                out.push(http.proxy_token.as_slice());
            }
            for b in &http.bindings {
                if !b.real_secret.is_empty() {
                    out.push(b.real_secret.as_slice());
                }
            }
            if let Some(cp) = &http.chained_proxy
                && let Some(auth) = &cp.proxy_authorization
                && !auth.is_empty()
            {
                out.push(auth.as_slice());
            }
        }
        out
    }

    fn into_scrub_secrets(self) -> Vec<LockedBytes> {
        let mut out = Vec::new();
        for pg in self.pg_bindings {
            if !pg.upstream_password.is_empty() {
                out.push(pg.upstream_password);
            }
            if !pg.session_token.is_empty() {
                out.push(pg.session_token);
            }
        }
        if let Some(http) = self.http_session {
            if !http.proxy_token.is_empty() {
                out.push(http.proxy_token);
            }
            for b in http.bindings {
                if !b.real_secret.is_empty() {
                    out.push(b.real_secret);
                }
            }
            if let Some(cp) = http.chained_proxy
                && let Some(auth) = cp.proxy_authorization
                && !auth.is_empty()
            {
                out.push(auth);
            }
        }
        out
    }
}

struct ResumedPredecessor {
    session_id: SessionId,
    hard_expires_at_ms: Option<u64>,
    pg_token_digests: Option<BTreeMap<String, String>>,
}

struct LiveSession {
    session_id: SessionId,
    home_digest: String,
    vault_id: String,
    environment: String,
    environment_class: EnvironmentClass,
    app_label: String,
    agent_qualifier: Option<String>,
    window_id: Option<String>,
    project_root: Option<String>,
    command_label: Option<String>,
    opened_at_ms: u64,
    last_used_at_ms: u64,
    lease_ttl_ms: u64,
    expires_at_ms: u64,
    hard_expires_at_ms: u64,
    /// Single `mlock`-pinned source of truth for all session secrets and grant
    /// metadata while the session is live (no duplicate unlocked heap copies).
    grant: LockedRelayGrant,
    pg_binding_ids: BTreeSet<String>,
    http_env_keys: BTreeSet<String>,
    touched_databases: BTreeSet<String>,
    binding_use_counts: BTreeMap<String, u64>,
    resumed_from: Option<ResumedPredecessor>,
}

impl LiveSession {
    fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms || now_ms >= self.hard_expires_at_ms
    }

    fn effective_expires_at_ms(&self) -> u64 {
        self.expires_at_ms.min(self.hard_expires_at_ms)
    }

    fn to_summary(&self) -> ActiveSessionSummary {
        let http_binding_count = self
            .grant
            .http_session
            .as_ref()
            .map_or(0, |h| h.bindings.len() as u32);
        ActiveSessionSummary {
            session_id: self.session_id.clone(),
            vault_id: self.vault_id.clone(),
            environment: self.environment.clone(),
            environment_class: self.environment_class,
            app_label: self.app_label.clone(),
            agent_qualifier: self.agent_qualifier.clone(),
            project_root: self.project_root.clone(),
            command_label: self.command_label.clone(),
            opened_at_ms: self.opened_at_ms,
            last_used_at_ms: self.last_used_at_ms,
            expires_at_ms: self.effective_expires_at_ms(),
            pg_binding_count: self.grant.pg_bindings.len() as u32,
            http_binding_count,
            touched_databases: self.touched_databases.iter().cloned().collect(),
            binding_use_counts: self.binding_use_counts.clone(),
        }
    }

    fn known_secrets(&self) -> Vec<&[u8]> {
        self.grant.known_secrets()
    }
}

struct EndedSessionInfo {
    home_digest: String,
    vault_id: String,
    reason: SessionEndReason,
    ended_at_ms: u64,
    hard_expires_at_ms: u64,
    pg_binding_ids: BTreeSet<String>,
    /// Retained briefly (`ENDED_SESSION_SCRUB_WINDOW_MS`) so asynchronous PG
    /// end-check alerts arriving after revoke are still scrubbed against the
    /// session's real secrets; cleared and zeroized once the window elapses.
    scrub_secrets: Vec<LockedBytes>,
}

struct StoredLogEntry {
    home_digest: String,
    entry: BrokerSessionLogEntry,
}

const POST_SCRUB_WINDOW_ALERT_SUMMARY: &str = "Post-session PostgreSQL privilege check flagged an alert (summary redacted after retention window)";

/// Pure sans-IO Level-3 session manager.
#[derive(Default)]
pub struct SessionManager {
    ports: PortBlockAllocator,
    sessions: BTreeMap<SessionId, LiveSession>,
    ended_sessions: BTreeMap<SessionId, EndedSessionInfo>,
    /// Non-secret hard-expiry deadlines imported across Agent restarts so
    /// resumed sessions can never extend past their original 12-hour cap.
    known_session_deadlines: BTreeMap<SessionId, u64>,
    /// Non-secret SHA-256 digests (`binding_id -> hex(sha256(token))`) for
    /// active/vanished PG sessions so `resume_pg_tokens` can only preserve
    /// tokens that actually belonged to the vanished predecessor session.
    known_session_token_digests: BTreeMap<SessionId, BTreeMap<String, String>>,
    /// Relay revoke requests queued whenever any method reaps an expired
    /// session, drained by `BrokerCore::tick` so no revoke is ever dropped.
    pending_relay_revokes: BTreeMap<SessionId, RelayRevokeRequest>,
    logs: VecDeque<StoredLogEntry>,
    alerts: VecDeque<BrokerSecurityAlert>,
    observed_hosts_by_vault: BTreeMap<String, BTreeSet<String>>,
    /// Bindings held strictly due to own-password failure (`hold_binding == true`).
    held_bindings: BTreeMap<String, BTreeSet<String>>,
    update_draining: bool,
    relay_throttled: bool,
    sleeping_since_ms: Option<u64>,
    last_now_ms: u64,
}

impl SessionManager {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn ports(&self) -> &PortBlockAllocator {
        &self.ports
    }

    #[inline]
    pub fn is_update_draining(&self) -> bool {
        self.update_draining
    }

    #[inline]
    pub fn begin_update_drain(&mut self) {
        self.update_draining = true;
    }

    #[inline]
    pub fn set_relay_throttled(&mut self, throttled: bool) {
        self.relay_throttled = throttled;
    }

    #[inline]
    pub fn is_relay_throttled(&self) -> bool {
        self.relay_throttled
    }

    #[inline]
    pub(crate) fn observe_now_ms(&mut self, now_ms: u64) {
        self.last_now_ms = self.last_now_ms.max(now_ms);
    }

    /// Pauses renewable liveness leases across system sleep while keeping the
    /// 12-hour wall-clock hard cap advancing through sleep.
    pub fn on_system_sleep(&mut self, now_ms: u64) {
        self.reap_expired(now_ms);
        self.sleeping_since_ms = Some(now_ms);
    }

    /// Explicitly finishes a sleep pause on wake, extending live leases by the
    /// elapsed sleep duration (clamped to each session's 12-hour hard cap).
    pub fn on_system_wake(&mut self, now_ms: u64) {
        if let Some(sleep_start) = self.sleeping_since_ms.take()
            && now_ms > sleep_start
        {
            let sleep_delta = now_ms - sleep_start;
            for session in self.sessions.values_mut() {
                session.expires_at_ms = session
                    .expires_at_ms
                    .saturating_add(sleep_delta)
                    .min(session.hard_expires_at_ms);
            }
        }
        self.reap_expired(now_ms);
    }

    #[cfg(test)]
    pub(crate) fn allocate_test_orphan_ports(
        &mut self,
        sid: &SessionId,
        pg_count: usize,
        need_http: bool,
        now_ms: u64,
    ) {
        let reqs: Vec<(String, Option<u16>, bool)> = (0..pg_count)
            .map(|i| (format!("pg-orphan-{i}"), None, false))
            .collect();
        let _ = self
            .ports
            .allocate_session(now_ms, sid, &reqs, need_http)
            .expect("allocate orphan test ports");
    }

    fn insert_ended_tombstone(&mut self, sid: SessionId, info: EndedSessionInfo) {
        if !self.ended_sessions.contains_key(&sid) {
            while self.ended_sessions.len() >= MAX_ENDED_SESSION_TOMBSTONES {
                let Some(oldest) = self
                    .ended_sessions
                    .iter()
                    .min_by_key(|(_, info)| info.ended_at_ms)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                self.ended_sessions.remove(&oldest);
            }
        }
        self.ended_sessions.insert(sid, info);
    }

    #[inline]
    pub fn active_session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Exports non-secret held bindings, unacknowledged security alerts, ended
    /// session tombstones, and active session deadlines so the Agent host can
    /// persist them across restarts or updates.
    pub fn export_persistent_state(&self) -> PersistentBrokerState {
        let mut active_session_deadlines: Vec<PersistedSessionDeadline> = self
            .sessions
            .iter()
            .map(|(sid, s)| {
                let pg_token_digests = s
                    .grant
                    .pg_bindings
                    .iter()
                    .map(|pg| {
                        (
                            pg.binding_id.clone(),
                            sha256_hex(pg.session_token.as_slice()),
                        )
                    })
                    .collect();
                PersistedSessionDeadline {
                    session_id: sid.clone(),
                    hard_expires_at_ms: s.hard_expires_at_ms,
                    pg_token_digests,
                }
            })
            .collect();
        for (sid, &deadline) in &self.known_session_deadlines {
            if !self.sessions.contains_key(sid) && !self.ended_sessions.contains_key(sid) {
                active_session_deadlines.push(PersistedSessionDeadline {
                    session_id: sid.clone(),
                    hard_expires_at_ms: deadline,
                    pg_token_digests: self
                        .known_session_token_digests
                        .get(sid)
                        .cloned()
                        .unwrap_or_default(),
                });
            }
        }
        PersistentBrokerState {
            held_bindings: self.held_bindings_snapshot(),
            alerts: self
                .alerts
                .iter()
                .filter(|a| !a.acknowledged || a.holds_binding)
                .cloned()
                .collect(),
            ended_sessions: self
                .ended_sessions
                .iter()
                .map(|(sid, info)| PersistedEndedSession {
                    session_id: sid.clone(),
                    home_digest: info.home_digest.clone(),
                    vault_id: info.vault_id.clone(),
                    reason: info.reason,
                    ended_at_ms: info.ended_at_ms,
                    hard_expires_at_ms: info.hard_expires_at_ms,
                    pg_binding_ids: info.pg_binding_ids.iter().cloned().collect(),
                })
                .collect(),
            active_session_deadlines,
        }
    }

    /// Restores previously persisted non-secret held bindings, sanitized
    /// alerts, ended-session tombstones, and original session deadlines on
    /// Agent startup.
    pub fn import_persistent_state(&mut self, state: PersistentBrokerState) {
        for (vault_id, bindings) in state.held_bindings {
            let clean_vid = sanitize_text(&vault_id, &[]);
            if clean_vid.is_empty() {
                continue;
            }
            let set = self.held_bindings.entry(clean_vid).or_default();
            for bid in bindings {
                let clean_bid = sanitize_text(&bid, &[]);
                if !clean_bid.is_empty() {
                    set.insert(clean_bid);
                }
            }
        }
        for alert in state.alerts.into_iter().take(MAX_SECURITY_ALERTS) {
            let clean_id = sanitize_text(&alert.alert_id, &[]);
            if clean_id.is_empty() || self.alerts.iter().any(|a| a.alert_id == clean_id) {
                continue;
            }
            self.push_alert(BrokerSecurityAlert {
                alert_id: clean_id,
                timestamp_ms: alert.timestamp_ms,
                vault_id: sanitize_text(&alert.vault_id, &[]),
                session_id: alert.session_id,
                binding_id: alert.binding_id.map(|b| sanitize_text(&b, &[])),
                kind: sanitize_text(&alert.kind, &[]),
                summary: sanitize_text(&alert.summary, &[]),
                holds_binding: alert.holds_binding,
                acknowledged: alert.acknowledged,
            });
        }
        for ended in state
            .ended_sessions
            .into_iter()
            .take(MAX_ENDED_SESSION_TOMBSTONES)
        {
            self.insert_ended_tombstone(
                ended.session_id,
                EndedSessionInfo {
                    home_digest: sanitize_text(&ended.home_digest, &[]),
                    vault_id: sanitize_text(&ended.vault_id, &[]),
                    reason: ended.reason,
                    ended_at_ms: ended.ended_at_ms,
                    hard_expires_at_ms: ended.hard_expires_at_ms,
                    pg_binding_ids: ended
                        .pg_binding_ids
                        .into_iter()
                        .map(|b| sanitize_text(&b, &[]))
                        .filter(|b| !b.is_empty())
                        .collect(),
                    scrub_secrets: Vec::new(),
                },
            );
        }
        for dl in state
            .active_session_deadlines
            .into_iter()
            .take(MAX_ENDED_SESSION_TOMBSTONES)
        {
            if !self.ended_sessions.contains_key(&dl.session_id) {
                self.known_session_deadlines
                    .insert(dl.session_id.clone(), dl.hard_expires_at_ms);
                if !dl.pg_token_digests.is_empty() {
                    let clean_digests: BTreeMap<String, String> = dl
                        .pg_token_digests
                        .into_iter()
                        .filter(|(k, v)| {
                            !k.is_empty()
                                && v.len() == 64
                                && v.bytes().all(|b| b.is_ascii_hexdigit())
                        })
                        .map(|(k, v)| (k, v.to_ascii_lowercase()))
                        .collect();
                    if !clean_digests.is_empty() {
                        self.known_session_token_digests
                            .insert(dl.session_id, clean_digests);
                    }
                }
            }
        }
    }

    /// Reaps expired sessions, expired port holds, and aged tombstones,
    /// queuing Relay revoke requests into `pending_relay_revokes` so callers
    /// that do not drain revokes directly never drop a Relay revoke.
    pub fn reap_expired(&mut self, now_ms: u64) -> Vec<RelayRevokeRequest> {
        self.observe_now_ms(now_ms);
        if let Some(sleep_start) = self.sleeping_since_ms
            && now_ms > sleep_start
        {
            let sleep_delta = now_ms.saturating_sub(sleep_start);
            if sleep_delta >= SLEEP_GAP_THRESHOLD_MS {
                self.sleeping_since_ms = None;
                for session in self.sessions.values_mut() {
                    session.expires_at_ms = session
                        .expires_at_ms
                        .saturating_add(sleep_delta)
                        .min(session.hard_expires_at_ms);
                }
            } else {
                // Pre-sleep ticks between `willSleepNotification` and CPU
                // suspension keep advancing `sleeping_since_ms` rather than
                // disarming the sleep pause prematurely.
                self.sleeping_since_ms = Some(now_ms);
            }
        }
        self.ports.reap_expired_holds(now_ms);
        for info in self.ended_sessions.values_mut() {
            if !info.scrub_secrets.is_empty()
                && now_ms.saturating_sub(info.ended_at_ms) >= ENDED_SESSION_SCRUB_WINDOW_MS
            {
                info.scrub_secrets.clear();
            }
        }
        self.ended_sessions
            .retain(|_, info| now_ms.saturating_sub(info.ended_at_ms) < ENDED_SESSION_TOMBSTONE_MS);
        self.known_session_deadlines
            .retain(|_, &mut exp| now_ms < exp.saturating_add(ENDED_SESSION_TOMBSTONE_MS));
        self.known_session_token_digests
            .retain(|sid, _| self.known_session_deadlines.contains_key(sid));

        let expired_ids: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.is_expired(now_ms))
            .map(|(id, _)| id.clone())
            .collect();
        let mut revokes = Vec::with_capacity(expired_ids.len());
        for sid in expired_ids {
            if let Some(session) = self.sessions.remove(&sid) {
                self.ports.release_session(now_ms, &sid);
                self.record_ended_session(&sid, session, SessionEndReason::Expired, now_ms);
                let req = RelayRevokeRequest {
                    session_id: sid.clone(),
                    run_end_checks: true,
                    cancel_queries: true,
                };
                self.pending_relay_revokes.insert(sid, req.clone());
                revokes.push(req);
            }
        }
        revokes
    }

    /// Reaps expired sessions at `now_ms` and drains ALL accumulated pending
    /// Relay revoke requests (including those reaped earlier during status,
    /// renew, open, or relay-event calls).
    pub fn drain_pending_relay_revokes(&mut self, now_ms: u64) -> Vec<RelayRevokeRequest> {
        self.reap_expired(now_ms);
        std::mem::take(&mut self.pending_relay_revokes)
            .into_values()
            .collect()
    }

    /// Recovers safely after a mutex poison by revoking and tombstoning every
    /// previously live session, queuing their Relay revokes into
    /// `pending_relay_revokes` (preserving any already queued revokes,
    /// `update_draining`, held bindings, alerts, and tombstones), and moving
    /// their ports into a 60-second hold so no new session immediately collides
    /// with a port Relay is still tearing down.
    pub fn recover_after_panic(&mut self) {
        let now_ms = self.last_now_ms;
        let live_ids: Vec<SessionId> = self.sessions.keys().cloned().collect();
        for sid in live_ids {
            if let Some(session) = self.sessions.remove(&sid) {
                self.ports.release_session(now_ms, &sid);
                self.record_ended_session(&sid, session, SessionEndReason::Revoked, now_ms);
                self.pending_relay_revokes.insert(
                    sid.clone(),
                    RelayRevokeRequest {
                        session_id: sid,
                        run_end_checks: true,
                        cancel_queries: true,
                    },
                );
            }
        }
        // Reclaim any ports allocated before a panic that never reached `sessions.insert`.
        self.ports.release_all(now_ms);
    }

    /// Opens a new Level-3 session (or resumes PostgreSQL bindings after an
    /// Agent restart), allocating ports (with a single shared HTTP proxy port),
    /// generating ephemeral P-256 session CA material, and producing both the
    /// CLI's [`OpenedSession`] and the Relay's [`RelayGrantRequest`].
    #[allow(clippy::too_many_arguments)]
    pub fn open_session(
        &mut self,
        request: &OpenSessionRequest,
        metadata: &SessionOpenMetadata,
        pg_bindings: &[ResolvedPgBinding],
        http_bindings: &[ResolvedHttpBinding],
        chained_proxy: Option<RelayChainedProxy>,
        now_ms: u64,
    ) -> Result<PreparedSessionOpen, BrokerError> {
        self.reap_expired(now_ms);
        request
            .validate()
            .map_err(|detail| BrokerError::new(BrokerErrorCode::ScopeDenied, detail))?;

        if self.update_draining {
            return Err(BrokerError::new(
                BrokerErrorCode::RelayUnavailable,
                "LPM Vault helper is draining for an update; retry in a moment",
            ));
        }

        // Enforce resume rules:
        // 1. A session that was explicitly revoked, closed, or expired (even
        //    before an Agent restart) can NEVER be silently resumed.
        // 2. A resumed session cannot extend past its original 12-hour hard cap.
        // 3. A vanished HTTPS session (Agent restart) fails with RestartRequired.
        let mut resumed_hard_cap_ms: Option<u64> = None;
        let is_pg_resume = if let Some(prev_id) = &request.resume_session_id {
            if self.ended_sessions.contains_key(prev_id) {
                return Err(BrokerError::default_for(BrokerErrorCode::SessionEnded));
            }
            if let Some(orig_exp) = self
                .sessions
                .get(prev_id)
                .map(|s| s.hard_expires_at_ms)
                .or_else(|| self.known_session_deadlines.get(prev_id).copied())
            {
                if now_ms >= orig_exp {
                    self.insert_ended_tombstone(
                        prev_id.clone(),
                        EndedSessionInfo {
                            home_digest: request.home.home_digest.clone(),
                            vault_id: request.vault_id.clone(),
                            reason: SessionEndReason::Expired,
                            ended_at_ms: now_ms,
                            hard_expires_at_ms: orig_exp,
                            pg_binding_ids: BTreeSet::new(),
                            scrub_secrets: Vec::new(),
                        },
                    );
                    self.known_session_deadlines.remove(prev_id);
                    self.known_session_token_digests.remove(prev_id);
                    return Err(BrokerError::default_for(BrokerErrorCode::SessionEnded));
                }
                resumed_hard_cap_ms = Some(orig_exp);
            }
            if !self.sessions.contains_key(prev_id) {
                if request.resume_had_https {
                    return Err(BrokerError::default_for(BrokerErrorCode::RestartRequired));
                }
                true
            } else {
                false
            }
        } else {
            false
        };

        if !is_pg_resume && !request.resume_pg_tokens.is_empty() {
            return Err(BrokerError::new(
                BrokerErrorCode::ScopeDenied,
                "resume_pg_tokens is only permitted when resuming a vanished PostgreSQL session",
            ));
        }

        // Validate uniqueness of binding IDs and env_keys across inputs.
        let mut seen_ids = BTreeSet::new();
        let mut seen_env_keys = BTreeSet::new();
        for b in pg_bindings {
            if b.binding_id.is_empty() || !seen_ids.insert(b.binding_id.as_str()) {
                return Err(BrokerError::new(
                    BrokerErrorCode::OperationForbidden,
                    format!("duplicate or empty PG binding_id {:?}", b.binding_id),
                ));
            }
            if !seen_env_keys.insert(b.env_key.as_str()) {
                return Err(BrokerError::new(
                    BrokerErrorCode::OperationForbidden,
                    format!("duplicate env_key {:?}", b.env_key),
                ));
            }
        }
        for b in http_bindings {
            if b.binding_id.is_empty() || !seen_ids.insert(b.binding_id.as_str()) {
                return Err(BrokerError::new(
                    BrokerErrorCode::OperationForbidden,
                    format!("duplicate or empty HTTP binding_id {:?}", b.binding_id),
                ));
            }
            if !seen_env_keys.insert(b.env_key.as_str()) {
                return Err(BrokerError::new(
                    BrokerErrorCode::OperationForbidden,
                    format!("duplicate env_key {:?}", b.env_key),
                ));
            }
        }

        // Honor optional `request.binding_ids` subset filter; fail closed on unknown IDs.
        let requested_subset: Option<BTreeSet<&str>> = request
            .binding_ids
            .as_ref()
            .map(|ids| ids.iter().map(String::as_str).collect());
        if let Some(subset) = &requested_subset {
            for &wanted in subset {
                if !seen_ids.contains(wanted) {
                    return Err(BrokerError::new(
                        BrokerErrorCode::ScopeDenied,
                        format!("requested binding_id {wanted:?} does not exist in this project"),
                    ));
                }
            }
        }

        let filtered_pg: Vec<&ResolvedPgBinding> = pg_bindings
            .iter()
            .filter(|b| {
                requested_subset
                    .as_ref()
                    .is_none_or(|set| set.contains(b.binding_id.as_str()))
            })
            .collect();
        let filtered_http: Vec<&ResolvedHttpBinding> = http_bindings
            .iter()
            .filter(|b| {
                requested_subset
                    .as_ref()
                    .is_none_or(|set| set.contains(b.binding_id.as_str()))
            })
            .collect();

        // Filter out held bindings (only bindings held due to own-password
        // failure on a previous session).
        let held_set = self.held_bindings.get(&request.vault_id);
        let active_pg: Vec<&ResolvedPgBinding> = filtered_pg
            .iter()
            .copied()
            .filter(|b| !held_set.is_some_and(|h| h.contains(&b.binding_id)))
            .collect();
        let active_http: Vec<&ResolvedHttpBinding> = filtered_http
            .iter()
            .copied()
            .filter(|b| !held_set.is_some_and(|h| h.contains(&b.binding_id)))
            .collect();

        if active_pg.is_empty() && active_http.is_empty() {
            if !filtered_pg.is_empty() || !filtered_http.is_empty() {
                return Err(BrokerError::new(
                    BrokerErrorCode::CredentialHeld,
                    "all requested credential bindings are currently held pending review in LPM Vault",
                ));
            }
            return Err(BrokerError::new(
                BrokerErrorCode::ScopeDenied,
                "no active brokered credential bindings found for this environment",
            ));
        }

        // Session lives for its full configured lifetime (60 s..=12 h); sleep
        // and approval-window expiry do not cut an active Level-3 run.
        let mut lifetime_secs = request
            .requested_lifetime_secs
            .unwrap_or(MAX_BINDING_LIFETIME_SECS)
            .clamp(MIN_BINDING_LIFETIME_SECS, MAX_BINDING_LIFETIME_SECS);
        for pg in &active_pg {
            if let Some(cap) = pg.lifetime_secs {
                lifetime_secs = lifetime_secs
                    .min(cap.clamp(MIN_BINDING_LIFETIME_SECS, MAX_BINDING_LIFETIME_SECS));
            }
        }
        for http in &active_http {
            if let Some(cap) = http.lifetime_secs {
                lifetime_secs = lifetime_secs
                    .min(cap.clamp(MIN_BINDING_LIFETIME_SECS, MAX_BINDING_LIFETIME_SECS));
            }
        }
        let lifetime_ms = lifetime_secs
            .saturating_mul(1_000)
            .min(MAX_SESSION_LIFETIME_MS);
        let hard_expires_at_ms = match resumed_hard_cap_ms {
            Some(cap) => now_ms.saturating_add(lifetime_ms).min(cap),
            None => now_ms.saturating_add(lifetime_ms),
        };
        let effective_remaining_ms = hard_expires_at_ms.saturating_sub(now_ms);
        let effective_remaining_secs = effective_remaining_ms / 1_000;
        if effective_remaining_secs < 1 {
            return Err(BrokerError::default_for(BrokerErrorCode::SessionEnded));
        }
        lifetime_secs = effective_remaining_secs.min(MAX_BINDING_LIFETIME_SECS);
        let lease_ttl_ms = DEFAULT_SESSION_LEASE_MS.min(effective_remaining_ms);
        let expires_at_ms = now_ms.saturating_add(lease_ttl_ms).min(hard_expires_at_ms);

        // Validate resumed PostgreSQL tokens before allocating ports so we
        // never leak allocations on duplicate, colliding, or unauthenticated tokens.
        if is_pg_resume && !request.resume_pg_tokens.is_empty() {
            if !active_http.is_empty() {
                return Err(BrokerError::default_for(BrokerErrorCode::RestartRequired));
            }
            let expected_digests = request
                .resume_session_id
                .as_ref()
                .and_then(|prev_id| self.known_session_token_digests.get(prev_id))
                .ok_or_else(|| {
                    BrokerError::new(
                        BrokerErrorCode::ScopeDenied,
                        "resume_pg_tokens requires a recognized prior session record",
                    )
                })?;
            let mut batch_tokens = BTreeSet::new();
            for (binding_id, token) in &request.resume_pg_tokens {
                if !is_valid_pg_session_token(token) {
                    return Err(BrokerError::new(
                        BrokerErrorCode::ScopeDenied,
                        "invalid PostgreSQL resume token format",
                    ));
                }
                let expected = expected_digests.get(binding_id).ok_or_else(|| {
                    BrokerError::new(
                        BrokerErrorCode::ScopeDenied,
                        "PostgreSQL resume token does not match prior session bindings",
                    )
                })?;
                let actual = sha256_hex(token.as_bytes());
                if !constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
                    return Err(BrokerError::new(
                        BrokerErrorCode::ScopeDenied,
                        "PostgreSQL resume token does not match prior session digest",
                    ));
                }
                if !batch_tokens.insert(token.as_bytes()) {
                    return Err(BrokerError::new(
                        BrokerErrorCode::ScopeDenied,
                        "duplicate PostgreSQL resume token across bindings",
                    ));
                }
                let collides_live = self.sessions.values().any(|live| {
                    live.grant
                        .pg_bindings
                        .iter()
                        .any(|b| b.session_token.as_slice() == token.as_bytes())
                });
                if collides_live {
                    return Err(BrokerError::new(
                        BrokerErrorCode::ScopeDenied,
                        "PostgreSQL resume token collides with an active session",
                    ));
                }
            }
        }

        let session_id = SessionId::new(generate_opaque_id("ses"))
            .map_err(|detail| BrokerError::new(BrokerErrorCode::OperationForbidden, detail))?;

        let pg_port_requests: Vec<(String, Option<u16>, bool)> = active_pg
            .iter()
            .map(|pg| {
                let preferred = request.resume_ports.get(&pg.binding_id).copied();
                (pg.binding_id.clone(), preferred, is_pg_resume)
            })
            .collect();

        let (pg_allocated, shared_http_port) = self
            .ports
            .allocate_session(
                now_ms,
                &session_id,
                &pg_port_requests,
                !active_http.is_empty(),
            )
            .map_err(|err| match err {
                PortAllocError::PortsExhausted => {
                    BrokerError::new(BrokerErrorCode::PortsExhausted, err.to_string())
                }
                PortAllocError::PreferredPortBusy(_) => {
                    BrokerError::new(BrokerErrorCode::RestartRequired, err.to_string())
                }
                PortAllocError::PortOutOfRange(_) | PortAllocError::DuplicatePreferredPort(_) => {
                    BrokerError::new(BrokerErrorCode::ScopeDenied, err.to_string())
                }
            })?;

        let port_by_pg_id: BTreeMap<String, u16> = pg_allocated.into_iter().collect();

        // Prepare PostgreSQL grants and stand-in env maps.
        let mut pg_standins = Vec::with_capacity(active_pg.len());
        let mut relay_pg_grants = Vec::with_capacity(active_pg.len());
        let mut pg_binding_ids = BTreeSet::new();
        for pg in &active_pg {
            let Some(&local_port) = port_by_pg_id.get(&pg.binding_id) else {
                self.ports.abort_session(&session_id);
                return Err(BrokerError::new(
                    BrokerErrorCode::RelayUnavailable,
                    "internal port allocation mismatch",
                ));
            };
            pg_binding_ids.insert(pg.binding_id.clone());
            let session_token = if is_pg_resume
                && let Some(prev_token) = request.resume_pg_tokens.get(&pg.binding_id)
            {
                prev_token.clone()
            } else {
                generate_pg_session_token()
            };
            let standin_env =
                build_pg_standin_env(&pg.env_key, &pg.binding, local_port, &session_token);
            let target_label = format!("{}:{}", pg.binding.host, pg.binding.port);
            let credential_group_key = compute_pg_credential_group_key(
                &pg.binding.host,
                pg.binding.port,
                &pg.binding.user,
            );
            pg_standins.push(PgStandinGrant {
                binding_id: pg.binding_id.clone(),
                env_key: pg.env_key.clone(),
                local_port,
                session_token: session_token.clone(),
                standin_env,
                connection_mode: pg.binding.mode,
                target_label,
                warnings: Vec::new(),
            });
            relay_pg_grants.push(RelayPgBindingGrant {
                binding_id: pg.binding_id.clone(),
                env_key: pg.env_key.clone(),
                binding: pg.binding.clone(),
                upstream_password: pg.upstream_password.clone(),
                local_port,
                session_token,
                max_connections: pg.max_connections.unwrap_or(DEFAULT_PG_MAX_CONNECTIONS),
                initial_scram_plus_pin: pg.initial_scram_plus_pin,
                credential_group_key,
            });
        }

        // Prepare HTTPS session CA, proxy token, and format-preserving stand-ins.
        let mut http_env_keys = BTreeSet::new();
        let (http_proxy, relay_http_session) = if !active_http.is_empty() {
            let Some(http_port) = shared_http_port else {
                self.ports.abort_session(&session_id);
                return Err(BrokerError::new(
                    BrokerErrorCode::RelayUnavailable,
                    "internal HTTP port allocation mismatch",
                ));
            };
            let raw_hosts: Vec<String> = active_http
                .iter()
                .flat_map(|b| b.binding.hosts.iter().cloned())
                .collect();
            let bound_hosts = match normalize_permitted_hosts(&raw_hosts) {
                Ok(hosts) => hosts,
                Err(err) => {
                    self.ports.abort_session(&session_id);
                    return Err(BrokerError::new(
                        BrokerErrorCode::ScopeDenied,
                        err.to_string(),
                    ));
                }
            };
            let ca_material = match generate_session_ca(&bound_hosts, lifetime_secs, now_ms) {
                Ok(mat) => mat,
                Err(err) => {
                    self.ports.abort_session(&session_id);
                    return Err(BrokerError::new(
                        BrokerErrorCode::OperationForbidden,
                        err.to_string(),
                    ));
                }
            };
            let proxy_token = generate_http_proxy_token();
            let proxy_url =
                Zeroizing::new(format!("http://lpm:{}@127.0.0.1:{http_port}", *proxy_token));

            let mut standins = BTreeMap::new();
            let mut relay_http_bindings = Vec::with_capacity(active_http.len());
            for http in &active_http {
                let standin =
                    match generate_http_placeholder(&http.binding.placeholder, &http.real_secret) {
                        Ok(s) => s,
                        Err(err) => {
                            self.ports.abort_session(&session_id);
                            return Err(BrokerError::new(
                                BrokerErrorCode::OperationForbidden,
                                err.to_string(),
                            ));
                        }
                    };
                http_env_keys.insert(http.env_key.clone());
                standins.insert(http.env_key.clone(), standin.clone());
                relay_http_bindings.push(RelayHttpBindingGrant {
                    binding_id: http.binding_id.clone(),
                    env_key: http.env_key.clone(),
                    binding: http.binding.clone(),
                    real_secret: http.real_secret.clone(),
                    standin,
                });
            }

            let grant = HttpProxyGrant {
                local_port: http_port,
                proxy_url,
                proxy_token: proxy_token.clone(),
                root_cert_pem: ca_material.root_cert_pem.clone(),
                bound_hosts,
                standins,
            };
            let relay_http = RelayHttpSessionGrant {
                local_port: http_port,
                proxy_token,
                ca_material,
                bindings: relay_http_bindings,
                chained_proxy,
            };
            (Some(grant), Some(relay_http))
        } else {
            (None, None)
        };

        let relay_grant = RelayGrantRequest {
            session_id: session_id.clone(),
            vault_id: request.vault_id.clone(),
            environment: request.environment.clone(),
            lifetime_secs,
            pg_bindings: relay_pg_grants,
            http_session: relay_http_session,
        };
        if let Err(detail) = relay_grant.validate() {
            self.ports.abort_session(&session_id);
            return Err(BrokerError::new(
                BrokerErrorCode::OperationForbidden,
                detail,
            ));
        }

        let environment_class =
            classify_environment(&request.environment, &metadata.sensitive_environments);
        let opened = OpenedSession {
            session_id: session_id.clone(),
            vault_id: request.vault_id.clone(),
            environment: request.environment.clone(),
            environment_class,
            bindings_generation: metadata.bindings_generation,
            expires_at_ms,
            pg_grants: pg_standins,
            http_proxy,
            preload_enabled: metadata.preload_enabled,
        };

        let locked_grant = LockedRelayGrant::from_grant(&relay_grant);
        // Retire a resumed predecessor ID so it cannot be replayed repeatedly
        // to mint multiple live sessions, while recording enough rollback state
        // for `abort_failed_open` to restore it if the initial Relay grant fails.
        let resumed_from = if is_pg_resume && let Some(prev_id) = &request.resume_session_id {
            let prev_deadline = self.known_session_deadlines.remove(prev_id);
            let prev_digests = self.known_session_token_digests.remove(prev_id);
            self.insert_ended_tombstone(
                prev_id.clone(),
                EndedSessionInfo {
                    home_digest: request.home.home_digest.clone(),
                    vault_id: request.vault_id.clone(),
                    reason: SessionEndReason::Closed,
                    ended_at_ms: now_ms,
                    hard_expires_at_ms,
                    pg_binding_ids: pg_binding_ids.clone(),
                    scrub_secrets: Vec::new(),
                },
            );
            Some(ResumedPredecessor {
                session_id: prev_id.clone(),
                hard_expires_at_ms: prev_deadline,
                pg_token_digests: prev_digests,
            })
        } else {
            None
        };

        let pg_digests: BTreeMap<String, String> = locked_grant
            .pg_bindings
            .iter()
            .map(|pg| {
                (
                    pg.binding_id.clone(),
                    sha256_hex(pg.session_token.as_slice()),
                )
            })
            .collect();
        let live = LiveSession {
            session_id: session_id.clone(),
            home_digest: request.home.home_digest.clone(),
            vault_id: request.vault_id.clone(),
            environment: request.environment.clone(),
            environment_class,
            app_label: metadata.app_label.clone(),
            agent_qualifier: metadata.agent_qualifier.clone(),
            window_id: metadata.window_id.clone(),
            project_root: request.project_root.clone(),
            command_label: request.command_label.clone(),
            opened_at_ms: now_ms,
            last_used_at_ms: now_ms,
            lease_ttl_ms,
            expires_at_ms,
            hard_expires_at_ms,
            grant: locked_grant,
            pg_binding_ids,
            http_env_keys,
            touched_databases: BTreeSet::new(),
            binding_use_counts: BTreeMap::new(),
            resumed_from,
        };
        self.known_session_deadlines
            .insert(session_id.clone(), hard_expires_at_ms);
        if !pg_digests.is_empty() {
            self.known_session_token_digests
                .insert(session_id.clone(), pg_digests);
        }
        self.sessions.insert(session_id, live);

        Ok(PreparedSessionOpen {
            opened,
            relay_grant,
        })
    }

    /// Rolls back a session whose initial Relay grant failed before becoming live.
    pub fn abort_failed_open(&mut self, session_id: &SessionId) -> bool {
        let removed = self.sessions.remove(session_id);
        let existed = removed.is_some();
        if let Some(live) = removed
            && let Some(prev) = live.resumed_from
        {
            self.ended_sessions.remove(&prev.session_id);
            if let Some(orig_exp) = prev.hard_expires_at_ms {
                self.known_session_deadlines
                    .insert(prev.session_id.clone(), orig_exp);
            }
            if let Some(orig_digests) = prev.pg_token_digests {
                self.known_session_token_digests
                    .insert(prev.session_id, orig_digests);
            }
        }
        self.known_session_deadlines.remove(session_id);
        self.known_session_token_digests.remove(session_id);
        self.ports.abort_session(session_id);
        existed
    }

    /// Renews a live session's lease within its 12-hour wall-clock hard cap.
    ///
    /// Returns `SessionEnded` for tombstoned (revoked, closed, or expired)
    /// sessions and `SessionNotFound` for unknown session IDs (such as after
    /// an Agent restart), allowing the CLI to distinguish restart-resumable
    /// PostgreSQL sessions from explicitly ended sessions.
    pub fn renew_session(&mut self, session_id: &SessionId, now_ms: u64) -> RenewSessionResponse {
        self.reap_expired(now_ms);
        let Some(session) = self.sessions.get_mut(session_id) else {
            let code = if self.ended_sessions.contains_key(session_id) {
                BrokerErrorCode::SessionEnded
            } else {
                BrokerErrorCode::SessionNotFound
            };
            return RenewSessionResponse {
                ok: false,
                expires_at_ms: None,
                error: Some(BrokerError::default_for(code)),
            };
        };
        session.last_used_at_ms = now_ms;
        session.expires_at_ms = now_ms
            .saturating_add(session.lease_ttl_ms)
            .min(session.hard_expires_at_ms);
        RenewSessionResponse {
            ok: true,
            expires_at_ms: Some(session.effective_expires_at_ms()),
            error: None,
        }
    }

    /// Closes a live session cleanly and moves its ports into the 60-second hold.
    pub fn close_session(
        &mut self,
        session_id: &SessionId,
        run_end_checks: bool,
        cancel_queries: bool,
        reason: SessionEndReason,
        now_ms: u64,
    ) -> (CloseSessionResponse, Option<RelayRevokeRequest>) {
        self.reap_expired(now_ms);
        let Some(session) = self.sessions.remove(session_id) else {
            return (
                CloseSessionResponse {
                    ok: true,
                    existed: false,
                    error: None,
                },
                None,
            );
        };
        self.ports.release_session(now_ms, session_id);
        self.record_ended_session(session_id, session, reason, now_ms);
        (
            CloseSessionResponse {
                ok: true,
                existed: true,
                error: None,
            },
            Some(RelayRevokeRequest {
                session_id: session_id.clone(),
                run_end_checks,
                cancel_queries,
            }),
        )
    }

    /// Queries the status of a session, distinguishing explicitly ended
    /// sessions (`ended_reason: Some(...)`) from sessions absent after an Agent
    /// restart (`ended_reason: None`).
    pub fn session_status(&mut self, session_id: &SessionId, now_ms: u64) -> SessionStatusResponse {
        self.reap_expired(now_ms);
        match self.sessions.get(session_id) {
            Some(session) => SessionStatusResponse {
                ok: true,
                active: true,
                ended_reason: None,
                expires_at_ms: Some(session.effective_expires_at_ms()),
                relay_throttled: self.relay_throttled,
                error: None,
            },
            None => SessionStatusResponse {
                ok: true,
                active: false,
                ended_reason: self.ended_sessions.get(session_id).map(|info| info.reason),
                expires_at_ms: None,
                relay_throttled: self.relay_throttled,
                error: None,
            },
        }
    }

    /// Revokes all live sessions belonging to `(home_digest, vault_id)`.
    pub fn revoke_sessions_for_project(
        &mut self,
        home_digest: &str,
        vault_id: &str,
        now_ms: u64,
    ) -> Vec<RelayRevokeRequest> {
        self.reap_expired(now_ms);
        let targets: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.home_digest == home_digest && s.vault_id == vault_id)
            .map(|(id, _)| id.clone())
            .collect();
        self.revoke_target_ids(targets, now_ms)
    }

    /// Revokes all live sessions belonging to `vault_id` (or all vaults if `None`).
    pub fn revoke_sessions_for_vault(
        &mut self,
        vault_id: Option<&str>,
        now_ms: u64,
    ) -> Vec<RelayRevokeRequest> {
        self.reap_expired(now_ms);
        let targets: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|(_, s)| vault_id.is_none_or(|vid| s.vault_id == vid))
            .map(|(id, _)| id.clone())
            .collect();
        self.revoke_target_ids(targets, now_ms)
    }

    /// Revokes all live sessions bound to `window_id`.
    pub fn revoke_sessions_for_window(
        &mut self,
        window_id: &str,
        now_ms: u64,
    ) -> Vec<RelayRevokeRequest> {
        self.reap_expired(now_ms);
        let targets: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.window_id.as_deref() == Some(window_id))
            .map(|(id, _)| id.clone())
            .collect();
        self.revoke_target_ids(targets, now_ms)
    }

    /// Revokes all live sessions (used on Vault "End all").
    pub fn revoke_all_sessions(&mut self, now_ms: u64) -> Vec<RelayRevokeRequest> {
        self.revoke_sessions_for_vault(None, now_ms)
    }

    fn revoke_target_ids(
        &mut self,
        targets: Vec<SessionId>,
        now_ms: u64,
    ) -> Vec<RelayRevokeRequest> {
        let mut revokes = Vec::with_capacity(targets.len());
        for sid in targets {
            if let Some(session) = self.sessions.remove(&sid) {
                self.ports.release_session(now_ms, &sid);
                self.record_ended_session(&sid, session, SessionEndReason::Revoked, now_ms);
                revokes.push(RelayRevokeRequest {
                    session_id: sid,
                    run_end_checks: true,
                    cancel_queries: true,
                });
            }
        }
        revokes
    }

    fn record_ended_session(
        &mut self,
        sid: &SessionId,
        session: LiveSession,
        reason: SessionEndReason,
        now_ms: u64,
    ) {
        self.known_session_deadlines.remove(sid);
        self.known_session_token_digests.remove(sid);
        self.insert_ended_tombstone(
            sid.clone(),
            EndedSessionInfo {
                home_digest: session.home_digest,
                vault_id: session.vault_id,
                reason,
                ended_at_ms: now_ms,
                hard_expires_at_ms: session.hard_expires_at_ms,
                pg_binding_ids: session.pg_binding_ids,
                scrub_secrets: session.grant.into_scrub_secrets(),
            },
        );
    }

    /// Synthesizes identical [`RelayGrantRequest`]s for every still-live
    /// session after a Relay crash/restart without ever extending past
    /// `hard_expires_at_ms`.
    pub fn synthesize_relay_regrants(&mut self, now_ms: u64) -> Vec<RelayGrantRequest> {
        self.reap_expired(now_ms);
        // Drop any session with fewer than 1 second remaining rather than
        // clamping up past its hard expiry.
        let expiring: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.hard_expires_at_ms.saturating_sub(now_ms) < 1_000)
            .map(|(id, _)| id.clone())
            .collect();
        for sid in expiring {
            if let Some(session) = self.sessions.remove(&sid) {
                self.ports.release_session(now_ms, &sid);
                self.record_ended_session(&sid, session, SessionEndReason::Expired, now_ms);
            }
        }

        let mut out = Vec::with_capacity(self.sessions.len());
        for session in self.sessions.values() {
            let remaining_secs = (session.hard_expires_at_ms.saturating_sub(now_ms) / 1_000)
                .clamp(1, MAX_BINDING_LIFETIME_SECS);
            out.push(session.grant.to_relay_grant(remaining_secs));
        }
        out
    }

    /// Validates, sanitizes, and records a [`RelayEvent`] from the less-trusted
    /// Relay without allocating unzeroized secret copies.
    ///
    /// - Rejects unknown sessions and binding IDs not belonging to that session.
    /// - Scrubs raw and percent-encoded active secret bytes BEFORE truncating
    ///   to `MAX_LOG_FIELD_BYTES` UTF-8 bytes.
    /// - Scrubs post-revoke PG end-check alerts against the ended session's
    ///   retained `LockedBytes` scrubber window.
    /// - Protects `holds_binding == true` alerts from eviction by non-holding
    ///   alerts.
    pub fn record_relay_event(&mut self, event: RelayEvent, now_ms: u64) -> bool {
        self.reap_expired(now_ms);
        match event {
            RelayEvent::HealthSample {
                relay_throttled, ..
            } => {
                self.relay_throttled = relay_throttled;
                true
            }
            RelayEvent::HttpRequest {
                timestamp_ms,
                session_id,
                binding_key,
                host,
                method,
                path_prefix,
                status_class,
                bytes,
                duration_ms,
                outcome,
            } => {
                let (
                    home_digest,
                    vault_id,
                    clean_binding_key,
                    clean_host,
                    clean_method,
                    clean_path,
                    clean_outcome,
                ) = {
                    let Some(session) = self.sessions.get_mut(&session_id) else {
                        return false;
                    };
                    if let Some(ref bk) = binding_key
                        && !session.http_env_keys.contains(bk)
                    {
                        return false;
                    }
                    session.last_used_at_ms = session.last_used_at_ms.max(now_ms);
                    let secrets = session.known_secrets();
                    let clean_bk = binding_key.map(|k| sanitize_text(&k, &secrets));
                    let clean_host = sanitize_host(&host);
                    let clean_method = sanitize_method(&method);
                    let clean_path = sanitize_path_prefix(&path_prefix, &secrets);
                    let clean_outcome = sanitize_text(&outcome, &secrets);
                    drop(secrets);
                    if let Some(ref bk) = clean_bk {
                        *session.binding_use_counts.entry(bk.clone()).or_insert(0) += 1;
                    }
                    (
                        session.home_digest.clone(),
                        session.vault_id.clone(),
                        clean_bk,
                        clean_host,
                        clean_method,
                        clean_path,
                        clean_outcome,
                    )
                };
                self.push_log(
                    home_digest,
                    BrokerSessionLogEntry {
                        timestamp_ms,
                        session_id,
                        vault_id,
                        kind: SessionLogEntryKind::HttpRequest,
                        binding_key: clean_binding_key,
                        host: Some(clean_host),
                        method: Some(clean_method),
                        path_prefix: Some(clean_path),
                        status_class,
                        bytes,
                        duration_ms,
                        outcome: clean_outcome,
                    },
                );
                true
            }
            RelayEvent::ObservedConnectHost { session_id, host } => {
                let Some(session) = self.sessions.get(&session_id) else {
                    return false;
                };
                let clean_host = sanitize_host(&host);
                if clean_host.is_empty() {
                    return false;
                }
                let set = self
                    .observed_hosts_by_vault
                    .entry(session.vault_id.clone())
                    .or_default();
                if set.len() < MAX_OBSERVED_HOSTS_PER_VAULT {
                    set.insert(clean_host);
                }
                true
            }
            RelayEvent::PassthroughFallback {
                timestamp_ms,
                session_id,
                host,
                binding_key,
                client_hint,
            } => {
                let (home_digest, vault_id, clean_host, clean_bk, outcome) = {
                    let Some(session) = self.sessions.get(&session_id) else {
                        return false;
                    };
                    if let Some(ref bk) = binding_key
                        && !session.http_env_keys.contains(bk)
                    {
                        return false;
                    }
                    let secrets = session.known_secrets();
                    let clean_host = sanitize_host(&host);
                    let clean_bk = binding_key.map(|k| sanitize_text(&k, &secrets));
                    let outcome = match client_hint {
                        Some(hint) => {
                            format!("passthrough_fallback:{}", sanitize_text(&hint, &secrets))
                        }
                        None => "passthrough_fallback".to_owned(),
                    };
                    (
                        session.home_digest.clone(),
                        session.vault_id.clone(),
                        clean_host,
                        clean_bk,
                        outcome,
                    )
                };
                self.push_log(
                    home_digest,
                    BrokerSessionLogEntry {
                        timestamp_ms,
                        session_id,
                        vault_id,
                        kind: SessionLogEntryKind::PassthroughFallback,
                        binding_key: clean_bk,
                        host: Some(clean_host),
                        method: None,
                        path_prefix: None,
                        status_class: None,
                        bytes: 0,
                        duration_ms: 0,
                        outcome,
                    },
                );
                true
            }
            RelayEvent::PgDatabaseTouched {
                timestamp_ms,
                session_id,
                binding_id,
                database,
            } => {
                let (home_digest, vault_id, clean_bid, clean_db) = {
                    let Some(session) = self.sessions.get_mut(&session_id) else {
                        return false;
                    };
                    if !session.pg_binding_ids.contains(&binding_id) {
                        return false;
                    }
                    session.last_used_at_ms = session.last_used_at_ms.max(now_ms);
                    let secrets = session.known_secrets();
                    let clean_db = sanitize_text(&database, &secrets);
                    let clean_bid = sanitize_text(&binding_id, &secrets);
                    if session.touched_databases.len() < MAX_TOUCHED_DATABASES_PER_SESSION {
                        session.touched_databases.insert(clean_db.clone());
                    }
                    *session
                        .binding_use_counts
                        .entry(clean_bid.clone())
                        .or_insert(0) += 1;
                    (
                        session.home_digest.clone(),
                        session.vault_id.clone(),
                        clean_bid,
                        clean_db,
                    )
                };
                self.push_log(
                    home_digest,
                    BrokerSessionLogEntry {
                        timestamp_ms,
                        session_id,
                        vault_id,
                        kind: SessionLogEntryKind::PgDatabaseTouched,
                        binding_key: Some(clean_bid),
                        host: None,
                        method: None,
                        path_prefix: Some(clean_db),
                        status_class: None,
                        bytes: 0,
                        duration_ms: 0,
                        outcome: "connected".to_owned(),
                    },
                );
                true
            }
            RelayEvent::PgPrivilegeReport {
                session_id,
                binding_id,
                warnings,
            } => {
                let (vault_id, clean_bid, clean_warnings) = {
                    let Some(session) = self.sessions.get(&session_id) else {
                        return false;
                    };
                    if !session.pg_binding_ids.contains(&binding_id) {
                        return false;
                    }
                    let secrets = session.known_secrets();
                    let clean_bid = sanitize_text(&binding_id, &secrets);
                    let clean_warnings: Vec<String> = warnings
                        .into_iter()
                        .take(8)
                        .map(|w| sanitize_text(&w, &secrets))
                        .collect();
                    (session.vault_id.clone(), clean_bid, clean_warnings)
                };
                for clean_summary in clean_warnings {
                    self.push_alert(BrokerSecurityAlert {
                        alert_id: generate_opaque_id("alt"),
                        timestamp_ms: now_ms,
                        vault_id: vault_id.clone(),
                        session_id: Some(session_id.clone()),
                        binding_id: Some(clean_bid.clone()),
                        kind: "pg_privilege_warning".to_owned(),
                        summary: clean_summary,
                        holds_binding: false,
                        acknowledged: false,
                    });
                }
                true
            }
            RelayEvent::PgEndCheckAlert {
                timestamp_ms,
                session_id,
                binding_id,
                kind,
                summary,
                hold_binding,
            } => {
                let (home_digest, vault_id, clean_bid, clean_kind, clean_summary) =
                    if let Some(session) = self.sessions.get(&session_id) {
                        if !session.pg_binding_ids.contains(&binding_id) {
                            return false;
                        }
                        let secrets = session.known_secrets();
                        (
                            session.home_digest.clone(),
                            session.vault_id.clone(),
                            sanitize_text(&binding_id, &secrets),
                            sanitize_text(&kind, &secrets),
                            sanitize_text(&summary, &secrets),
                        )
                    } else if let Some(ended) = self.ended_sessions.get(&session_id) {
                        if !ended.pg_binding_ids.contains(&binding_id) {
                            return false;
                        }
                        if ended.scrub_secrets.is_empty() {
                            // Past the 120 s scrubber retention window: still
                            // honor `hold_binding`, allowlist `kind`, and never
                            // persist arbitrary unscrubbed Relay summary text.
                            let safe_kind = match kind.as_str() {
                                "pg_own_password_rejected"
                                | "pg_session_diff_alert"
                                | "pg_database_removed"
                                | "pg_end_check_unverified" => kind,
                                _ => "pg_end_check_alert".to_owned(),
                            };
                            (
                                ended.home_digest.clone(),
                                ended.vault_id.clone(),
                                sanitize_text(&binding_id, &[]),
                                safe_kind,
                                POST_SCRUB_WINDOW_ALERT_SUMMARY.to_owned(),
                            )
                        } else {
                            let secrets: Vec<&[u8]> = ended
                                .scrub_secrets
                                .iter()
                                .map(LockedBytes::as_slice)
                                .collect();
                            (
                                ended.home_digest.clone(),
                                ended.vault_id.clone(),
                                sanitize_text(&binding_id, &secrets),
                                sanitize_text(&kind, &secrets),
                                sanitize_text(&summary, &secrets),
                            )
                        }
                    } else {
                        return false;
                    };

                if hold_binding {
                    self.held_bindings
                        .entry(vault_id.clone())
                        .or_default()
                        .insert(clean_bid.clone());
                }

                self.push_alert(BrokerSecurityAlert {
                    alert_id: generate_opaque_id("alt"),
                    timestamp_ms,
                    vault_id: vault_id.clone(),
                    session_id: Some(session_id.clone()),
                    binding_id: Some(clean_bid.clone()),
                    kind: clean_kind.clone(),
                    summary: clean_summary,
                    holds_binding: hold_binding,
                    acknowledged: false,
                });
                self.push_log(
                    home_digest,
                    BrokerSessionLogEntry {
                        timestamp_ms,
                        session_id,
                        vault_id,
                        kind: SessionLogEntryKind::SecurityAlert,
                        binding_key: Some(clean_bid),
                        host: None,
                        method: None,
                        path_prefix: None,
                        status_class: None,
                        bytes: 0,
                        duration_ms: 0,
                        outcome: clean_kind,
                    },
                );
                true
            }
        }
    }

    /// Acknowledges a persistent security alert by ID.
    pub fn acknowledge_alert(&mut self, alert_id: &str) -> bool {
        for alert in &mut self.alerts {
            if alert.alert_id == alert_id {
                alert.acknowledged = true;
                return true;
            }
        }
        false
    }

    /// Releases a held binding for `vault_id` after the user reviews or rotates
    /// it in LPM Vault.
    pub fn clear_held_binding(&mut self, vault_id: &str, binding_id: &str) -> bool {
        if let Some(set) = self.held_bindings.get_mut(vault_id) {
            let removed = set.remove(binding_id);
            if set.is_empty() {
                self.held_bindings.remove(vault_id);
            }
            return removed;
        }
        false
    }

    /// Clears all held bindings for `vault_id`.
    pub fn clear_held_bindings_for_vault(&mut self, vault_id: &str) {
        self.held_bindings.remove(vault_id);
    }

    /// Queries sanitized session log entries strictly scoped to the host-verified
    /// `home_digest` (plus optional `vault_id` / `session_id` filters), newest
    /// last, allocating once at `<= limit`.
    pub fn query_logs(
        &self,
        home_digest: &str,
        query: &SessionLogQuery,
    ) -> Vec<BrokerSessionLogEntry> {
        if home_digest.is_empty() {
            return Vec::new();
        }
        let limit = query.limit.unwrap_or(200).min(MAX_SESSION_LOG_QUERY_LIMIT) as usize;
        let mut out: Vec<BrokerSessionLogEntry> = self
            .logs
            .iter()
            .rev()
            .filter(|stored| {
                stored.home_digest == home_digest
                    && query
                        .vault_id
                        .as_deref()
                        .is_none_or(|vid| stored.entry.vault_id == vid)
                    && query
                        .session_id
                        .as_ref()
                        .is_none_or(|sid| &stored.entry.session_id == sid)
            })
            .take(limit)
            .map(|stored| stored.entry.clone())
            .collect();
        out.reverse();
        out
    }

    pub fn list_active_sessions(&mut self, now_ms: u64) -> Vec<ActiveSessionSummary> {
        self.reap_expired(now_ms);
        self.sessions
            .values()
            .map(LiveSession::to_summary)
            .collect()
    }

    pub fn list_alerts(&self) -> Vec<BrokerSecurityAlert> {
        self.alerts.iter().cloned().collect()
    }

    pub fn observed_hosts_snapshot(&self) -> BTreeMap<String, Vec<String>> {
        self.observed_hosts_by_vault
            .iter()
            .map(|(k, v)| (k.clone(), v.iter().cloned().collect()))
            .collect()
    }

    pub fn held_bindings_snapshot(&self) -> BTreeMap<String, Vec<String>> {
        self.held_bindings
            .iter()
            .map(|(k, v)| (k.clone(), v.iter().cloned().collect()))
            .collect()
    }

    fn push_log(&mut self, home_digest: String, entry: BrokerSessionLogEntry) {
        if self.logs.len() >= MAX_SESSION_LOG_ENTRIES {
            self.logs.pop_front();
        }
        self.logs.push_back(StoredLogEntry { home_digest, entry });
    }

    fn push_alert(&mut self, alert: BrokerSecurityAlert) {
        if self.alerts.len() >= MAX_SECURITY_ALERTS {
            // Prefer evicting the oldest non-holding (or acknowledged) alert so
            // privilege-warning chatter can never push out an active holding alert.
            if let Some(pos) = self
                .alerts
                .iter()
                .position(|a| !a.holds_binding || a.acknowledged)
            {
                self.alerts.remove(pos);
            } else if alert.holds_binding {
                self.alerts.pop_front();
            } else {
                return;
            }
        }
        self.alerts.push_back(alert);
    }
}

/// Bounded replay deduplication cache for non-secret mutating Keychain
/// `OperationId`s (`Written` / `Deleted` only — secret-bearing results are
/// strictly rejected).
#[derive(Default)]
pub struct OperationReplayCache {
    entries: BTreeMap<(String, String, OperationId), (TypedKeychainResult, u64)>,
    order: VecDeque<(String, String, OperationId)>,
}

impl OperationReplayCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reap_expired(&mut self, now_ms: u64) {
        while let Some(front_key) = self.order.front() {
            let expired = self.entries.get(front_key).is_none_or(|(_, recorded_at)| {
                now_ms.saturating_sub(*recorded_at) >= REPLAY_CACHE_TTL_MS
            });
            if expired {
                if let Some(k) = self.order.pop_front() {
                    self.entries.remove(&k);
                }
            } else {
                break;
            }
        }
    }

    pub fn lookup(
        &mut self,
        home_digest: &str,
        vault_id: &str,
        op_id: &OperationId,
        now_ms: u64,
    ) -> Option<TypedKeychainResult> {
        self.reap_expired(now_ms);
        let key = (home_digest.to_owned(), vault_id.to_owned(), op_id.clone());
        self.entries.get(&key).map(|(res, _)| res.clone())
    }

    /// Records a non-secret mutating outcome (`Written` or `Deleted`).
    ///
    /// Returns `false` and refuses to store any secret-bearing variant (`Data`,
    /// `Attributes`, `ScopedList`).
    pub fn record(
        &mut self,
        home_digest: &str,
        vault_id: &str,
        op_id: OperationId,
        result: TypedKeychainResult,
        now_ms: u64,
    ) -> bool {
        if !matches!(
            result,
            TypedKeychainResult::Written { .. } | TypedKeychainResult::Deleted { .. }
        ) {
            return false;
        }
        self.reap_expired(now_ms);
        let key = (home_digest.to_owned(), vault_id.to_owned(), op_id);
        if self.entries.contains_key(&key) {
            return true;
        }
        while self.entries.len() >= MAX_REPLAY_CACHE_ENTRIES {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, (result, now_ms));
        true
    }

    pub fn clear_vault(&mut self, vault_id: &str) {
        self.entries.retain(|(_, vid, _), _| vid != vault_id);
        self.order.retain(|(_, vid, _)| vid != vault_id);
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn compute_pg_credential_group_key(host: &str, port: u16, user: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(host.to_ascii_lowercase().as_bytes());
    hasher.update(b"\0");
    hasher.update(port.to_be_bytes());
    hasher.update(b"\0");
    hasher.update(user.as_bytes());
    hex::encode(hasher.finalize())
}

fn sanitize_host(raw: &str) -> String {
    let stripped = raw.split(':').next().unwrap_or("");
    let cleaned: String = stripped
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    truncate_utf8_bytes(&cleaned.to_ascii_lowercase(), MAX_LOG_FIELD_BYTES)
}

fn sanitize_method(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| c.is_ascii_alphabetic())
        .take(16)
        .collect::<String>()
        .to_ascii_uppercase()
}

fn sanitize_path_prefix(raw: &str, secrets: &[&[u8]]) -> String {
    let without_query = raw.split(['?', '#']).next().unwrap_or("");
    sanitize_text(without_query, secrets)
}

fn sanitize_text(raw: &str, secrets: &[&[u8]]) -> String {
    // Strip control chars and scrub raw + percent-encoded secret forms BEFORE
    // truncating by UTF-8 byte length so a secret straddling the 256-byte cut
    // can never leak a partial prefix.
    let mut cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let has_percent = cleaned.contains('%');
    for secret in secrets {
        if secret.len() < 4 {
            continue;
        }
        if let Ok(sec_str) = std::str::from_utf8(secret) {
            if cleaned.contains(sec_str) {
                cleaned = cleaned.replace(sec_str, "[REDACTED]");
            }
            if has_percent {
                let encoded = percent_encode_secret(sec_str);
                if encoded.as_str() != sec_str && cleaned.contains(encoded.as_str()) {
                    cleaned = cleaned.replace(encoded.as_str(), "[REDACTED]");
                }
            }
        }
    }
    truncate_utf8_bytes(&cleaned, MAX_LOG_FIELD_BYTES)
}

fn percent_encode_secret(input: &str) -> Zeroizing<String> {
    use std::fmt::Write as _;
    let mut out = Zeroizing::new(String::with_capacity(input.len().saturating_mul(3)));
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_broker_protocol::{HomeScope, RequestMode};
    use lpm_env_companion::brokered::{
        HttpPathPolicy, HttpPlaceholderKind, HttpPlacement, HttpUpstreamTrust, PgConnectionMode,
        PgCredentialMode, PgProvider, PgUpstreamAuth, PgUpstreamTrust, PgUrlSyntax,
        PlaceholderCharset,
    };

    fn sample_open_req() -> OpenSessionRequest {
        OpenSessionRequest {
            home: HomeScope {
                home_digest: "a".repeat(64),
                credential_scope: None,
            },
            vault_id: "0123456789abcdef0123456789abcdef".to_owned(),
            environment: "development".to_owned(),
            project_root: Some("/tmp/demo".to_owned()),
            command_label: Some("lpm dev".to_owned()),
            binding_ids: None,
            requested_lifetime_secs: Some(3600),
            resume_ports: BTreeMap::new(),
            resume_pg_tokens: BTreeMap::new(),
            resume_session_id: None,
            resume_had_https: false,
            mode: RequestMode::Normal,
        }
    }

    fn sample_meta() -> SessionOpenMetadata {
        SessionOpenMetadata {
            desktop_session_id: "501-aqua".to_owned(),
            app_label: "Terminal".to_owned(),
            agent_qualifier: Some("claude".to_owned()),
            window_id: Some("win_1".to_owned()),
            approval_mode: SessionApprovalMode::ApprovalOff,
            bindings_generation: 3,
            sensitive_environments: BTreeSet::new(),
            preload_enabled: true,
        }
    }

    fn sample_pg() -> ResolvedPgBinding {
        ResolvedPgBinding {
            binding_id: "pg-main".to_owned(),
            env_key: "DATABASE_URL".to_owned(),
            binding: PostgresqlBinding {
                host: "db.example.com".to_owned(),
                port: 5432,
                unix_socket_path: None,
                database: "app".to_owned(),
                user: "app_user".to_owned(),
                provider: PgProvider::Generic,
                mode: PgConnectionMode::Direct,
                url_syntax: PgUrlSyntax::Uri,
                kept_params: BTreeMap::new(),
                upstream_auth: PgUpstreamAuth::Scram,
                require_channel_binding: false,
                require_auth: None,
                plaintext_loopback: false,
                allow_local_vm_bridge_plaintext: false,
                trust: PgUpstreamTrust::BundledRoots {},
                server_version_major: None,
                readability: None,
                credential_mode: PgCredentialMode::Static,
                routing_options: None,
                discrete_keys: None,
            },
            upstream_password: Zeroizing::new(b"pg-real-upstream-secret-9999".to_vec()),
            max_connections: Some(16),
            lifetime_secs: None,
            initial_scram_plus_pin: true,
        }
    }

    fn sample_http() -> ResolvedHttpBinding {
        ResolvedHttpBinding {
            binding_id: "stripe-api".to_owned(),
            env_key: "STRIPE_SECRET_KEY".to_owned(),
            binding: HttpBinding {
                hosts: vec!["api.stripe.com".to_owned()],
                placements: vec![HttpPlacement::AuthorizationBearer {}],
                path_policy: HttpPathPolicy::DenyList { denied: Vec::new() },
                preset_id: Some("stripe".to_owned()),
                placeholder: HttpPlaceholderKind::Prefixed {
                    prefix: "testkey_".to_owned(),
                    charset: PlaceholderCharset::Alphanumeric,
                    length: 32,
                },
                upstream_trust: HttpUpstreamTrust::BundledRoots {},
                redact_response_fields: Vec::new(),
                is_admin_class: false,
            },
            real_secret: Zeroizing::new(b"real-stripe-upstream-secret-0123456789".to_vec()),
            lifetime_secs: None,
        }
    }

    #[test]
    fn revoked_session_cannot_be_resumed_and_status_reports_ended_reason() {
        let mut mgr = SessionManager::new();
        let now_ms = 1_800_000_000_000u64;
        let prep = mgr
            .open_session(
                &sample_open_req(),
                &sample_meta(),
                &[sample_pg()],
                &[],
                None,
                now_ms,
            )
            .unwrap();
        let sid = prep.opened.session_id.clone();
        let port = prep.opened.pg_grants[0].local_port;

        // Revoke session.
        let revokes = mgr.revoke_sessions_for_vault(None, now_ms + 1_000);
        assert_eq!(revokes.len(), 1);

        // Status reports active=false with ended_reason=Some(Revoked).
        let status = mgr.session_status(&sid, now_ms + 2_000);
        assert!(!status.active);
        assert_eq!(status.ended_reason, Some(SessionEndReason::Revoked));

        // Unknown session (e.g. after Agent restart) has ended_reason=None.
        let unknown_status = mgr.session_status(
            &SessionId::new("ses_after_restart").unwrap(),
            now_ms + 2_000,
        );
        assert!(!unknown_status.active);
        assert_eq!(unknown_status.ended_reason, None);

        // Resuming the revoked session must be REFUSED with SessionEnded.
        let mut resume_req = sample_open_req();
        resume_req.resume_session_id = Some(sid);
        resume_req.resume_ports.insert("pg-main".to_owned(), port);
        let err = mgr
            .open_session(
                &resume_req,
                &sample_meta(),
                &[sample_pg()],
                &[],
                None,
                now_ms + 3_000,
            )
            .expect_err("revoked session must never be silently resumed");
        assert_eq!(err.code, BrokerErrorCode::SessionEnded);
    }

    #[test]
    fn relay_events_scrub_before_truncation_reject_unknown_bindings_and_protect_holding_alerts() {
        let mut mgr = SessionManager::new();
        let now_ms = 1_800_000_000_000u64;
        let prep = mgr
            .open_session(
                &sample_open_req(),
                &sample_meta(),
                &[sample_pg()],
                &[sample_http()],
                None,
                now_ms,
            )
            .unwrap();
        let sid = prep.opened.session_id;

        // Secret straddling the 256-byte boundary must be fully scrubbed BEFORE truncation.
        let padded_secret = format!("{}real-stripe-upstream-secret-0123456789", "x".repeat(245));
        assert!(mgr.record_relay_event(
            RelayEvent::HttpRequest {
                timestamp_ms: now_ms + 1_000,
                session_id: sid.clone(),
                binding_key: Some("STRIPE_SECRET_KEY".to_owned()),
                host: "API.STRIPE.COM:443".to_owned(),
                method: "post".to_owned(),
                path_prefix:
                    "/v1/charges?api_key=real-stripe-upstream-secret-0123456789#frag".to_owned(),
                status_class: Some(200),
                bytes: 512,
                duration_ms: 42,
                outcome: padded_secret,
            },
            now_ms + 1_000,
        ));
        let logs = mgr.query_logs(
            &"a".repeat(64),
            &SessionLogQuery {
                home_digest: None,
                vault_id: None,
                session_id: Some(sid.clone()),
                limit: None,
            },
        );
        assert_eq!(logs.len(), 1);
        assert!(
            mgr.query_logs(
                &"b".repeat(64),
                &SessionLogQuery {
                    home_digest: None,
                    vault_id: None,
                    session_id: None,
                    limit: None,
                },
            )
            .is_empty()
        );
        assert!(!logs[0].outcome.contains("real-stripe"));
        assert!(logs[0].outcome.len() <= MAX_LOG_FIELD_BYTES);

        // Unknown binding_id from Relay MUST be rejected (cannot hold unrelated bindings).
        assert!(!mgr.record_relay_event(
            RelayEvent::PgEndCheckAlert {
                timestamp_ms: now_ms + 2_000,
                session_id: sid.clone(),
                binding_id: "unrelated-binding".to_owned(),
                kind: "pg_own_password_rejected".to_owned(),
                summary: "forged".to_owned(),
                hold_binding: true,
            },
            now_ms + 2_000,
        ));
        assert!(mgr.held_bindings_snapshot().is_empty());

        // Real holding alert survives even after 300 non-holding privilege warnings.
        assert!(mgr.record_relay_event(
            RelayEvent::PgEndCheckAlert {
                timestamp_ms: now_ms + 3_000,
                session_id: sid.clone(),
                binding_id: "pg-main".to_owned(),
                kind: "pg_own_password_rejected".to_owned(),
                summary: "upstream rejected pg-real-upstream-secret-9999".to_owned(),
                hold_binding: true,
            },
            now_ms + 3_000,
        ));
        for i in 0..40 {
            assert!(mgr.record_relay_event(
                RelayEvent::PgPrivilegeReport {
                    session_id: sid.clone(),
                    binding_id: "pg-main".to_owned(),
                    warnings: (0..8).map(|j| format!("warn-{i}-{j}")).collect(),
                },
                now_ms + 4_000 + i,
            ));
        }
        let alerts = mgr.list_alerts();
        assert!(alerts.iter().any(|a| a.holds_binding));
        let hold_alert = alerts.iter().find(|a| a.holds_binding).unwrap();
        assert!(!hold_alert.summary.contains("pg-real-upstream-secret"));

        // Opening again when all requested bindings are held returns CredentialHeld.
        let err = mgr
            .open_session(
                &sample_open_req(),
                &sample_meta(),
                &[sample_pg()],
                &[],
                None,
                now_ms + 5_000,
            )
            .expect_err("held binding must fail with CredentialHeld");
        assert_eq!(err.code, BrokerErrorCode::CredentialHeld);
    }

    #[test]
    fn replay_cache_rejects_secret_bearing_data_results() {
        let mut cache = OperationReplayCache::new();
        let op = OperationId::new("op-12345678").unwrap();
        assert!(!cache.record(
            "h1",
            "v1",
            op.clone(),
            TypedKeychainResult::Data {
                data: Some(Zeroizing::new(b"secret".to_vec())),
                access: None,
                projected: false,
                cross_class_tainted_keys: Vec::new(),
            },
            1_000,
        ));
        assert!(cache.lookup("h1", "v1", &op, 1_100).is_none());

        assert!(cache.record(
            "h1",
            "v1",
            op.clone(),
            TypedKeychainResult::Written { applied: true },
            1_000,
        ));
        assert_eq!(
            cache.lookup("h1", "v1", &op, 2_000),
            Some(TypedKeychainResult::Written { applied: true })
        );
    }

    #[test]
    fn expired_session_reaped_during_status_still_drains_relay_revoke_and_tombstones_survive_restart()
     {
        let mut mgr = SessionManager::new();
        let now_ms = 1_800_000_000_000u64;
        let mut req = sample_open_req();
        req.requested_lifetime_secs = Some(120);
        let prep = mgr
            .open_session(&req, &sample_meta(), &[sample_pg()], &[], None, now_ms)
            .unwrap();
        let sid = prep.opened.session_id.clone();
        let orig_exp = prep.opened.expires_at_ms;
        let port = prep.opened.pg_grants[0].local_port;

        // Export while active to test deadline cap across restart.
        let active_export = mgr.export_persistent_state();

        // Calling session_status after expiry reaps the session, yet
        // drain_pending_relay_revokes MUST still deliver the Relay revoke.
        let status = mgr.session_status(&sid, orig_exp + 1_000);
        assert!(!status.active);
        assert_eq!(status.ended_reason, Some(SessionEndReason::Expired));
        let revokes = mgr.drain_pending_relay_revokes(orig_exp + 2_000);
        assert_eq!(revokes.len(), 1);
        assert_eq!(revokes[0].session_id, sid);
        assert!(mgr.drain_pending_relay_revokes(orig_exp + 3_000).is_empty());

        // Persisted tombstone survives restart and refuses resume.
        let ended_export = mgr.export_persistent_state();
        let mut restarted = SessionManager::new();
        restarted.import_persistent_state(ended_export);
        let mut resume_req = sample_open_req();
        resume_req.resume_session_id = Some(sid.clone());
        resume_req.resume_ports.insert("pg-main".to_owned(), port);
        let err = restarted
            .open_session(
                &resume_req,
                &sample_meta(),
                &[sample_pg()],
                &[],
                None,
                orig_exp + 5_000,
            )
            .expect_err("persisted tombstone must block resume after restart");
        assert_eq!(err.code, BrokerErrorCode::SessionEnded);

        // Resuming an active session across restart cannot extend past its original hard cap.
        let mut restarted_active = SessionManager::new();
        restarted_active.import_persistent_state(active_export);
        let mut mid_resume = sample_open_req();
        mid_resume.requested_lifetime_secs = Some(3600);
        mid_resume.resume_session_id = Some(sid);
        mid_resume.resume_ports.insert("pg-main".to_owned(), port);
        let resumed = restarted_active
            .open_session(
                &mid_resume,
                &sample_meta(),
                &[sample_pg()],
                &[],
                None,
                now_ms + 60_000,
            )
            .expect("mid-lifetime PG resume should succeed");
        assert!(resumed.opened.expires_at_ms <= orig_exp);
    }

    #[test]
    fn post_revoke_alert_preserves_home_digest_and_redacts_summary_after_scrub_window() {
        let mut mgr = SessionManager::new();
        let now_ms = 1_800_000_000_000u64;
        let prep = mgr
            .open_session(
                &sample_open_req(),
                &sample_meta(),
                &[sample_pg()],
                &[],
                None,
                now_ms,
            )
            .unwrap();
        let sid = prep.opened.session_id;
        mgr.revoke_sessions_for_vault(None, now_ms + 1_000);

        // Late alert arriving AFTER the 120 s scrub window still records under
        // the real home_digest, holds the binding, allowlists kind, and
        // replaces unscrubbable summary text.
        assert!(mgr.record_relay_event(
            RelayEvent::PgEndCheckAlert {
                timestamp_ms: now_ms + 1_000 + ENDED_SESSION_SCRUB_WINDOW_MS + 5_000,
                session_id: sid.clone(),
                binding_id: "pg-main".to_owned(),
                kind: "untrusted-secret-pg-real-upstream-secret-9999".to_owned(),
                summary: "late secret pg-real-upstream-secret-9999".to_owned(),
                hold_binding: true,
            },
            now_ms + 1_000 + ENDED_SESSION_SCRUB_WINDOW_MS + 5_000,
        ));
        let home_logs = mgr.query_logs(
            &"a".repeat(64),
            &SessionLogQuery {
                home_digest: None,
                vault_id: None,
                session_id: Some(sid),
                limit: None,
            },
        );
        assert_eq!(home_logs.len(), 1);
        assert_eq!(home_logs[0].outcome, "pg_end_check_alert");
        let alert = mgr.list_alerts().pop().unwrap();
        assert!(alert.holds_binding);
        assert!(!alert.summary.contains("pg-real-upstream-secret"));
        assert!(!alert.kind.contains("pg-real-upstream-secret"));
        assert_eq!(alert.kind, "pg_end_check_alert");
        assert_eq!(alert.summary, POST_SCRUB_WINDOW_ALERT_SUMMARY);

        // Persisted tombstones retain `pg_binding_ids` across Agent restart so
        // post-revoke holding alerts arriving after restart still hold the binding.
        let mut mgr2 = SessionManager::new();
        let prep2 = mgr2
            .open_session(
                &sample_open_req(),
                &sample_meta(),
                &[sample_pg()],
                &[],
                None,
                now_ms,
            )
            .unwrap();
        let sid2 = prep2.opened.session_id;
        mgr2.revoke_sessions_for_vault(None, now_ms + 1_000);
        let exported = mgr2.export_persistent_state();
        let mut restarted = SessionManager::new();
        restarted.import_persistent_state(exported);
        assert!(restarted.record_relay_event(
            RelayEvent::PgEndCheckAlert {
                timestamp_ms: now_ms + 5_000,
                session_id: sid2,
                binding_id: "pg-main".to_owned(),
                kind: "pg_own_password_rejected".to_owned(),
                summary: "password rejected after restart".to_owned(),
                hold_binding: true,
            },
            now_ms + 5_000,
        ));
        assert!(
            restarted
                .held_bindings_snapshot()
                .get("0123456789abcdef0123456789abcdef")
                .is_some_and(|b| b.contains(&"pg-main".to_owned()))
        );
    }

    #[test]
    fn renew_session_distinguishes_unknown_session_not_found_from_tombstoned_session_ended() {
        let mut mgr = SessionManager::new();
        let now_ms = 1_800_000_000_000u64;

        let unknown = SessionId::new("ses_unknown_after_restart").unwrap();
        let unknown_resp = mgr.renew_session(&unknown, now_ms);
        assert!(!unknown_resp.ok);
        assert_eq!(
            unknown_resp.error.as_ref().map(|e| e.code),
            Some(BrokerErrorCode::SessionNotFound)
        );

        let prep = mgr
            .open_session(
                &sample_open_req(),
                &sample_meta(),
                &[sample_pg()],
                &[],
                None,
                now_ms,
            )
            .unwrap();
        let sid = prep.opened.session_id;
        mgr.revoke_sessions_for_vault(None, now_ms + 1_000);

        let ended_resp = mgr.renew_session(&sid, now_ms + 2_000);
        assert!(!ended_resp.ok);
        assert_eq!(
            ended_resp.error.as_ref().map(|e| e.code),
            Some(BrokerErrorCode::SessionEnded)
        );
    }

    #[test]
    fn session_lease_expires_when_unrenewed_extends_on_renew_and_survives_sleep_within_hard_cap() {
        let mut mgr = SessionManager::new();
        let now_ms = 1_800_000_000_000u64;
        let mut req = sample_open_req();
        req.requested_lifetime_secs = Some(3_600);

        // Crashed CLI: stops renewing -> expires after DEFAULT_SESSION_LEASE_MS (5 min), not 1 hour.
        let unrenewed = mgr
            .open_session(&req, &sample_meta(), &[sample_pg()], &[], None, now_ms)
            .unwrap();
        assert_eq!(
            unrenewed.opened.expires_at_ms,
            now_ms + DEFAULT_SESSION_LEASE_MS
        );
        let status_after_lease = mgr.session_status(
            &unrenewed.opened.session_id,
            now_ms + DEFAULT_SESSION_LEASE_MS + 1,
        );
        assert!(!status_after_lease.active);
        assert_eq!(
            status_after_lease.ended_reason,
            Some(SessionEndReason::Expired)
        );

        // Active CLI: renewing extends expires_at_ms up to hard cap; sleep pauses lease without extending hard cap.
        let live = mgr
            .open_session(&req, &sample_meta(), &[sample_pg()], &[], None, now_ms)
            .unwrap();
        let sid = live.opened.session_id;
        let renewed = mgr.renew_session(&sid, now_ms + 120_000);
        assert!(renewed.ok);
        assert_eq!(
            renewed.expires_at_ms,
            Some(now_ms + 120_000 + DEFAULT_SESSION_LEASE_MS)
        );

        // Sleep 20 minutes starting at +130s, WITH pre-sleep ticks arriving at
        // +130.5s and +131s before actual suspension; session MUST survive wake!
        mgr.on_system_sleep(now_ms + 130_000);
        assert!(mgr.session_status(&sid, now_ms + 130_500).active);
        assert!(mgr.reap_expired(now_ms + 131_000).is_empty());
        let wake_ms = now_ms + 131_000 + 20 * 60 * 1_000;
        let after_wake = mgr.renew_session(&sid, wake_ms);
        assert!(after_wake.ok);
        assert_eq!(
            after_wake.expires_at_ms,
            Some(wake_ms + DEFAULT_SESSION_LEASE_MS)
        );

        // Also test explicit `on_system_wake` after a short 15-second sleep with pre-sleep tick.
        mgr.on_system_sleep(wake_ms + 1_000);
        assert!(mgr.reap_expired(wake_ms + 1_500).is_empty());
        mgr.on_system_wake(wake_ms + 16_500);
        assert!(mgr.session_status(&sid, wake_ms + 17_000).active);

        // Keep renewing periodically until near the 1-hour hard cap; renewal clamps to hard cap.
        let mut cursor = wake_ms;
        while cursor + 240_000 < now_ms + 3_550_000 {
            cursor += 240_000;
            assert!(mgr.renew_session(&sid, cursor).ok);
        }
        let near_cap = mgr.renew_session(&sid, now_ms + 3_550_000);
        assert!(near_cap.ok);
        assert_eq!(near_cap.expires_at_ms, Some(now_ms + 3_600_000));

        // Past the 1-hour hard cap, session expires even after renewals.
        let past_cap = mgr.renew_session(&sid, now_ms + 3_600_001);
        assert!(!past_cap.ok);
        assert_eq!(
            past_cap.error.as_ref().map(|e| e.code),
            Some(BrokerErrorCode::SessionEnded)
        );
    }

    #[test]
    fn pg_resume_preserves_tokens_and_rejects_live_wrong_token_unknown_binding_or_spoofed_id() {
        let mut mgr = SessionManager::new();
        let now_ms = 1_800_000_000_000u64;
        let initial = mgr
            .open_session(
                &sample_open_req(),
                &sample_meta(),
                &[sample_pg()],
                &[],
                None,
                now_ms,
            )
            .unwrap();
        let orig_sid = initial.opened.session_id.clone();
        let orig_port = initial.opened.pg_grants[0].local_port;
        let orig_token = initial.opened.pg_grants[0].session_token.clone();

        // Supplying resume_pg_tokens while the prior session is still live is rejected.
        let mut live_req = sample_open_req();
        live_req.resume_session_id = Some(orig_sid.clone());
        live_req
            .resume_pg_tokens
            .insert("pg-main".to_owned(), orig_token.clone());
        let err = mgr
            .open_session(
                &live_req,
                &sample_meta(),
                &[sample_pg()],
                &[],
                None,
                now_ms + 1_000,
            )
            .expect_err("resume_pg_tokens must be refused while predecessor is still live");
        assert_eq!(err.code, BrokerErrorCode::ScopeDenied);

        // After an Agent restart:
        let exported = mgr.export_persistent_state();
        let mut restarted = SessionManager::new();
        restarted.import_persistent_state(exported);

        // 1. Known predecessor with wrong token is rejected.
        let mut wrong_tok_req = sample_open_req();
        wrong_tok_req.resume_session_id = Some(orig_sid.clone());
        wrong_tok_req.resume_pg_tokens.insert(
            "pg-main".to_owned(),
            Zeroizing::new(format!("lpms_{}", "C".repeat(43))),
        );
        let wrong_tok_err = restarted
            .open_session(
                &wrong_tok_req,
                &sample_meta(),
                &[sample_pg()],
                &[],
                None,
                now_ms + 2_000,
            )
            .expect_err("wrong resume token for known predecessor must be rejected");
        assert_eq!(wrong_tok_err.code, BrokerErrorCode::ScopeDenied);

        // 2. Known predecessor with binding key not in predecessor is rejected.
        let mut unknown_binding_req = sample_open_req();
        unknown_binding_req.resume_session_id = Some(orig_sid.clone());
        unknown_binding_req
            .resume_pg_tokens
            .insert("pg-other".to_owned(), orig_token.clone());
        let unknown_binding_err = restarted
            .open_session(
                &unknown_binding_req,
                &sample_meta(),
                &[sample_pg()],
                &[],
                None,
                now_ms + 3_000,
            )
            .expect_err("binding key absent from predecessor must be rejected");
        assert_eq!(unknown_binding_err.code, BrokerErrorCode::ScopeDenied);

        // 3. Valid resume preserves both port and exact lpms_ session token.
        let mut resume_req = sample_open_req();
        resume_req.resume_session_id = Some(orig_sid);
        resume_req
            .resume_ports
            .insert("pg-main".to_owned(), orig_port);
        resume_req
            .resume_pg_tokens
            .insert("pg-main".to_owned(), orig_token.clone());
        let resumed = restarted
            .open_session(
                &resume_req,
                &sample_meta(),
                &[sample_pg()],
                &[],
                None,
                now_ms + 5_000,
            )
            .expect("PG resume after restart should preserve token");
        assert_eq!(resumed.opened.pg_grants[0].local_port, orig_port);
        assert_eq!(
            resumed.opened.pg_grants[0].session_token.as_str(),
            orig_token.as_str()
        );
        assert_eq!(
            resumed.relay_grant.pg_bindings[0].session_token.as_str(),
            orig_token.as_str()
        );

        // 4. Fabricated/unrecognized predecessor ID cannot choose a custom PG token.
        let mut spoof_req = sample_open_req();
        spoof_req.resume_session_id = Some(SessionId::new("ses_unknown_spoof").unwrap());
        spoof_req.resume_pg_tokens.insert(
            "pg-main".to_owned(),
            Zeroizing::new(format!("lpms_{}", "B".repeat(43))),
        );
        let spoof_err = restarted
            .open_session(
                &spoof_req,
                &sample_meta(),
                &[sample_pg()],
                &[],
                None,
                now_ms + 6_000,
            )
            .expect_err("fabricated predecessor ID must not be allowed to supply resume_pg_tokens");
        assert_eq!(spoof_err.code, BrokerErrorCode::ScopeDenied);
    }
}
