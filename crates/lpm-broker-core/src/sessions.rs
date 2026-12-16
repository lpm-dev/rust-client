//! Level-3 broker session lifecycle, Relay restart re-grant synthesis,
//! Agent restart PG resume vs HTTPS restart-required enforcement, validated
//! session activity log, persistent security alerts, held bindings, and
//! mutating `OperationId` replay deduplication.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use lpm_broker_protocol::{
    ActiveSessionSummary, BrokerError, BrokerErrorCode, BrokerSecurityAlert, BrokerSessionLogEntry,
    CloseSessionResponse, EnvironmentClass, HttpProxyGrant, MAX_LOG_FIELD_BYTES,
    MAX_SESSION_LOG_QUERY_LIMIT, OpenSessionRequest, OpenedSession, OperationId, PgStandinGrant,
    RelayChainedProxy, RelayEvent, RelayGrantRequest, RelayHttpBindingGrant, RelayHttpSessionGrant,
    RelayPgBindingGrant, RelayRevokeRequest, RenewSessionResponse, SessionId, SessionLogEntryKind,
    SessionLogQuery, SessionStatusResponse, TypedKeychainResult, classify_environment,
};
use lpm_env_companion::brokered::{
    HttpBinding, MAX_BINDING_LIFETIME_SECS, MIN_BINDING_LIFETIME_SECS, PostgresqlBinding,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::ca::{generate_session_ca, normalize_permitted_hosts};
use crate::ports::{PortAllocError, PortBlockAllocator};
use crate::standin::{
    build_pg_standin_env, generate_http_placeholder, generate_http_proxy_token, generate_opaque_id,
    generate_pg_session_token,
};

/// Maximum wall-clock lifetime of any Level-3 session (12 hours).
pub const MAX_SESSION_LIFETIME_MS: u64 = MAX_BINDING_LIFETIME_SECS * 1_000;
/// Default renewable lease slice for a session (30 minutes).
pub const DEFAULT_SESSION_LEASE_MS: u64 = 30 * 60 * 1_000;
/// Default per-binding concurrent PostgreSQL connection cap.
pub const DEFAULT_PG_MAX_CONNECTIONS: u32 = 32;
/// Maximum structured log entries retained in the Agent ring buffer.
pub const MAX_SESSION_LOG_ENTRIES: usize = 2_000;
/// Maximum persistent security alerts retained in memory.
pub const MAX_SECURITY_ALERTS: usize = 256;
/// Maximum observed CONNECT hosts tracked per vault.
pub const MAX_OBSERVED_HOSTS_PER_VAULT: usize = 256;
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

/// Caller metadata bound to a newly opened session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionOpenMetadata {
    pub app_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_qualifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_id: Option<String>,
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
    expires_at_ms: u64,
    hard_expires_at_ms: u64,
    lease_ms: u64,
    relay_grant: RelayGrantRequest,
    touched_databases: BTreeSet<String>,
    binding_use_counts: BTreeMap<String, u64>,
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
            .relay_grant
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
            pg_binding_count: self.relay_grant.pg_bindings.len() as u32,
            http_binding_count,
            touched_databases: self.touched_databases.iter().cloned().collect(),
            binding_use_counts: self.binding_use_counts.clone(),
        }
    }

    fn known_secrets(&self) -> Vec<&[u8]> {
        let mut out = Vec::new();
        for pg in &self.relay_grant.pg_bindings {
            if !pg.upstream_password.is_empty() {
                out.push(pg.upstream_password.as_slice());
            }
            if !pg.session_token.is_empty() {
                out.push(pg.session_token.as_bytes());
            }
        }
        if let Some(http) = &self.relay_grant.http_session {
            if !http.proxy_token.is_empty() {
                out.push(http.proxy_token.as_bytes());
            }
            for b in &http.bindings {
                if !b.real_secret.is_empty() {
                    out.push(b.real_secret.as_slice());
                }
            }
        }
        out
    }
}

/// Pure sans-IO Level-3 session manager.
#[derive(Default)]
pub struct SessionManager {
    ports: PortBlockAllocator,
    sessions: BTreeMap<SessionId, LiveSession>,
    /// Recently ended sessions (`session_id -> (vault_id, ended_at_ms)`) so
    /// asynchronous PG end-check security alerts arriving within 60 s of revoke
    /// can still be validated and surfaced in Vault UI.
    recently_ended: BTreeMap<SessionId, (String, u64)>,
    logs: VecDeque<BrokerSessionLogEntry>,
    alerts: VecDeque<BrokerSecurityAlert>,
    observed_hosts_by_vault: BTreeMap<String, BTreeSet<String>>,
    /// Bindings held strictly due to own-password failure (`hold_binding == true`).
    held_bindings: BTreeMap<String, BTreeSet<String>>,
    update_draining: bool,
    relay_throttled: bool,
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
    pub fn active_session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Reaps expired sessions and expired port holds, returning Relay revoke
    /// requests for every session that timed out.
    pub fn reap_expired(&mut self, now_ms: u64) -> Vec<RelayRevokeRequest> {
        self.ports.reap_expired_holds(now_ms);
        self.recently_ended
            .retain(|_, (_, ended_at)| now_ms.saturating_sub(*ended_at) < 120_000);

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
                self.recently_ended
                    .insert(sid.clone(), (session.vault_id, now_ms));
                revokes.push(RelayRevokeRequest {
                    session_id: sid,
                    run_end_checks: true,
                });
            }
        }
        revokes
    }

    /// Opens a new Level-3 session (or resumes PostgreSQL bindings after an
    /// Agent restart), allocating ports, generating ephemeral P-256 session CA
    /// material (when HTTP bindings are present), and producing both the CLI's
    /// [`OpenedSession`] and the Relay's [`RelayGrantRequest`].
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

        // Agent-restart resume semantics: if the CLI is trying to resume a
        // session that vanished (Agent restarted) and that session carried
        // HTTPS bindings, the child process's ephemeral root CA key is gone —
        // fail with RestartRequired so the CLI prompts the user to restart.
        if let Some(prev_id) = &request.resume_session_id
            && !self.sessions.contains_key(prev_id)
            && request.resume_had_https
        {
            return Err(BrokerError::default_for(BrokerErrorCode::RestartRequired));
        }

        // Filter out held bindings (only bindings held due to own-password
        // failure on a previous session).
        let held_set = self.held_bindings.get(&request.vault_id);
        let active_pg: Vec<&ResolvedPgBinding> = pg_bindings
            .iter()
            .filter(|b| !held_set.is_some_and(|h| h.contains(&b.binding_id)))
            .collect();
        let active_http: Vec<&ResolvedHttpBinding> = http_bindings
            .iter()
            .filter(|b| !held_set.is_some_and(|h| h.contains(&b.binding_id)))
            .collect();

        if active_pg.is_empty() && active_http.is_empty() {
            if !pg_bindings.is_empty() || !http_bindings.is_empty() {
                return Err(BrokerError::new(
                    BrokerErrorCode::OperationForbidden,
                    "all requested credential bindings are currently held pending review in LPM Vault",
                ));
            }
            return Err(BrokerError::new(
                BrokerErrorCode::ScopeDenied,
                "no active brokered credential bindings found for this environment",
            ));
        }

        // Determine effective session lifetime & lease (strictly bounded 60 s..=12 h).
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
        let hard_expires_at_ms = now_ms.saturating_add(lifetime_ms);
        let lease_ms = DEFAULT_SESSION_LEASE_MS.min(lifetime_ms);
        let expires_at_ms = now_ms.saturating_add(lease_ms).min(hard_expires_at_ms);

        let session_id = SessionId::new(generate_opaque_id("ses"))
            .map_err(|detail| BrokerError::new(BrokerErrorCode::OperationForbidden, detail))?;

        // Build atomic port allocation list: 1 port per PG binding + 1 shared
        // port for the HTTPS proxy (when any HTTP bindings are active).
        let mut port_requests: Vec<(String, Option<u16>)> =
            Vec::with_capacity(active_pg.len() + usize::from(!active_http.is_empty()));
        for pg in &active_pg {
            let preferred = request.resume_ports.get(&pg.binding_id).copied();
            port_requests.push((pg.binding_id.clone(), preferred));
        }
        if !active_http.is_empty() {
            port_requests.push(("__http_proxy__".to_owned(), None));
        }

        let allocated = self
            .ports
            .allocate_batch(now_ms, &session_id, &port_requests)
            .map_err(|err| match err {
                PortAllocError::PortsExhausted => {
                    BrokerError::new(BrokerErrorCode::RelayUnavailable, err.to_string())
                }
                PortAllocError::PortOutOfRange(_) | PortAllocError::DuplicatePreferredPort(_) => {
                    BrokerError::new(BrokerErrorCode::ScopeDenied, err.to_string())
                }
            })?;

        let mut port_by_id: BTreeMap<String, u16> = allocated.into_iter().collect();

        // Prepare PostgreSQL grants and stand-in env maps.
        let mut pg_standins = Vec::with_capacity(active_pg.len());
        let mut relay_pg_grants = Vec::with_capacity(active_pg.len());
        for pg in &active_pg {
            let Some(&local_port) = port_by_id.get(&pg.binding_id) else {
                self.ports.abort_session(&session_id);
                return Err(BrokerError::new(
                    BrokerErrorCode::RelayUnavailable,
                    "internal port allocation mismatch",
                ));
            };
            let session_token = generate_pg_session_token();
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
        let (http_proxy, relay_http_session) = if !active_http.is_empty() {
            let Some(http_port) = port_by_id.remove("__http_proxy__") else {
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
            expires_at_ms,
            hard_expires_at_ms,
            lease_ms,
            relay_grant: relay_grant.clone(),
            touched_databases: BTreeSet::new(),
            binding_use_counts: BTreeMap::new(),
        };
        self.sessions.insert(session_id, live);

        Ok(PreparedSessionOpen {
            opened,
            relay_grant,
        })
    }

    /// Rolls back a session whose initial Relay grant failed before becoming live.
    pub fn abort_failed_open(&mut self, session_id: &SessionId) -> bool {
        let existed = self.sessions.remove(session_id).is_some();
        self.ports.abort_session(session_id);
        existed
    }

    /// Renews a live session's lease within its 12-hour wall-clock hard cap.
    pub fn renew_session(&mut self, session_id: &SessionId, now_ms: u64) -> RenewSessionResponse {
        self.reap_expired(now_ms);
        let Some(session) = self.sessions.get_mut(session_id) else {
            return RenewSessionResponse {
                ok: false,
                expires_at_ms: None,
                error: Some(BrokerError::default_for(BrokerErrorCode::SessionEnded)),
            };
        };
        session.last_used_at_ms = now_ms;
        session.expires_at_ms = now_ms
            .saturating_add(session.lease_ms)
            .min(session.hard_expires_at_ms);
        RenewSessionResponse {
            ok: true,
            expires_at_ms: Some(session.effective_expires_at_ms()),
            error: None,
        }
    }

    /// Closes a live session and moves its ports into the 60-second hold state.
    pub fn close_session(
        &mut self,
        session_id: &SessionId,
        run_end_checks: bool,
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
        self.recently_ended
            .insert(session_id.clone(), (session.vault_id, now_ms));
        (
            CloseSessionResponse {
                ok: true,
                existed: true,
                error: None,
            },
            Some(RelayRevokeRequest {
                session_id: session_id.clone(),
                run_end_checks,
            }),
        )
    }

    /// Queries the status of a session.
    pub fn session_status(&mut self, session_id: &SessionId, now_ms: u64) -> SessionStatusResponse {
        self.reap_expired(now_ms);
        match self.sessions.get(session_id) {
            Some(session) => SessionStatusResponse {
                ok: true,
                active: true,
                expires_at_ms: Some(session.effective_expires_at_ms()),
                relay_throttled: self.relay_throttled,
                error: None,
            },
            None => SessionStatusResponse {
                ok: true,
                active: false,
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
        let mut revokes = Vec::with_capacity(targets.len());
        for sid in targets {
            if let Some(session) = self.sessions.remove(&sid) {
                self.ports.release_session(now_ms, &sid);
                self.recently_ended
                    .insert(sid.clone(), (session.vault_id, now_ms));
                revokes.push(RelayRevokeRequest {
                    session_id: sid,
                    run_end_checks: true,
                });
            }
        }
        revokes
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
        let mut revokes = Vec::with_capacity(targets.len());
        for sid in targets {
            if let Some(session) = self.sessions.remove(&sid) {
                self.ports.release_session(now_ms, &sid);
                self.recently_ended
                    .insert(sid.clone(), (session.vault_id, now_ms));
                revokes.push(RelayRevokeRequest {
                    session_id: sid,
                    run_end_checks: true,
                });
            }
        }
        revokes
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
        let mut revokes = Vec::with_capacity(targets.len());
        for sid in targets {
            if let Some(session) = self.sessions.remove(&sid) {
                self.ports.release_session(now_ms, &sid);
                self.recently_ended
                    .insert(sid.clone(), (session.vault_id, now_ms));
                revokes.push(RelayRevokeRequest {
                    session_id: sid,
                    run_end_checks: true,
                });
            }
        }
        revokes
    }

    /// Revokes all live sessions (used on sleep, fast user switch, logout, or
    /// Vault "End all").
    pub fn revoke_all_sessions(&mut self, now_ms: u64) -> Vec<RelayRevokeRequest> {
        self.revoke_sessions_for_vault(None, now_ms)
    }

    /// Synthesizes identical [`RelayGrantRequest`]s for every still-live
    /// session after a Relay crash/restart so the restarted Relay rebinds the
    /// exact same ports, session tokens, stand-ins, and ephemeral intermediate
    /// CA key.
    pub fn synthesize_relay_regrants(&mut self, now_ms: u64) -> Vec<RelayGrantRequest> {
        self.reap_expired(now_ms);
        let mut out = Vec::with_capacity(self.sessions.len());
        for session in self.sessions.values() {
            let remaining_ms = session.hard_expires_at_ms.saturating_sub(now_ms);
            let remaining_secs =
                (remaining_ms / 1_000).clamp(MIN_BINDING_LIFETIME_SECS, MAX_BINDING_LIFETIME_SECS);
            let mut grant = session.relay_grant.clone();
            grant.lifetime_secs = remaining_secs;
            out.push(grant);
        }
        out
    }

    /// Validates, sanitizes, and records a [`RelayEvent`] from the Relay.
    ///
    /// Rejects unknown sessions, strips query strings / fragments / control
    /// characters, scrubs any known active secret/token bytes, records
    /// persistent alerts, and holds a binding ONLY when `hold_binding == true`.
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
                let Some(session) = self.sessions.get_mut(&session_id) else {
                    return false;
                };
                session.last_used_at_ms = session.last_used_at_ms.max(now_ms);
                let vault_id = session.vault_id.clone();
                if let Some(ref bk) = binding_key {
                    *session.binding_use_counts.entry(bk.clone()).or_insert(0) += 1;
                }
                let secrets: Vec<Vec<u8>> = session
                    .known_secrets()
                    .into_iter()
                    .map(|s| s.to_vec())
                    .collect();
                let clean_host = sanitize_host(&host);
                let clean_method = sanitize_method(&method);
                let clean_path = sanitize_path_prefix(&path_prefix, &secrets);
                let clean_outcome = sanitize_text(&outcome, &secrets);
                self.push_log(BrokerSessionLogEntry {
                    timestamp_ms,
                    session_id,
                    vault_id,
                    kind: SessionLogEntryKind::HttpRequest,
                    binding_key: binding_key.map(|k| sanitize_text(&k, &secrets)),
                    host: Some(clean_host),
                    method: Some(clean_method),
                    path_prefix: Some(clean_path),
                    status_class,
                    bytes,
                    duration_ms,
                    outcome: clean_outcome,
                });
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
                let Some(session) = self.sessions.get(&session_id) else {
                    return false;
                };
                let vault_id = session.vault_id.clone();
                let secrets: Vec<Vec<u8>> = session
                    .known_secrets()
                    .into_iter()
                    .map(|s| s.to_vec())
                    .collect();
                let clean_host = sanitize_host(&host);
                let outcome = match client_hint {
                    Some(hint) => {
                        format!("passthrough_fallback:{}", sanitize_text(&hint, &secrets))
                    }
                    None => "passthrough_fallback".to_owned(),
                };
                self.push_log(BrokerSessionLogEntry {
                    timestamp_ms,
                    session_id,
                    vault_id,
                    kind: SessionLogEntryKind::PassthroughFallback,
                    binding_key: binding_key.map(|k| sanitize_text(&k, &secrets)),
                    host: Some(clean_host),
                    method: None,
                    path_prefix: None,
                    status_class: None,
                    bytes: 0,
                    duration_ms: 0,
                    outcome,
                });
                true
            }
            RelayEvent::PgDatabaseTouched {
                timestamp_ms,
                session_id,
                binding_id,
                database,
            } => {
                let Some(session) = self.sessions.get_mut(&session_id) else {
                    return false;
                };
                session.last_used_at_ms = session.last_used_at_ms.max(now_ms);
                let secrets: Vec<Vec<u8>> = session
                    .known_secrets()
                    .into_iter()
                    .map(|s| s.to_vec())
                    .collect();
                let clean_db = sanitize_text(&database, &secrets);
                let clean_bid = sanitize_text(&binding_id, &secrets);
                session.touched_databases.insert(clean_db.clone());
                *session
                    .binding_use_counts
                    .entry(clean_bid.clone())
                    .or_insert(0) += 1;
                let vault_id = session.vault_id.clone();
                self.push_log(BrokerSessionLogEntry {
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
                });
                true
            }
            RelayEvent::PgPrivilegeReport {
                session_id,
                binding_id,
                warnings,
            } => {
                let Some(session) = self.sessions.get(&session_id) else {
                    return false;
                };
                let vault_id = session.vault_id.clone();
                let secrets: Vec<Vec<u8>> = session
                    .known_secrets()
                    .into_iter()
                    .map(|s| s.to_vec())
                    .collect();
                let clean_bid = sanitize_text(&binding_id, &secrets);
                for warning in warnings.into_iter().take(8) {
                    let clean_summary = sanitize_text(&warning, &secrets);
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
                let (vault_id, secrets): (String, Vec<Vec<u8>>) =
                    if let Some(session) = self.sessions.get(&session_id) {
                        (
                            session.vault_id.clone(),
                            session
                                .known_secrets()
                                .into_iter()
                                .map(|s| s.to_vec())
                                .collect(),
                        )
                    } else if let Some((vid, _)) = self.recently_ended.get(&session_id) {
                        (vid.clone(), Vec::new())
                    } else {
                        return false;
                    };

                let clean_bid = sanitize_text(&binding_id, &secrets);
                let clean_kind = sanitize_text(&kind, &secrets);
                let clean_summary = sanitize_text(&summary, &secrets);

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
                self.push_log(BrokerSessionLogEntry {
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
                });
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

    /// Releases a held binding for `vault_id` after the user updates/reviews it
    /// in LPM Vault.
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

    /// Clears all held bindings for `vault_id` (e.g. after binding generation update).
    pub fn clear_held_bindings_for_vault(&mut self, vault_id: &str) {
        self.held_bindings.remove(vault_id);
    }

    /// Queries sanitized session log entries filtered by optional `vault_id`
    /// and/or `session_id`, newest last, clamped to `MAX_SESSION_LOG_QUERY_LIMIT`.
    pub fn query_logs(&self, query: &SessionLogQuery) -> Vec<BrokerSessionLogEntry> {
        let limit = query.limit.unwrap_or(200).min(MAX_SESSION_LOG_QUERY_LIMIT) as usize;
        let matching: Vec<BrokerSessionLogEntry> = self
            .logs
            .iter()
            .filter(|e| {
                query
                    .vault_id
                    .as_deref()
                    .is_none_or(|vid| e.vault_id == vid)
                    && query
                        .session_id
                        .as_ref()
                        .is_none_or(|sid| &e.session_id == sid)
            })
            .cloned()
            .collect();
        if matching.len() > limit {
            matching[matching.len() - limit..].to_vec()
        } else {
            matching
        }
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

    fn push_log(&mut self, entry: BrokerSessionLogEntry) {
        if self.logs.len() >= MAX_SESSION_LOG_ENTRIES {
            self.logs.pop_front();
        }
        self.logs.push_back(entry);
    }

    fn push_alert(&mut self, alert: BrokerSecurityAlert) {
        if self.alerts.len() >= MAX_SECURITY_ALERTS {
            self.alerts.pop_front();
        }
        self.alerts.push_back(alert);
    }
}

/// Bounded replay deduplication cache for mutating Keychain `OperationId`s.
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

    pub fn record(
        &mut self,
        home_digest: &str,
        vault_id: &str,
        op_id: OperationId,
        result: TypedKeychainResult,
        now_ms: u64,
    ) {
        self.reap_expired(now_ms);
        let key = (home_digest.to_owned(), vault_id.to_owned(), op_id);
        if self.entries.contains_key(&key) {
            return;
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
    }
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
        .take(MAX_LOG_FIELD_BYTES)
        .collect();
    cleaned.to_ascii_lowercase()
}

fn sanitize_method(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| c.is_ascii_alphabetic())
        .take(16)
        .collect::<String>()
        .to_ascii_uppercase()
}

fn sanitize_path_prefix(raw: &str, secrets: &[Vec<u8>]) -> String {
    // Strip query string and fragment before sanitizing and scrubbing secrets.
    let without_query = raw.split(['?', '#']).next().unwrap_or("");
    sanitize_text(without_query, secrets)
}

fn sanitize_text(raw: &str, secrets: &[Vec<u8>]) -> String {
    let mut cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_LOG_FIELD_BYTES)
        .collect();
    for secret in secrets {
        if secret.len() >= 6
            && let Ok(sec_str) = std::str::from_utf8(secret)
            && cleaned.contains(sec_str)
        {
            cleaned = cleaned.replace(sec_str, "[REDACTED]");
        }
    }
    cleaned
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
            resume_session_id: None,
            resume_had_https: false,
            mode: RequestMode::Normal,
        }
    }

    fn sample_meta() -> SessionOpenMetadata {
        SessionOpenMetadata {
            app_label: "Terminal".to_owned(),
            agent_qualifier: Some("claude".to_owned()),
            window_id: Some("win_1".to_owned()),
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
    fn relay_restart_regrants_preserve_ports_tokens_standins_and_intermediate_ca() {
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
            .expect("open session");

        let regrants = mgr.synthesize_relay_regrants(now_ms + 30_000);
        assert_eq!(regrants.len(), 1);
        assert_eq!(regrants[0].session_id, prep.relay_grant.session_id);
        assert_eq!(
            regrants[0].pg_bindings[0].local_port,
            prep.relay_grant.pg_bindings[0].local_port
        );
        assert_eq!(
            regrants[0].pg_bindings[0].session_token,
            prep.relay_grant.pg_bindings[0].session_token
        );
        let orig_http = prep.relay_grant.http_session.as_ref().unwrap();
        let re_http = regrants[0].http_session.as_ref().unwrap();
        assert_eq!(re_http.local_port, orig_http.local_port);
        assert_eq!(re_http.proxy_token, orig_http.proxy_token);
        assert_eq!(re_http.ca_material, orig_http.ca_material);
        assert_eq!(re_http.bindings[0].standin, orig_http.bindings[0].standin);
    }

    #[test]
    fn agent_restart_resume_rejects_https_with_restart_required_and_honors_pg_preferred_port() {
        let mut mgr = SessionManager::new();
        let now_ms = 1_800_000_000_000u64;

        let mut https_resume = sample_open_req();
        https_resume.resume_session_id = Some(SessionId::new("ses_old_missing").unwrap());
        https_resume.resume_had_https = true;
        let err = mgr
            .open_session(
                &https_resume,
                &sample_meta(),
                &[],
                &[sample_http()],
                None,
                now_ms,
            )
            .expect_err("HTTPS resume after Agent restart must fail with RestartRequired");
        assert_eq!(err.code, BrokerErrorCode::RestartRequired);

        // PG-only resume honors preferred port inside 23552..=23615.
        let mut pg_resume = sample_open_req();
        pg_resume.resume_session_id = Some(SessionId::new("ses_old_pg").unwrap());
        pg_resume.resume_had_https = false;
        pg_resume.resume_ports.insert("pg-main".to_owned(), 23580);
        let prep = mgr
            .open_session(
                &pg_resume,
                &sample_meta(),
                &[sample_pg()],
                &[],
                None,
                now_ms,
            )
            .expect("PG resume should succeed");
        assert_eq!(prep.opened.pg_grants[0].local_port, 23580);
    }

    #[test]
    fn relay_events_strip_query_strings_scrub_secrets_and_hold_binding_only_on_hold_flag() {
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

        // Unknown session event is ignored.
        assert!(!mgr.record_relay_event(
            RelayEvent::ObservedConnectHost {
                session_id: SessionId::new("ses_unknown").unwrap(),
                host: "evil.example.com".to_owned(),
            },
            now_ms + 100
        ));

        // HTTP log event strips ?query and scrubs any accidental secret bytes.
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
                outcome: "ok real-stripe-upstream-secret-0123456789".to_owned(),
            },
            now_ms + 1_000,
        ));
        let logs = mgr.query_logs(&SessionLogQuery {
            vault_id: None,
            session_id: Some(sid.clone()),
            limit: None,
        });
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].host.as_deref(), Some("api.stripe.com"));
        assert_eq!(logs[0].method.as_deref(), Some("POST"));
        assert_eq!(logs[0].path_prefix.as_deref(), Some("/v1/charges"));
        assert!(!logs[0].outcome.contains("real-stripe-upstream-secret"));
        assert!(logs[0].outcome.contains("[REDACTED]"));

        // Non-holding end-check alert does NOT hold the binding.
        assert!(mgr.record_relay_event(
            RelayEvent::PgEndCheckAlert {
                timestamp_ms: now_ms + 2_000,
                session_id: sid.clone(),
                binding_id: "pg-main".to_owned(),
                kind: "pg_end_check_timeout".to_owned(),
                summary: "network timeout".to_owned(),
                hold_binding: false,
            },
            now_ms + 2_000,
        ));
        assert!(mgr.held_bindings_snapshot().is_empty());

        // Own-password failure (hold_binding=true) DOES hold the binding.
        assert!(mgr.record_relay_event(
            RelayEvent::PgEndCheckAlert {
                timestamp_ms: now_ms + 3_000,
                session_id: sid,
                binding_id: "pg-main".to_owned(),
                kind: "pg_own_password_rejected".to_owned(),
                summary: "upstream returned 28P01".to_owned(),
                hold_binding: true,
            },
            now_ms + 3_000,
        ));
        assert_eq!(
            mgr.held_bindings_snapshot()
                .get("0123456789abcdef0123456789abcdef"),
            Some(&vec!["pg-main".to_owned()])
        );
    }

    #[test]
    fn operation_replay_cache_deduplicates_within_ttl_and_expires_after() {
        let mut cache = OperationReplayCache::new();
        let op = OperationId::new("op-12345678").unwrap();
        let res = TypedKeychainResult::Written { applied: true };
        cache.record("h1", "v1", op.clone(), res.clone(), 1_000);
        assert_eq!(cache.lookup("h1", "v1", &op, 2_000), Some(res));
        assert_eq!(cache.lookup("h1", "v2", &op, 2_000), None);
        assert_eq!(
            cache.lookup("h1", "v1", &op, 1_000 + REPLAY_CACHE_TTL_MS),
            None
        );
    }
}
