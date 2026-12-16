//! Pure-Rust sans-IO policy, session, approval-window, locked-screen cache,
//! port-block, and ephemeral two-level P-256 session CA engine for LPM Vault
//! Agent (`LPMAgentCore`).
//!
//! Contains zero C objects, zero Keychain syscalls, and zero network/socket
//! I/O so every state transition is deterministic, clock-injected, and
//! byte-for-byte reproducible across machines.

pub mod ca;
pub mod locked_cache;
pub mod mlock;
pub mod ports;
pub mod sessions;
pub mod standin;
pub mod windows;

use lpm_broker_protocol::{
    AgentStateSnapshot, BrokerError, BrokerErrorCode, EnvironmentClass, HomeScope, ManageRequest,
    ManageResponse, OpenSessionRequest, RelayChainedProxy, RelayGrantRequest, RelayRevokeRequest,
    SessionEndReason, SystemLifecycleEvent, classify_environment,
};
use zeroize::Zeroizing;

use crate::locked_cache::{CacheApprovalMode, LockedCacheKey, LockedScreenCache};
use crate::sessions::{
    OperationReplayCache, PreparedSessionOpen, ResolvedHttpBinding, ResolvedPgBinding,
    SessionApprovalMode, SessionManager, SessionOpenMetadata,
};
use crate::windows::{WindowAccessDecision, WindowKey, WindowManager, WindowRemoval};

/// Side effects produced by a [`BrokerCore::handle_manage`] or lifecycle call
/// that the Swift Agent host must execute on XPC / UI / Relay.
#[derive(Debug, Default, Clone)]
pub struct ManageEffects {
    pub response: Option<ManageResponse>,
    pub relay_revokes: Vec<RelayRevokeRequest>,
    pub dismissed_prompt_ids: Vec<String>,
    pub woke_waiter_ids: Vec<String>,
}

/// Unified sans-IO state machine for LPM Vault Agent.
#[derive(Default)]
pub struct BrokerCore {
    pub windows: WindowManager,
    pub locked_cache: LockedScreenCache,
    pub sessions: SessionManager,
    pub replay_cache: OperationReplayCache,
}

impl BrokerCore {
    pub fn new() -> Self {
        Self::default()
    }

    fn apply_window_removal(&mut self, removal: &WindowRemoval) {
        for wid in &removal.ended_window_ids {
            self.locked_cache.clear_window(wid);
        }
    }

    /// Reaps expired windows, locked-screen cache entries, replay cache
    /// entries, and Level-3 sessions at `now_ms`.
    ///
    /// Returns any Relay revoke requests for expired sessions.
    pub fn tick(&mut self, now_ms: u64) -> Vec<RelayRevokeRequest> {
        let removal = self.windows.reap_expired(now_ms);
        self.apply_window_removal(&removal);
        self.locked_cache.reap_expired(now_ms);
        self.replay_cache.reap_expired(now_ms);
        self.sessions.reap_expired(now_ms)
    }

    /// Requests approval window access, refusing new prompts while the screen
    /// is locked and synchronizing evicted windows with `locked_cache`.
    pub fn request_window(
        &mut self,
        key: WindowKey,
        waiter_id: String,
        current_generation: u64,
        now_ms: u64,
    ) -> (WindowAccessDecision, Vec<String>) {
        let locked = self.locked_cache.is_screen_locked();
        let (decision, removal) =
            self.windows
                .request_access(key, waiter_id, current_generation, locked, now_ms);
        self.apply_window_removal(&removal);
        (decision, removal.dismissed_prompt_ids)
    }

    /// Stores a locked-screen cache entry, verifying live window ownership and
    /// deriving expiry directly from `self.windows` when `window_id` is `Some`.
    #[allow(clippy::too_many_arguments)]
    pub fn locked_cache_put(
        &mut self,
        home: &HomeScope,
        vault_id: String,
        environment_class: EnvironmentClass,
        account: String,
        window_id: Option<String>,
        payload: Zeroizing<Vec<u8>>,
        now_ms: u64,
    ) -> bool {
        let mode = match window_id {
            Some(wid) => {
                let (expiry, removal) = self.windows.verify_window_for_scope(
                    &wid,
                    home,
                    &vault_id,
                    environment_class,
                    now_ms,
                );
                self.apply_window_removal(&removal);
                let Some(expires_at_ms) = expiry else {
                    return false;
                };
                CacheApprovalMode::WindowBound {
                    window_id: wid,
                    expires_at_ms,
                }
            }
            None => CacheApprovalMode::ApprovalOff,
        };
        self.locked_cache.put(
            LockedCacheKey {
                home_digest: home.home_digest.clone(),
                vault_id,
                environment_class,
                account,
            },
            payload,
            mode,
            now_ms,
        )
    }

    /// Reads a locked-screen cache entry ONLY while the screen is locked and,
    /// when `window_id` is `Some`, ONLY while that window is still live and
    /// matches `(home, vault_id, environment_class)`.
    pub fn locked_cache_get(
        &mut self,
        home: &HomeScope,
        vault_id: &str,
        environment_class: EnvironmentClass,
        account: &str,
        window_id: Option<&str>,
        now_ms: u64,
    ) -> Option<Zeroizing<Vec<u8>>> {
        let removal = self.windows.reap_expired(now_ms);
        self.apply_window_removal(&removal);
        if !self.locked_cache.is_screen_locked() {
            return None;
        }
        if let Some(wid) = window_id {
            let (expiry, rem2) = self.windows.verify_window_for_scope(
                wid,
                home,
                vault_id,
                environment_class,
                now_ms,
            );
            self.apply_window_removal(&rem2);
            expiry?;
        }
        self.locked_cache.get(
            &LockedCacheKey {
                home_digest: home.home_digest.clone(),
                vault_id: vault_id.to_owned(),
                environment_class,
                account: account.to_owned(),
            },
            window_id,
            now_ms,
        )
    }

    /// Opens a Level-3 session after enforcing approval-window liveness and
    /// scope parity against `self.windows` when `metadata.approval_mode` is
    /// `RequireWindow` (or whenever `metadata.window_id` is supplied).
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
        let env_class =
            classify_environment(&request.environment, &metadata.sensitive_environments);
        match (&metadata.window_id, metadata.approval_mode) {
            (Some(wid), _) => {
                let (expiry, removal) = self.windows.verify_window_for_scope(
                    wid,
                    &request.home,
                    &request.vault_id,
                    env_class,
                    now_ms,
                );
                self.apply_window_removal(&removal);
                if expiry.is_none() {
                    return Err(BrokerError::new(
                        BrokerErrorCode::ScopeDenied,
                        "approval window is missing, expired, or does not cover this project and environment class",
                    ));
                }
            }
            (None, SessionApprovalMode::RequireWindow) => {
                return Err(BrokerError::new(
                    BrokerErrorCode::ScopeDenied,
                    "a verified approval window is required to open this session",
                ));
            }
            (None, SessionApprovalMode::ApprovalOff) => {}
        }
        self.sessions.open_session(
            request,
            metadata,
            pg_bindings,
            http_bindings,
            chained_proxy,
            now_ms,
        )
    }

    /// Handles a macOS desktop / power lifecycle event.
    ///
    /// Sleep, Fast User Switching, and Logout clear approval windows,
    /// locked-screen secret copies, and replay entries, while leaving active
    /// Level-3 sessions alive for their remaining run lifetime.
    pub fn handle_system_event(
        &mut self,
        event: SystemLifecycleEvent,
        now_ms: u64,
    ) -> ManageEffects {
        let mut effects = ManageEffects::default();
        match event {
            SystemLifecycleEvent::ScreenLocked => {
                self.locked_cache.on_screen_lock(now_ms);
            }
            SystemLifecycleEvent::ScreenUnlocked => {
                self.locked_cache.on_screen_unlock();
            }
            SystemLifecycleEvent::SystemWillSleep
            | SystemLifecycleEvent::FastUserSwitchedOut
            | SystemLifecycleEvent::SessionLoggingOut => {
                let removal = self.windows.end_all();
                effects.dismissed_prompt_ids = removal.dismissed_prompt_ids;
                self.locked_cache.clear_all();
                self.replay_cache.clear();
            }
        }
        effects
    }

    /// Handles a Relay crash/restart notification by re-synthesizing exact
    /// grants for all still-live sessions.
    pub fn handle_relay_restarted(&mut self, now_ms: u64) -> Vec<RelayGrantRequest> {
        let _ = self.tick(now_ms);
        self.sessions.synthesize_relay_regrants(now_ms)
    }

    /// Produces a secret-free snapshot of live Agent state for Vault UI.
    pub fn state_snapshot(&mut self, now_ms: u64) -> AgentStateSnapshot {
        let (windows, removal) = self.windows.list_active(now_ms);
        self.apply_window_removal(&removal);
        self.locked_cache.reap_expired(now_ms);
        let sessions = self.sessions.list_active_sessions(now_ms);
        let alerts = self.sessions.list_alerts();
        let observed_hosts_by_vault = self.sessions.observed_hosts_snapshot();
        let held_bindings = self.sessions.held_bindings_snapshot();
        AgentStateSnapshot {
            windows,
            sessions,
            alerts,
            observed_hosts_by_vault,
            held_bindings,
            locked_cache_projects: self.locked_cache.project_count() as u32,
            locked_cache_bytes: self.locked_cache.total_bytes() as u64,
            screen_locked: self.locked_cache.is_screen_locked(),
            update_draining: self.sessions.is_update_draining(),
            relay_throttled: self.sessions.is_relay_throttled(),
            used_ports: self.sessions.ports().active_count() as u32,
            held_ports: self.sessions.ports().held_count() as u32,
        }
    }

    /// Dispatches a Vault `.manage` request and returns the reply plus any
    /// Relay revocations / prompt dismissals for the host to execute.
    pub fn handle_manage(&mut self, request: ManageRequest, now_ms: u64) -> ManageEffects {
        let mut effects = ManageEffects::default();
        match request {
            ManageRequest::ListState => {
                effects.relay_revokes = self.tick(now_ms);
                let state = self.state_snapshot(now_ms);
                effects.response = Some(ManageResponse {
                    ok: true,
                    state: Some(state),
                    revoked_session_ids: Vec::new(),
                    created_window_id: None,
                    error: None,
                });
            }
            ManageRequest::RevokeWindow { window_id } => {
                self.windows.end_window(&window_id);
                self.locked_cache.clear_window(&window_id);
                let revokes = self.sessions.revoke_sessions_for_window(&window_id, now_ms);
                let revoked_ids = revokes.iter().map(|r| r.session_id.clone()).collect();
                effects.relay_revokes = revokes;
                effects.response = Some(ManageResponse {
                    ok: true,
                    state: None,
                    revoked_session_ids: revoked_ids,
                    created_window_id: None,
                    error: None,
                });
            }
            ManageRequest::RevokeAllWindows { vault_id } => {
                match vault_id.as_deref() {
                    Some(vid) => {
                        let removal = self.windows.end_vault(vid);
                        self.apply_window_removal(&removal);
                        effects.dismissed_prompt_ids = removal.dismissed_prompt_ids;
                        self.locked_cache.clear_vault(vid);
                        effects.relay_revokes =
                            self.sessions.revoke_sessions_for_vault(Some(vid), now_ms);
                    }
                    None => {
                        let removal = self.windows.end_all();
                        effects.dismissed_prompt_ids = removal.dismissed_prompt_ids;
                        self.locked_cache.clear_all();
                        effects.relay_revokes = self.sessions.revoke_all_sessions(now_ms);
                    }
                }
                let revoked_ids = effects
                    .relay_revokes
                    .iter()
                    .map(|r| r.session_id.clone())
                    .collect();
                effects.response = Some(ManageResponse {
                    ok: true,
                    state: None,
                    revoked_session_ids: revoked_ids,
                    created_window_id: None,
                    error: None,
                });
            }
            ManageRequest::RevokeSession { session_id } => {
                let (_, revoke) = self.sessions.close_session(
                    &session_id,
                    true,
                    true,
                    SessionEndReason::Revoked,
                    now_ms,
                );
                let mut revoked_ids = Vec::new();
                if let Some(r) = revoke {
                    revoked_ids.push(r.session_id.clone());
                    effects.relay_revokes.push(r);
                }
                effects.response = Some(ManageResponse {
                    ok: true,
                    state: None,
                    revoked_session_ids: revoked_ids,
                    created_window_id: None,
                    error: None,
                });
            }
            ManageRequest::RevokeAllSessions { vault_id } => {
                let revokes = self
                    .sessions
                    .revoke_sessions_for_vault(vault_id.as_deref(), now_ms);
                let revoked_ids = revokes.iter().map(|r| r.session_id.clone()).collect();
                effects.relay_revokes = revokes;
                effects.response = Some(ManageResponse {
                    ok: true,
                    state: None,
                    revoked_session_ids: revoked_ids,
                    created_window_id: None,
                    error: None,
                });
            }
            ManageRequest::PreApproveWindow {
                home,
                vault_id,
                desktop_session_id,
                environment_class,
                app_label,
                agent_qualifier,
                generation,
                duration_secs,
            } => {
                if let Err(detail) = home.validate() {
                    effects.response = Some(ManageResponse {
                        ok: false,
                        state: None,
                        revoked_session_ids: Vec::new(),
                        created_window_id: None,
                        error: Some(BrokerError::new(BrokerErrorCode::ScopeDenied, detail)),
                    });
                    return effects;
                }
                if desktop_session_id.is_empty() {
                    effects.response = Some(ManageResponse {
                        ok: false,
                        state: None,
                        revoked_session_ids: Vec::new(),
                        created_window_id: None,
                        error: Some(BrokerError::new(
                            BrokerErrorCode::ScopeDenied,
                            "desktop_session_id must not be empty",
                        )),
                    });
                    return effects;
                }
                let key = WindowKey {
                    home,
                    vault_id,
                    desktop_session_id,
                    environment_class,
                    app_label,
                    agent_qualifier,
                };
                let (summary, resolved, removal) =
                    self.windows
                        .pre_approve(key, generation, duration_secs, now_ms);
                self.apply_window_removal(&removal);
                effects.dismissed_prompt_ids = removal.dismissed_prompt_ids;
                if let Some(r) = resolved {
                    effects.woke_waiter_ids = r.waiter_ids;
                }
                effects.response = Some(ManageResponse {
                    ok: true,
                    state: None,
                    revoked_session_ids: Vec::new(),
                    created_window_id: Some(summary.window_id),
                    error: None,
                });
            }
            ManageRequest::ReleaseHeldBinding {
                vault_id,
                binding_id,
            } => {
                let released = self.sessions.clear_held_binding(&vault_id, &binding_id);
                effects.response = Some(ManageResponse {
                    ok: released,
                    state: None,
                    revoked_session_ids: Vec::new(),
                    created_window_id: None,
                    error: if released {
                        None
                    } else {
                        Some(BrokerError::new(
                            BrokerErrorCode::SessionNotFound,
                            "held binding not found",
                        ))
                    },
                });
            }
            ManageRequest::InvalidateVault {
                vault_id,
                new_generation,
            } => {
                let removal = self
                    .windows
                    .invalidate_vault_generation(&vault_id, new_generation);
                self.apply_window_removal(&removal);
                effects.dismissed_prompt_ids = removal.dismissed_prompt_ids;
                self.locked_cache.clear_vault(&vault_id);
                self.replay_cache.clear_vault(&vault_id);
                self.sessions.clear_held_bindings_for_vault(&vault_id);
                let revokes = self
                    .sessions
                    .revoke_sessions_for_vault(Some(&vault_id), now_ms);
                let revoked_ids = revokes.iter().map(|r| r.session_id.clone()).collect();
                effects.relay_revokes = revokes;
                effects.response = Some(ManageResponse {
                    ok: true,
                    state: None,
                    revoked_session_ids: revoked_ids,
                    created_window_id: None,
                    error: None,
                });
            }
            ManageRequest::NotifySystemEvent { event } => {
                let mut sys = self.handle_system_event(event, now_ms);
                let revoked_ids = sys
                    .relay_revokes
                    .iter()
                    .map(|r| r.session_id.clone())
                    .collect();
                sys.response = Some(ManageResponse {
                    ok: true,
                    state: None,
                    revoked_session_ids: revoked_ids,
                    created_window_id: None,
                    error: None,
                });
                return sys;
            }
            ManageRequest::ClearLockedScreenCache { vault_id } => {
                match vault_id.as_deref() {
                    None => self.locked_cache.clear_all(),
                    Some(vid) => self.locked_cache.clear_vault(vid),
                }
                effects.response = Some(ManageResponse {
                    ok: true,
                    state: None,
                    revoked_session_ids: Vec::new(),
                    created_window_id: None,
                    error: None,
                });
            }
            ManageRequest::AcknowledgeAlert { alert_id } => {
                let ok = self.sessions.acknowledge_alert(&alert_id);
                effects.response = Some(ManageResponse {
                    ok,
                    state: None,
                    revoked_session_ids: Vec::new(),
                    created_window_id: None,
                    error: if ok {
                        None
                    } else {
                        Some(BrokerError::new(
                            BrokerErrorCode::SessionNotFound,
                            "alert not found",
                        ))
                    },
                });
            }
            ManageRequest::BeginUpdateDrain => {
                self.sessions.begin_update_drain();
                effects.response = Some(ManageResponse {
                    ok: true,
                    state: Some(self.state_snapshot(now_ms)),
                    revoked_session_ids: Vec::new(),
                    created_window_id: None,
                    error: None,
                });
            }
        }
        effects
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_broker_protocol::{EnvironmentClass, HomeScope, RequestMode};
    use lpm_env_companion::brokered::{
        PgConnectionMode, PgCredentialMode, PgProvider, PgUpstreamAuth, PgUpstreamTrust,
        PgUrlSyntax, PostgresqlBinding,
    };
    use std::collections::{BTreeMap, BTreeSet};

    fn sample_home() -> HomeScope {
        HomeScope {
            home_digest: "a".repeat(64),
            credential_scope: None,
        }
    }

    fn sample_pg() -> ResolvedPgBinding {
        ResolvedPgBinding {
            binding_id: "pg-1".to_owned(),
            env_key: "DATABASE_URL".to_owned(),
            binding: PostgresqlBinding {
                host: "db.example.com".to_owned(),
                port: 5432,
                unix_socket_path: None,
                database: "app".to_owned(),
                user: "app".to_owned(),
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
            upstream_password: Zeroizing::new(b"secret-pw".to_vec()),
            max_connections: Some(8),
            lifetime_secs: None,
            initial_scram_plus_pin: false,
        }
    }

    #[test]
    fn sleep_clears_windows_and_locked_cache_but_keeps_live_level3_sessions_running() {
        let mut core = BrokerCore::new();
        let now_ms = 1_800_000_000_000u64;
        let vault_id = "0123456789abcdef0123456789abcdef".to_owned();

        let pre = core.handle_manage(
            ManageRequest::PreApproveWindow {
                home: sample_home(),
                vault_id: vault_id.clone(),
                desktop_session_id: "501-aqua".to_owned(),
                environment_class: EnvironmentClass::Development,
                app_label: "Terminal".to_owned(),
                agent_qualifier: None,
                generation: 2,
                duration_secs: Some(600),
            },
            now_ms,
        );
        let wid = pre.response.unwrap().created_window_id.unwrap();

        // Pre-approval with generation 2 satisfies request_window(gen 2).
        let (dec, _) = core.request_window(
            WindowKey {
                home: sample_home(),
                vault_id: vault_id.clone(),
                desktop_session_id: "501-aqua".to_owned(),
                environment_class: EnvironmentClass::Development,
                app_label: "Terminal".to_owned(),
                agent_qualifier: None,
            },
            "w1".to_owned(),
            2,
            now_ms + 100,
        );
        assert!(matches!(dec, WindowAccessDecision::Approved { .. }));

        // Open a Level-3 session bound to the verified window.
        let req = OpenSessionRequest {
            home: sample_home(),
            vault_id,
            environment: "development".to_owned(),
            project_root: None,
            command_label: None,
            binding_ids: None,
            requested_lifetime_secs: Some(7200),
            resume_ports: BTreeMap::new(),
            resume_session_id: None,
            resume_had_https: false,
            mode: RequestMode::Normal,
        };
        let meta = SessionOpenMetadata {
            app_label: "Terminal".to_owned(),
            agent_qualifier: None,
            window_id: Some(wid),
            approval_mode: SessionApprovalMode::RequireWindow,
            bindings_generation: 2,
            sensitive_environments: BTreeSet::new(),
            preload_enabled: true,
        };
        let opened = core
            .open_session(&req, &meta, &[sample_pg()], &[], None, now_ms + 200)
            .expect("open session with verified window");

        // System sleep clears windows & locked cache, but MUST NOT revoke the live session!
        let sleep = core.handle_system_event(SystemLifecycleEvent::SystemWillSleep, now_ms + 300);
        assert!(sleep.relay_revokes.is_empty());
        let after = core.state_snapshot(now_ms + 3_600_000); // 1 hour later (past 30 min)
        assert!(after.windows.is_empty());
        assert_eq!(after.sessions.len(), 1);
        assert_eq!(after.sessions[0].session_id, opened.opened.session_id);
    }

    #[test]
    fn open_session_and_locked_cache_enforce_live_window_verification() {
        let mut core = BrokerCore::new();
        let now_ms = 1_800_000_000_000u64;
        let vault_id = "0123456789abcdef0123456789abcdef".to_owned();

        // Bogus window_id fails closed for both locked_cache_put and open_session.
        assert!(!core.locked_cache_put(
            &sample_home(),
            vault_id.clone(),
            EnvironmentClass::Production,
            "values".to_owned(),
            Some("win_nonexistent".to_owned()),
            Zeroizing::new(b"secret".to_vec()),
            now_ms,
        ));

        let req = OpenSessionRequest {
            home: sample_home(),
            vault_id,
            environment: "production".to_owned(),
            project_root: None,
            command_label: None,
            binding_ids: None,
            requested_lifetime_secs: Some(3600),
            resume_ports: BTreeMap::new(),
            resume_session_id: None,
            resume_had_https: false,
            mode: RequestMode::Normal,
        };
        let bad_meta = SessionOpenMetadata {
            app_label: "Terminal".to_owned(),
            agent_qualifier: None,
            window_id: Some("win_nonexistent".to_owned()),
            approval_mode: SessionApprovalMode::RequireWindow,
            bindings_generation: 1,
            sensitive_environments: BTreeSet::new(),
            preload_enabled: true,
        };
        let err = core
            .open_session(&req, &bad_meta, &[sample_pg()], &[], None, now_ms)
            .expect_err("forged window_id must be rejected");
        assert_eq!(err.code, BrokerErrorCode::ScopeDenied);
    }
}
