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

use std::collections::BTreeSet;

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
use crate::windows::{
    ResolvedPrompt, WindowAccessDecision, WindowKey, WindowManager, WindowRemoval,
};

/// Side effects produced by a [`BrokerCore::handle_manage`] or lifecycle call
/// that the Swift Agent host must execute on XPC / UI / Relay.
#[derive(Debug, Default, Clone)]
pub struct ManageEffects {
    pub response: Option<ManageResponse>,
    pub relay_revokes: Vec<RelayRevokeRequest>,
    pub dismissed_prompt_ids: Vec<String>,
    pub woke_waiter_ids: Vec<String>,
}

/// Side effects drained by [`BrokerCore::tick`].
#[derive(Debug, Default, Clone)]
pub struct TickResult {
    pub relay_revokes: Vec<RelayRevokeRequest>,
    pub dismissed_prompt_ids: Vec<String>,
}

/// Full caller scope verified against an active approval window on locked-screen
/// cache reads and writes.
#[derive(Debug, Clone)]
pub struct LockedCacheCallerScope<'a> {
    pub home: &'a HomeScope,
    pub vault_id: &'a str,
    pub desktop_session_id: &'a str,
    pub environment_class: EnvironmentClass,
    pub app_label: &'a str,
    pub agent_qualifier: Option<&'a str>,
    pub generation: u64,
}

impl LockedCacheCallerScope<'_> {
    fn to_window_key(&self) -> WindowKey {
        WindowKey {
            home: self.home.clone(),
            vault_id: self.vault_id.to_owned(),
            desktop_session_id: self.desktop_session_id.to_owned(),
            environment_class: self.environment_class,
            app_label: self.app_label.to_owned(),
            agent_qualifier: self.agent_qualifier.map(str::to_owned),
            worktree_scope: None,
            allowed_binding_ids: None,
        }
    }
}

/// Unified sans-IO state machine for LPM Vault Agent.
#[derive(Default)]
pub struct BrokerCore {
    pub windows: WindowManager,
    pub locked_cache: LockedScreenCache,
    pub sessions: SessionManager,
    pub replay_cache: OperationReplayCache,
    pending_dismissed_prompts: BTreeSet<String>,
}

impl BrokerCore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Recovers safely after a poisoned mutex by:
    /// - ending all approval windows and queueing their dismissed prompts
    /// - clearing the locked-screen secret cache
    /// - revoking and tombstoning all live sessions, queuing their Relay
    ///   revokes for the next `tick`, and placing their ports into a 60 s hold
    /// - preserving `pending_relay_revokes`, `pending_dismissed_prompts`,
    ///   `update_draining`, held bindings, alerts, and tombstones.
    pub fn reset_volatile_state_after_panic(&mut self) {
        let removal = self.windows.end_all();
        for pid in removal.dismissed_prompt_ids {
            self.pending_dismissed_prompts.insert(pid);
        }
        self.locked_cache.clear_all();
        self.sessions.recover_after_panic();
    }

    fn clear_ended_windows(&mut self, removal: &WindowRemoval) {
        for wid in &removal.ended_window_ids {
            self.locked_cache.clear_window(wid);
        }
    }

    fn apply_window_removal(&mut self, removal: &WindowRemoval) {
        self.clear_ended_windows(removal);
        for pid in &removal.dismissed_prompt_ids {
            self.pending_dismissed_prompts.insert(pid.clone());
        }
    }

    /// Reaps expired windows, locked-screen cache entries, replay cache
    /// entries, and Level-3 sessions at `now_ms`.
    ///
    /// Drains ALL pending Relay revoke requests and dismissed prompt IDs
    /// (including any accumulated during earlier status/renew/open/approval calls).
    pub fn tick(&mut self, now_ms: u64) -> TickResult {
        let removal = self.windows.reap_expired(now_ms);
        self.apply_window_removal(&removal);
        self.locked_cache.reap_expired(now_ms);
        self.replay_cache.reap_expired(now_ms);
        let relay_revokes = self.sessions.drain_pending_relay_revokes(now_ms);
        let dismissed_prompt_ids = std::mem::take(&mut self.pending_dismissed_prompts)
            .into_iter()
            .collect();
        TickResult {
            relay_revokes,
            dismissed_prompt_ids,
        }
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
        self.sessions.observe_now_ms(now_ms);
        let locked = self.locked_cache.is_screen_locked();
        let (decision, removal) =
            self.windows
                .request_access(key, waiter_id, current_generation, locked, now_ms);
        for wid in &removal.ended_window_ids {
            self.locked_cache.clear_window(wid);
        }
        (decision, removal.dismissed_prompt_ids)
    }

    /// Resolves `prompt_id` as approved after reaping expired prompts,
    /// synchronizing any replaced window with `locked_cache` and accumulating
    /// dismissed prompt IDs.
    pub fn resolve_prompt_approved(
        &mut self,
        prompt_id: &str,
        now_ms: u64,
    ) -> Option<ResolvedPrompt> {
        self.sessions.observe_now_ms(now_ms);
        let (resolved, removal) = self.windows.resolve_prompt_approved(prompt_id, now_ms);
        self.apply_window_removal(&removal);
        let (prompt, replaced) = resolved?;
        if let Some(old_wid) = replaced {
            self.locked_cache.clear_window(&old_wid);
        }
        Some(prompt)
    }

    /// Stores a locked-screen cache entry with explicit fail-closed
    /// `approval_mode` verification.
    #[allow(clippy::too_many_arguments)]
    pub fn locked_cache_put(
        &mut self,
        scope: &LockedCacheCallerScope<'_>,
        account: String,
        window_id: Option<String>,
        approval_mode: SessionApprovalMode,
        payload: &[u8],
        now_ms: u64,
    ) -> bool {
        self.sessions.observe_now_ms(now_ms);
        let mode = match (window_id, approval_mode) {
            (Some(wid), _) => {
                let expected_key = scope.to_window_key();
                let (expiry, removal) = self.windows.verify_window_for_scope(
                    &wid,
                    &expected_key,
                    scope.generation,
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
            (None, SessionApprovalMode::RequireWindow) => return false,
            (None, SessionApprovalMode::ApprovalOff) => CacheApprovalMode::ApprovalOff,
        };
        self.locked_cache.put(
            LockedCacheKey {
                home_digest: scope.home.home_digest.clone(),
                vault_id: scope.vault_id.to_owned(),
                environment_class: scope.environment_class,
                account,
            },
            payload,
            mode,
            now_ms,
        )
    }

    /// Reads a locked-screen cache entry ONLY while the screen is locked and,
    /// when `window_id` is `Some`, ONLY while that window is still live and
    /// matches the caller's full scope (`home`, `vault_id`, `desktop_session_id`,
    /// `environment_class`, `app_label`, `agent_qualifier`, `generation`).
    pub fn locked_cache_get(
        &mut self,
        scope: &LockedCacheCallerScope<'_>,
        account: &str,
        window_id: Option<&str>,
        now_ms: u64,
    ) -> Option<Zeroizing<Vec<u8>>> {
        self.sessions.observe_now_ms(now_ms);
        let removal = self.windows.reap_expired(now_ms);
        self.apply_window_removal(&removal);
        if !self.locked_cache.is_screen_locked() {
            return None;
        }
        if let Some(wid) = window_id {
            let expected_key = scope.to_window_key();
            let (expiry, rem2) =
                self.windows
                    .verify_window_for_scope(wid, &expected_key, scope.generation, now_ms);
            self.apply_window_removal(&rem2);
            expiry?;
        }
        self.locked_cache.get(
            &LockedCacheKey {
                home_digest: scope.home.home_digest.clone(),
                vault_id: scope.vault_id.to_owned(),
                environment_class: scope.environment_class,
                account: account.to_owned(),
            },
            window_id,
            now_ms,
        )
    }

    /// Opens a Level-3 session after enforcing approval-window liveness, full
    /// caller scope parity (`desktop_session_id`, `app_label`, `agent_qualifier`,
    /// `environment_class`), and `bindings_generation` equality against
    /// `self.windows` when `metadata.approval_mode` is `RequireWindow` (or
    /// whenever `metadata.window_id` is supplied).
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
                let expected_key = WindowKey {
                    home: request.home.clone(),
                    vault_id: request.vault_id.clone(),
                    desktop_session_id: metadata.desktop_session_id.clone(),
                    environment_class: env_class,
                    app_label: metadata.app_label.clone(),
                    agent_qualifier: metadata.agent_qualifier.clone(),
                    worktree_scope: None,
                    allowed_binding_ids: None,
                };
                let (scope_check, removal) = self.windows.verify_window_for_session_scope(
                    wid,
                    &expected_key,
                    metadata.bindings_generation,
                    request.project_root.as_deref(),
                    request.binding_ids.as_deref(),
                    now_ms,
                );
                self.apply_window_removal(&removal);
                if let Err(reason) = scope_check {
                    return Err(BrokerError::new(BrokerErrorCode::ScopeDenied, reason));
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
    /// Sleep, Fast User Switching, and Logout clear approval windows and
    /// locked-screen secret copies, while keeping live Level-3 sessions and
    /// non-secret mutating operation replay markers intact.
    pub fn handle_system_event(
        &mut self,
        event: SystemLifecycleEvent,
        now_ms: u64,
    ) -> ManageEffects {
        self.sessions.observe_now_ms(now_ms);
        let mut effects = ManageEffects::default();
        match event {
            SystemLifecycleEvent::ScreenLocked => {
                self.locked_cache.on_screen_lock(now_ms);
            }
            SystemLifecycleEvent::ScreenUnlocked => {
                self.locked_cache.on_screen_unlock();
            }
            SystemLifecycleEvent::SystemWillSleep => {
                let removal = self.windows.end_all();
                effects.dismissed_prompt_ids = removal.dismissed_prompt_ids;
                self.locked_cache.clear_all();
                self.sessions.on_system_sleep(now_ms);
            }
            SystemLifecycleEvent::SystemDidWake => {
                self.sessions.on_system_wake(now_ms);
            }
            SystemLifecycleEvent::FastUserSwitchedOut | SystemLifecycleEvent::SessionLoggingOut => {
                let removal = self.windows.end_all();
                effects.dismissed_prompt_ids = removal.dismissed_prompt_ids;
                self.locked_cache.clear_all();
            }
        }
        effects
    }

    /// Stores a window-copy payload only after verifying `window_id` is live
    /// and matches `scope` (`home`, `vault_id`, `desktop_session_id`,
    /// `environment_class`, `app_label`, `agent_qualifier`, `generation`).
    pub fn window_copy_put(
        &mut self,
        scope: &LockedCacheCallerScope<'_>,
        window_id: &str,
        account: &str,
        mdat_fingerprint: String,
        payload: &[u8],
        now_ms: u64,
    ) -> bool {
        self.sessions.observe_now_ms(now_ms);
        let expected_key = scope.to_window_key();
        let (expiry, removal) = self.windows.verify_window_for_scope(
            window_id,
            &expected_key,
            scope.generation,
            now_ms,
        );
        self.apply_window_removal(&removal);
        if expiry.is_none() {
            return false;
        }
        let (stored, rem2) =
            self.windows
                .put_window_copy(window_id, account, mdat_fingerprint, payload, now_ms);
        self.apply_window_removal(&rem2);
        stored
    }

    /// Reads a window-copy payload only after verifying `window_id` is live,
    /// matches `scope`, and matches `current_mdat_fingerprint`.
    pub fn window_copy_get(
        &mut self,
        scope: &LockedCacheCallerScope<'_>,
        window_id: &str,
        account: &str,
        current_mdat_fingerprint: &str,
        now_ms: u64,
    ) -> Option<Zeroizing<Vec<u8>>> {
        self.sessions.observe_now_ms(now_ms);
        let expected_key = scope.to_window_key();
        let (expiry, removal) = self.windows.verify_window_for_scope(
            window_id,
            &expected_key,
            scope.generation,
            now_ms,
        );
        self.apply_window_removal(&removal);
        expiry?;
        let (found, rem2) =
            self.windows
                .get_window_copy(window_id, account, current_mdat_fingerprint, now_ms);
        self.apply_window_removal(&rem2);
        found
    }

    /// Handles a Relay crash/restart notification by reaping expired state
    /// (preserving pending dismissed prompts for `tick`) and re-synthesizing
    /// exact grants for all still-live sessions.
    pub fn handle_relay_restarted(&mut self, now_ms: u64) -> Vec<RelayGrantRequest> {
        let removal = self.windows.reap_expired(now_ms);
        self.apply_window_removal(&removal);
        self.locked_cache.reap_expired(now_ms);
        self.replay_cache.reap_expired(now_ms);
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
        self.sessions.observe_now_ms(now_ms);
        let mut effects = ManageEffects::default();
        match request {
            ManageRequest::ListState => {
                let ticked = self.tick(now_ms);
                effects.relay_revokes = ticked.relay_revokes;
                effects.dismissed_prompt_ids = ticked.dismissed_prompt_ids;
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
                        self.clear_ended_windows(&removal);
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
                    worktree_scope: None,
                    allowed_binding_ids: None,
                };
                let (summary, resolved, removal) =
                    self.windows
                        .pre_approve(key, generation, duration_secs, now_ms);
                self.clear_ended_windows(&removal);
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
                self.clear_ended_windows(&removal);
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
                worktree_scope: None,
                allowed_binding_ids: None,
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
            resume_pg_tokens: BTreeMap::new(),
            resume_session_id: None,
            resume_had_https: false,
            mode: RequestMode::Normal,
        };
        let meta = SessionOpenMetadata {
            desktop_session_id: "501-aqua".to_owned(),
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
    fn open_session_and_locked_cache_enforce_full_scope_and_explicit_approval_mode() {
        let mut core = BrokerCore::new();
        let now_ms = 1_800_000_000_000u64;
        let vault_id = "0123456789abcdef0123456789abcdef".to_owned();
        let home = sample_home();

        let scope = LockedCacheCallerScope {
            home: &home,
            vault_id: &vault_id,
            desktop_session_id: "501-aqua",
            environment_class: EnvironmentClass::Production,
            app_label: "Terminal",
            agent_qualifier: None,
            generation: 1,
        };

        // Missing window_id under RequireWindow fails closed (never treated as ApprovalOff).
        assert!(!core.locked_cache_put(
            &scope,
            "values".to_owned(),
            None,
            SessionApprovalMode::RequireWindow,
            b"secret",
            now_ms,
        ));

        // Bogus window_id fails closed for both locked_cache_put and open_session.
        assert!(!core.locked_cache_put(
            &scope,
            "values".to_owned(),
            Some("win_nonexistent".to_owned()),
            SessionApprovalMode::RequireWindow,
            b"secret",
            now_ms,
        ));

        // Pre-approve for Terminal / 501-aqua / gen 1, then confirm Cursor or gen 2 is rejected.
        let pre = core.handle_manage(
            ManageRequest::PreApproveWindow {
                home: sample_home(),
                vault_id: vault_id.clone(),
                desktop_session_id: "501-aqua".to_owned(),
                environment_class: EnvironmentClass::Production,
                app_label: "Terminal".to_owned(),
                agent_qualifier: None,
                generation: 1,
                duration_secs: Some(600),
            },
            now_ms,
        );
        let wid = pre.response.unwrap().created_window_id.unwrap();

        let req = OpenSessionRequest {
            home: sample_home(),
            vault_id,
            environment: "production".to_owned(),
            project_root: None,
            command_label: None,
            binding_ids: None,
            requested_lifetime_secs: Some(3600),
            resume_ports: BTreeMap::new(),
            resume_pg_tokens: BTreeMap::new(),
            resume_session_id: None,
            resume_had_https: false,
            mode: RequestMode::Normal,
        };
        let wrong_app_meta = SessionOpenMetadata {
            desktop_session_id: "501-aqua".to_owned(),
            app_label: "Cursor".to_owned(),
            agent_qualifier: None,
            window_id: Some(wid.clone()),
            approval_mode: SessionApprovalMode::RequireWindow,
            bindings_generation: 1,
            sensitive_environments: BTreeSet::new(),
            preload_enabled: true,
        };
        let err = core
            .open_session(&req, &wrong_app_meta, &[sample_pg()], &[], None, now_ms)
            .expect_err("window approved for Terminal must not open session for Cursor");
        assert_eq!(err.code, BrokerErrorCode::ScopeDenied);

        let wrong_gen_meta = SessionOpenMetadata {
            desktop_session_id: "501-aqua".to_owned(),
            app_label: "Terminal".to_owned(),
            agent_qualifier: None,
            window_id: Some(wid),
            approval_mode: SessionApprovalMode::RequireWindow,
            bindings_generation: 2,
            sensitive_environments: BTreeSet::new(),
            preload_enabled: true,
        };
        let err = core
            .open_session(&req, &wrong_gen_meta, &[sample_pg()], &[], None, now_ms)
            .expect_err("window approved for gen 1 must not open session for gen 2");
        assert_eq!(err.code, BrokerErrorCode::ScopeDenied);
    }

    #[test]
    fn window_copy_put_and_get_reject_mismatched_scope_and_generation_at_core_boundary() {
        let mut core = BrokerCore::new();
        let now_ms = 1_800_000_000_000u64;
        let vault_id = "0123456789abcdef0123456789abcdef".to_owned();
        let home = sample_home();

        let pre = core.handle_manage(
            ManageRequest::PreApproveWindow {
                home: home.clone(),
                vault_id: vault_id.clone(),
                desktop_session_id: "501-aqua".to_owned(),
                environment_class: EnvironmentClass::Production,
                app_label: "Terminal".to_owned(),
                agent_qualifier: None,
                generation: 3,
                duration_secs: Some(600),
            },
            now_ms,
        );
        let wid = pre.response.unwrap().created_window_id.unwrap();

        let valid_scope = LockedCacheCallerScope {
            home: &home,
            vault_id: &vault_id,
            desktop_session_id: "501-aqua",
            environment_class: EnvironmentClass::Production,
            app_label: "Terminal",
            agent_qualifier: None,
            generation: 3,
        };
        let wrong_app_scope = LockedCacheCallerScope {
            app_label: "Cursor",
            ..valid_scope
        };
        let wrong_gen_scope = LockedCacheCallerScope {
            generation: 4,
            ..valid_scope
        };

        // Put with wrong app or generation must fail closed.
        assert!(!core.window_copy_put(
            &wrong_app_scope,
            &wid,
            "values",
            "mdat-1".to_owned(),
            b"secret-blob",
            now_ms,
        ));
        assert!(!core.window_copy_put(
            &wrong_gen_scope,
            &wid,
            "values",
            "mdat-1".to_owned(),
            b"secret-blob",
            now_ms,
        ));

        // Put with matching scope succeeds; get with wrong app or generation fails closed.
        assert!(core.window_copy_put(
            &valid_scope,
            &wid,
            "values",
            "mdat-1".to_owned(),
            b"secret-blob",
            now_ms,
        ));
        assert!(
            core.window_copy_get(&wrong_app_scope, &wid, "values", "mdat-1", now_ms)
                .is_none()
        );
        assert!(
            core.window_copy_get(&wrong_gen_scope, &wid, "values", "mdat-1", now_ms)
                .is_none()
        );
        assert_eq!(
            core.window_copy_get(&valid_scope, &wid, "values", "mdat-1", now_ms)
                .as_deref()
                .map(Vec::as_slice),
            Some(b"secret-blob".as_slice())
        );
    }

    #[test]
    fn resumed_predecessor_session_id_cannot_be_replayed_and_recovers_on_abort_failed_open() {
        let mut core = BrokerCore::new();
        let now_ms = 1_800_000_000_000u64;
        let vault_id = "0123456789abcdef0123456789abcdef".to_owned();
        let meta = SessionOpenMetadata {
            desktop_session_id: "501-aqua".to_owned(),
            app_label: "Terminal".to_owned(),
            agent_qualifier: None,
            window_id: None,
            approval_mode: SessionApprovalMode::ApprovalOff,
            bindings_generation: 1,
            sensitive_environments: BTreeSet::new(),
            preload_enabled: true,
        };
        let initial_req = OpenSessionRequest {
            home: sample_home(),
            vault_id,
            environment: "development".to_owned(),
            project_root: None,
            command_label: Some("lpm dev".to_owned()),
            binding_ids: None,
            requested_lifetime_secs: Some(3600),
            resume_ports: BTreeMap::new(),
            resume_pg_tokens: BTreeMap::new(),
            resume_session_id: None,
            resume_had_https: false,
            mode: RequestMode::Normal,
        };
        let initial = core
            .open_session(&initial_req, &meta, &[sample_pg()], &[], None, now_ms)
            .expect("initial open");
        let prev_id = initial.opened.session_id.clone();
        let prev_port = initial.relay_grant.pg_bindings[0].local_port;
        let prev_token = initial.relay_grant.pg_bindings[0].session_token.clone();
        let exported = core.sessions.export_persistent_state();

        // Simulate Agent restart: new core with imported persistent state (including deadline).
        let mut restarted = BrokerCore::new();
        restarted.sessions.import_persistent_state(exported);

        let mut resume_ports = BTreeMap::new();
        resume_ports.insert("pg-1".to_owned(), prev_port);
        let mut resume_pg_tokens = BTreeMap::new();
        resume_pg_tokens.insert("pg-1".to_owned(), prev_token.clone());
        let resume_req = OpenSessionRequest {
            resume_ports,
            resume_pg_tokens,
            resume_session_id: Some(prev_id),
            ..initial_req
        };

        // First resume attempt fails during Relay grant and aborts: predecessor must be restored.
        let failed_resume = restarted
            .open_session(
                &resume_req,
                &meta,
                &[sample_pg()],
                &[],
                None,
                now_ms + 1_000,
            )
            .expect("first resume attempt");
        assert!(
            restarted
                .sessions
                .abort_failed_open(&failed_resume.opened.session_id)
        );

        // Retrying resume with the same predecessor succeeds, preserves the
        // PG session token, and keeps the original hard cap.
        let committed_resume = restarted
            .open_session(
                &resume_req,
                &meta,
                &[sample_pg()],
                &[],
                None,
                now_ms + 2_000,
            )
            .expect("retry resume after abort_failed_open must succeed");
        assert_eq!(
            committed_resume.relay_grant.pg_bindings[0].local_port,
            prev_port
        );
        assert_eq!(
            committed_resume.relay_grant.pg_bindings[0]
                .session_token
                .as_str(),
            prev_token.as_str()
        );
        assert!(committed_resume.relay_grant.lifetime_secs <= initial.relay_grant.lifetime_secs);

        // Replaying the committed predecessor ID a second time MUST fail with SessionEnded.
        let replay_err = restarted
            .open_session(
                &resume_req,
                &meta,
                &[sample_pg()],
                &[],
                None,
                now_ms + 3_000,
            )
            .expect_err("replaying retired predecessor session_id must fail");
        assert_eq!(replay_err.code, BrokerErrorCode::SessionEnded);
    }

    #[test]
    fn handle_relay_restarted_preserves_pending_dismissed_prompts() {
        let mut core = BrokerCore::new();
        let now_ms = 1_800_000_000_000u64;
        let key = WindowKey {
            home: sample_home(),
            vault_id: "0123456789abcdef0123456789abcdef".to_owned(),
            desktop_session_id: "501-aqua".to_owned(),
            environment_class: EnvironmentClass::Production,
            app_label: "Terminal".to_owned(),
            agent_qualifier: None,
            worktree_scope: None,
            allowed_binding_ids: None,
        };
        let (decision, _) = core.request_window(key, "w1".to_owned(), 1, now_ms);
        let prompt_id = match decision {
            WindowAccessDecision::NeedsPrompt { prompt_id, .. } => prompt_id,
            other => panic!("expected NeedsPrompt, got {other:?}"),
        };

        // Relay restart happens after the 120 s prompt timeout expires.
        let _regrants = core.handle_relay_restarted(now_ms + 180_000);

        // The next tick MUST still report the expired prompt's dismissed ID.
        let ticked = core.tick(now_ms + 181_000);
        assert!(
            ticked.dismissed_prompt_ids.contains(&prompt_id),
            "handle_relay_restarted must not drop pending dismissed prompt IDs"
        );
    }

    #[test]
    fn recover_after_panic_reclaims_orphaned_ports_not_yet_inserted_into_sessions() {
        let mut core = BrokerCore::new();
        let now_ms = 1_800_000_000_000u64;
        core.tick(now_ms);

        // Simulate a panic in `open_session` after port allocation but before `sessions.insert`.
        let orphan_sid = lpm_broker_protocol::SessionId::new("s_orphan_panic_0001").unwrap();
        core.sessions
            .allocate_test_orphan_ports(&orphan_sid, 2, true, now_ms);
        assert_eq!(core.sessions.ports().active_count(), 3);

        core.reset_volatile_state_after_panic();
        assert_eq!(core.sessions.ports().active_count(), 0);
        assert_eq!(core.sessions.ports().held_count(), 3);

        // After the 60 s port hold expires at the observed simulated clock, all 3 ports are free.
        core.tick(now_ms + 61_000);
        assert_eq!(core.sessions.ports().held_count(), 0);
    }

    #[test]
    fn sleep_survives_when_list_state_or_screen_unlocked_runs_first_after_wake() {
        let mut core = BrokerCore::new();
        let now_ms = 1_800_000_000_000u64;
        let meta = SessionOpenMetadata {
            desktop_session_id: "501-aqua".to_owned(),
            app_label: "Terminal".to_owned(),
            agent_qualifier: None,
            window_id: None,
            approval_mode: SessionApprovalMode::ApprovalOff,
            bindings_generation: 1,
            sensitive_environments: BTreeSet::new(),
            preload_enabled: true,
        };
        let req = OpenSessionRequest {
            home: sample_home(),
            vault_id: "0123456789abcdef0123456789abcdef".to_owned(),
            environment: "development".to_owned(),
            project_root: None,
            command_label: Some("lpm dev".to_owned()),
            binding_ids: None,
            requested_lifetime_secs: Some(3_600),
            resume_ports: BTreeMap::new(),
            resume_pg_tokens: BTreeMap::new(),
            resume_session_id: None,
            resume_had_https: false,
            mode: RequestMode::Normal,
        };
        let opened = core
            .open_session(&req, &meta, &[sample_pg()], &[], None, now_ms)
            .expect("open session");
        let sid = opened.opened.session_id;

        // SystemWillSleep + pre-sleep tick 1 s later, then 20 min of actual sleep.
        core.handle_system_event(SystemLifecycleEvent::SystemWillSleep, now_ms + 10_000);
        assert!(core.tick(now_ms + 11_000).relay_revokes.is_empty());

        // On wake, ScreenUnlocked followed by ManageRequest::ListState arrive BEFORE SystemDidWake.
        let wake_ms = now_ms + 11_000 + 20 * 60 * 1_000;
        let unlock_eff = core.handle_system_event(SystemLifecycleEvent::ScreenUnlocked, wake_ms);
        assert!(unlock_eff.relay_revokes.is_empty());

        let list_eff = core.handle_manage(ManageRequest::ListState, wake_ms + 50);
        assert!(
            list_eff.relay_revokes.is_empty(),
            "ListState arriving first after wake must not reap sleeping sessions"
        );
        let state = list_eff
            .response
            .and_then(|r| r.state)
            .expect("ListState snapshot");
        assert_eq!(state.sessions.len(), 1);
        assert_eq!(state.sessions[0].session_id, sid);

        // Renewing right after wake must succeed.
        let renew = core.sessions.renew_session(&sid, wake_ms + 100);
        assert!(renew.ok, "renew after wake must succeed: {renew:?}");
    }

    #[test]
    fn scoped_approval_window_enforces_worktree_and_closure_binding_ceiling() {
        #[cfg(windows)]
        fn wt(suffix: &str) -> String {
            format!("C:\\repo\\worktrees\\{suffix}")
        }
        #[cfg(not(windows))]
        fn wt(suffix: &str) -> String {
            format!("/repo/worktrees/{suffix}")
        }

        let mut core = BrokerCore::new();
        let now_ms = 1_800_000_000_000u64;
        let vault_id = "0123456789abcdef0123456789abcdef".to_owned();
        let pg = sample_pg();
        let pg_id = pg.binding_id.clone();
        let mut allowed = BTreeSet::new();
        allowed.insert(pg_id.clone());

        let wt_a = wt("agent-a");
        let wt_b = wt("agent-b");
        let wt_evil = wt("agent-a-evil");
        let wt_escape = wt("agent-a/../agent-b");
        let wt_nested = wt("agent-a/.claude/worktrees/agent-b");

        let scoped_key = WindowKey {
            home: sample_home(),
            vault_id: vault_id.clone(),
            desktop_session_id: "501-aqua".to_owned(),
            environment_class: EnvironmentClass::Development,
            app_label: "Terminal".to_owned(),
            agent_qualifier: Some("agent-a".to_owned()),
            worktree_scope: Some(wt_a.clone()),
            allowed_binding_ids: Some(allowed),
        };
        let (summary, _, _) = core.windows.pre_approve(scoped_key, 1, Some(600), now_ms);
        let wid = summary.window_id;

        let meta = SessionOpenMetadata {
            desktop_session_id: "501-aqua".to_owned(),
            app_label: "Terminal".to_owned(),
            agent_qualifier: Some("agent-a".to_owned()),
            window_id: Some(wid),
            approval_mode: SessionApprovalMode::RequireWindow,
            bindings_generation: 1,
            sensitive_environments: BTreeSet::new(),
            preload_enabled: true,
        };

        let make_req =
            |project_root: Option<&str>, binding_ids: Option<Vec<&str>>| OpenSessionRequest {
                home: sample_home(),
                vault_id: vault_id.clone(),
                environment: "development".to_owned(),
                project_root: project_root.map(str::to_owned),
                command_label: Some("lpm run dev".to_owned()),
                binding_ids: binding_ids.map(|ids| ids.into_iter().map(str::to_owned).collect()),
                requested_lifetime_secs: Some(600),
                resume_ports: BTreeMap::new(),
                resume_pg_tokens: BTreeMap::new(),
                resume_session_id: None,
                resume_had_https: false,
                mode: RequestMode::Normal,
            };

        // 1) Sibling worktree, prefix-colliding path, and traversal are refused.
        for bad_wt in [&wt_b, &wt_evil, &wt_escape] {
            let wrong_wt = make_req(Some(bad_wt.as_str()), Some(vec![pg_id.as_str()]));
            let err = core
                .open_session(
                    &wrong_wt,
                    &meta,
                    std::slice::from_ref(&pg),
                    &[],
                    None,
                    now_ms + 10,
                )
                .expect_err("out-of-scope worktree path must be refused");
            assert_eq!(err.code, BrokerErrorCode::ScopeDenied);
            assert!(err.message.contains("different worktree"), "{bad_wt}");
        }

        // 2) Wildcard binding_ids (None) is refused when window has a binding ceiling.
        let wildcard = make_req(Some(wt_a.as_str()), None);
        let err = core
            .open_session(
                &wildcard,
                &meta,
                std::slice::from_ref(&pg),
                &[],
                None,
                now_ms + 20,
            )
            .expect_err("wildcard binding_ids must be refused");
        assert_eq!(err.code, BrokerErrorCode::ScopeDenied);
        assert!(err.message.contains("contract closure"));

        // 3) Widened binding subset exceeding closure is refused.
        let widened = make_req(Some(wt_a.as_str()), Some(vec![pg_id.as_str(), "pg-admin"]));
        let err = core
            .open_session(
                &widened,
                &meta,
                std::slice::from_ref(&pg),
                &[],
                None,
                now_ms + 30,
            )
            .expect_err("widened binding subset must be refused");
        assert_eq!(err.code, BrokerErrorCode::ScopeDenied);
        assert!(err.message.contains("contract closure"));

        // 4) Matching normalized worktree root succeeds while nested worktrees fail closed.
        let exact = make_req(Some(wt_a.as_str()), Some(vec![pg_id.as_str()]));
        core.open_session(
            &exact,
            &meta,
            std::slice::from_ref(&pg),
            &[],
            None,
            now_ms + 40,
        )
        .expect("matching worktree and closure subset must succeed");

        let nested_worktree = make_req(Some(wt_nested.as_str()), Some(vec![pg_id.as_str()]));
        let err = core
            .open_session(&nested_worktree, &meta, &[pg], &[], None, now_ms + 50)
            .expect_err("nested worktree must not match parent worktree scope");
        assert_eq!(err.code, BrokerErrorCode::ScopeDenied);

        // 5) Scoped window fails closed on unscoped whole-account level-2 cache paths.
        let home_scope = sample_home();
        let cache_scope = LockedCacheCallerScope {
            home: &home_scope,
            vault_id: &vault_id,
            desktop_session_id: "501-aqua",
            environment_class: EnvironmentClass::Development,
            app_label: "Terminal",
            agent_qualifier: Some("agent-a"),
            generation: 1,
        };
        assert!(
            !core.window_copy_put(
                &cache_scope,
                meta.window_id.as_deref().unwrap(),
                "development",
                "fp1".to_string(),
                b"secret-payload",
                now_ms + 60,
            ),
            "scoped approval window must fail closed for unscoped level-2 window_copy_put"
        );

        // 6) Decline cooldown applies across base identity (cannot be bypassed by changing worktree).
        let other_base_a = WindowKey {
            home: sample_home(),
            vault_id: "vault-cooldown-test".to_owned(),
            desktop_session_id: "501-aqua".to_owned(),
            environment_class: EnvironmentClass::Development,
            app_label: "Terminal".to_owned(),
            agent_qualifier: Some("agent-a".to_owned()),
            worktree_scope: Some("/repo/worktrees/agent-a".to_owned()),
            allowed_binding_ids: None,
        };
        let mut other_base_b = other_base_a.clone();
        other_base_b.worktree_scope = Some("/repo/worktrees/agent-b".to_owned());
        let (decision, _) =
            core.windows
                .request_access(other_base_a, "w1".into(), 1, false, now_ms + 70);
        let prompt_id = match decision {
            WindowAccessDecision::NeedsPrompt { prompt_id, .. } => prompt_id,
            other => panic!("expected NeedsPrompt, got {other:?}"),
        };
        core.windows
            .resolve_prompt_declined(&prompt_id, now_ms + 71)
            .expect("prompt must decline");
        let (retry, _) =
            core.windows
                .request_access(other_base_b, "w2".into(), 1, false, now_ms + 72);
        assert!(
            matches!(retry, WindowAccessDecision::CooldownActive { .. }),
            "varying worktree_scope must not bypass decline cooldown: {retry:?}"
        );
    }
}
