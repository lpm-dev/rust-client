//! Pure-Rust sans-IO policy, session, approval-window, locked-screen cache,
//! port-block, and ephemeral two-level P-256 session CA engine for LPM Vault
//! Agent (`LPMAgentCore`).
//!
//! Contains zero C objects, zero Keychain syscalls, and zero network/socket
//! I/O so every state transition is deterministic, clock-injected, and
//! byte-for-byte reproducible across machines.

pub mod ca;
pub mod locked_cache;
pub mod ports;
pub mod sessions;
pub mod standin;
pub mod windows;

use lpm_broker_protocol::{
    AgentStateSnapshot, BrokerError, BrokerErrorCode, ManageRequest, ManageResponse,
    RelayGrantRequest, RelayRevokeRequest, SystemLifecycleEvent,
};

use crate::locked_cache::LockedScreenCache;
use crate::sessions::{OperationReplayCache, SessionManager};
use crate::windows::{WindowKey, WindowManager};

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

    /// Reaps expired windows, locked-screen cache entries, replay cache
    /// entries, and Level-3 sessions at `now_ms`.
    ///
    /// Returns any Relay revoke requests for expired sessions.
    pub fn tick(&mut self, now_ms: u64) -> Vec<RelayRevokeRequest> {
        let expired_windows = self.windows.reap_expired(now_ms);
        for wid in &expired_windows {
            self.locked_cache.clear_window(wid);
        }
        self.locked_cache.reap_expired(now_ms);
        self.replay_cache.reap_expired(now_ms);
        self.sessions.reap_expired(now_ms)
    }

    /// Handles a macOS desktop / power lifecycle event (`ScreenLocked`,
    /// `ScreenUnlocked`, `SystemWillSleep`, `FastUserSwitchedOut`,
    /// `SessionLoggingOut`).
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
                effects.dismissed_prompt_ids = self.windows.end_all();
                self.locked_cache.clear_all();
                effects.relay_revokes = self.sessions.revoke_all_sessions(now_ms);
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
        let windows = self.windows.list_active(now_ms);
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
                        let active = self.windows.list_active(now_ms);
                        for w in active {
                            if w.vault_id == vid {
                                self.windows.end_window(&w.window_id);
                                self.locked_cache.clear_window(&w.window_id);
                            }
                        }
                        effects.relay_revokes =
                            self.sessions.revoke_sessions_for_vault(Some(vid), now_ms);
                    }
                    None => {
                        effects.dismissed_prompt_ids = self.windows.end_all();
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
                let (_, revoke) = self.sessions.close_session(&session_id, true, now_ms);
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
                duration_secs: _,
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
                let key = WindowKey {
                    home,
                    vault_id,
                    desktop_session_id: desktop_session_id.to_string(),
                    environment_class,
                    app_label,
                    agent_qualifier,
                };
                let (summary, resolved) = self.windows.pre_approve(key, 0, now_ms);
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
            ManageRequest::InvalidateVault {
                vault_id,
                new_generation,
            } => {
                let active = self.windows.list_active(now_ms);
                for w in active {
                    if w.vault_id == vault_id {
                        self.windows.end_window(&w.window_id);
                        self.locked_cache.clear_window(&w.window_id);
                    }
                }
                // Also clear any approval-off cached entries for this vault across all homes.
                let _ = new_generation;
                self.locked_cache.clear_all();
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
                match vault_id {
                    None => self.locked_cache.clear_all(),
                    Some(_vid) => {
                        // Conservative wipe across all homes for that vault.
                        self.locked_cache.clear_all();
                    }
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
    use lpm_broker_protocol::{EnvironmentClass, HomeScope};

    #[test]
    fn sleep_and_logout_clear_windows_locked_cache_and_sessions_together() {
        let mut core = BrokerCore::new();
        let now_ms = 1_800_000_000_000u64;
        let pre = core.handle_manage(
            ManageRequest::PreApproveWindow {
                home: HomeScope {
                    home_digest: "a".repeat(64),
                    credential_scope: None,
                },
                vault_id: "0123456789abcdef0123456789abcdef".to_owned(),
                desktop_session_id: 42,
                environment_class: EnvironmentClass::Development,
                app_label: "Terminal".to_owned(),
                agent_qualifier: None,
                duration_secs: None,
            },
            now_ms,
        );
        assert!(pre.response.unwrap().created_window_id.is_some());

        let snap = core.state_snapshot(now_ms + 1_000);
        assert_eq!(snap.windows.len(), 1);

        let sleep = core.handle_system_event(SystemLifecycleEvent::SystemWillSleep, now_ms + 2_000);
        assert!(sleep.relay_revokes.is_empty());
        let after = core.state_snapshot(now_ms + 3_000);
        assert!(after.windows.is_empty());
        assert_eq!(after.locked_cache_bytes, 0);
    }
}
