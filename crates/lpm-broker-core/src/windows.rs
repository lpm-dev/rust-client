//! Approval window manager with waiter coalescing, 60-second decline cooldown,
//! pre-approval, generation invalidation, and mdat-fingerprinted window-copy
//! secret cache.

use std::collections::{BTreeMap, BTreeSet};

use lpm_broker_protocol::{ApprovalWindowSummary, EnvironmentClass, HomeScope};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::standin::generate_opaque_id;

/// Idle expiry for an approval window (30 minutes).
pub const WINDOW_IDLE_TIMEOUT_MS: u64 = 30 * 60 * 1_000;
/// Hard wall-clock cap for an approval window (8 hours).
pub const WINDOW_HARD_MAX_MS: u64 = 8 * 60 * 60 * 1_000;
/// Cooldown after a user declines or cancels an approval prompt (60 seconds).
pub const DECLINE_COOLDOWN_MS: u64 = 60 * 1_000;
/// Maximum cached window-copy bytes across all active approval windows (2 MiB).
pub const MAX_WINDOW_COPY_BYTES: usize = 2 * 1024 * 1024;

/// Composite identity of an approval window.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowKey {
    pub home: HomeScope,
    pub vault_id: String,
    pub desktop_session_id: String,
    pub environment_class: EnvironmentClass,
    pub app_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_qualifier: Option<String>,
}

/// Decision returned by [`WindowManager::request_access`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum WindowAccessDecision {
    Approved {
        window_id: String,
        expires_at_ms: u64,
        hard_expires_at_ms: u64,
        generation: u64,
    },
    NeedsPrompt {
        prompt_id: String,
        /// True when another caller already triggered the prompt for this
        /// exact [`WindowKey`]; the host must NOT display a second dialog.
        coalesced_waiter: bool,
    },
    CooldownActive {
        retry_after_ms: u64,
    },
}

/// Outcome returned when a pending approval prompt is resolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedPrompt {
    pub prompt_id: String,
    pub waiter_ids: Vec<String>,
    pub window_id: Option<String>,
    pub expires_at_ms: Option<u64>,
    pub cooldown_until_ms: Option<u64>,
}

#[derive(Debug, Clone)]
struct ActiveWindow {
    window_id: String,
    key: WindowKey,
    opened_at_ms: u64,
    last_used_at_ms: u64,
    idle_expires_at_ms: u64,
    hard_expires_at_ms: u64,
    generation: u64,
}

impl ActiveWindow {
    fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.idle_expires_at_ms || now_ms >= self.hard_expires_at_ms
    }

    fn effective_expires_at_ms(&self) -> u64 {
        self.idle_expires_at_ms.min(self.hard_expires_at_ms)
    }

    fn to_summary(&self) -> ApprovalWindowSummary {
        ApprovalWindowSummary {
            window_id: self.window_id.clone(),
            vault_id: self.key.vault_id.clone(),
            environment_class: self.key.environment_class,
            app_label: self.key.app_label.clone(),
            agent_qualifier: self.key.agent_qualifier.clone(),
            approved_at_ms: self.opened_at_ms,
            last_used_at_ms: self.last_used_at_ms,
            idle_expires_at_ms: self.idle_expires_at_ms,
            hard_expires_at_ms: self.hard_expires_at_ms,
        }
    }
}

#[derive(Debug, Clone)]
struct PendingPrompt {
    prompt_id: String,
    waiter_ids: BTreeSet<String>,
    generation: u64,
}

#[derive(Clone)]
struct WindowCopyEntry {
    mdat_fingerprint: String,
    payload: Zeroizing<Vec<u8>>,
    last_access_seq: u64,
}

/// Pure sans-IO approval window manager.
#[derive(Default)]
pub struct WindowManager {
    windows_by_key: BTreeMap<WindowKey, ActiveWindow>,
    key_by_window_id: BTreeMap<String, WindowKey>,
    pending_by_key: BTreeMap<WindowKey, PendingPrompt>,
    key_by_prompt_id: BTreeMap<String, WindowKey>,
    cooldowns: BTreeMap<WindowKey, u64>,
    window_copies: BTreeMap<(String, String), WindowCopyEntry>,
    window_copy_total_bytes: usize,
    access_seq: u64,
}

impl WindowManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reaps expired windows and elapsed decline cooldowns, wiping any
    /// window-copy caches belonging to expired windows.
    ///
    /// Returns the IDs of windows that expired.
    pub fn reap_expired(&mut self, now_ms: u64) -> Vec<String> {
        let expired_keys: Vec<WindowKey> = self
            .windows_by_key
            .iter()
            .filter(|(_, w)| w.is_expired(now_ms))
            .map(|(k, _)| k.clone())
            .collect();
        let mut expired_ids = Vec::with_capacity(expired_keys.len());
        for key in expired_keys {
            if let Some(win) = self.windows_by_key.remove(&key) {
                self.key_by_window_id.remove(&win.window_id);
                self.clear_window_copies(&win.window_id);
                expired_ids.push(win.window_id);
            }
        }
        self.cooldowns.retain(|_, &mut until| now_ms < until);
        expired_ids
    }

    /// Evaluates access for `key` at `now_ms`.
    ///
    /// - If a live window exists for `key` with matching `current_generation`,
    ///   extends its 30-minute idle timer (capped at 8 hours) and returns
    ///   [`WindowAccessDecision::Approved`].
    /// - If a decline cooldown is active for `key`, returns
    ///   [`WindowAccessDecision::CooldownActive`].
    /// - Otherwise starts or joins a single coalesced [`PendingPrompt`] for `key`.
    pub fn request_access(
        &mut self,
        key: WindowKey,
        waiter_id: String,
        current_generation: u64,
        now_ms: u64,
    ) -> WindowAccessDecision {
        self.reap_expired(now_ms);

        // If the project's policy generation advanced, drop stale window first.
        let stale = self
            .windows_by_key
            .get(&key)
            .is_some_and(|w| w.generation != current_generation);
        if stale && let Some(old) = self.windows_by_key.remove(&key) {
            self.key_by_window_id.remove(&old.window_id);
            self.clear_window_copies(&old.window_id);
        }

        if let Some(win) = self.windows_by_key.get_mut(&key) {
            win.last_used_at_ms = now_ms;
            win.idle_expires_at_ms = now_ms
                .saturating_add(WINDOW_IDLE_TIMEOUT_MS)
                .min(win.hard_expires_at_ms);
            return WindowAccessDecision::Approved {
                window_id: win.window_id.clone(),
                expires_at_ms: win.effective_expires_at_ms(),
                hard_expires_at_ms: win.hard_expires_at_ms,
                generation: win.generation,
            };
        }

        if let Some(&until) = self.cooldowns.get(&key)
            && now_ms < until
        {
            return WindowAccessDecision::CooldownActive {
                retry_after_ms: until - now_ms,
            };
        }

        if let Some(pending) = self.pending_by_key.get_mut(&key) {
            pending.waiter_ids.insert(waiter_id);
            pending.generation = current_generation;
            return WindowAccessDecision::NeedsPrompt {
                prompt_id: pending.prompt_id.clone(),
                coalesced_waiter: true,
            };
        }

        let prompt_id = generate_opaque_id("prm");
        let mut waiters = BTreeSet::new();
        waiters.insert(waiter_id);
        self.key_by_prompt_id.insert(prompt_id.clone(), key.clone());
        self.pending_by_key.insert(
            key,
            PendingPrompt {
                prompt_id: prompt_id.clone(),
                waiter_ids: waiters,
                generation: current_generation,
            },
        );
        WindowAccessDecision::NeedsPrompt {
            prompt_id,
            coalesced_waiter: false,
        }
    }

    /// Removes a disconnected caller from any pending prompt.
    ///
    /// Returns `Some(prompt_id)` if this was the LAST waiter on that prompt,
    /// signaling the host to dismiss the Touch ID / approval dialog.
    pub fn cancel_waiter(&mut self, waiter_id: &str) -> Option<String> {
        let mut empty_key: Option<WindowKey> = None;
        for (key, pending) in &mut self.pending_by_key {
            if pending.waiter_ids.remove(waiter_id) && pending.waiter_ids.is_empty() {
                empty_key = Some(key.clone());
                break;
            }
        }
        if let Some(key) = empty_key
            && let Some(removed) = self.pending_by_key.remove(&key)
        {
            self.key_by_prompt_id.remove(&removed.prompt_id);
            return Some(removed.prompt_id);
        }
        None
    }

    /// Marks `prompt_id` approved by the user, opens the approval window, and
    /// returns all coalesced waiter IDs to wake.
    pub fn resolve_prompt_approved(
        &mut self,
        prompt_id: &str,
        now_ms: u64,
    ) -> Option<ResolvedPrompt> {
        let key = self.key_by_prompt_id.remove(prompt_id)?;
        let pending = self.pending_by_key.remove(&key)?;
        self.cooldowns.remove(&key);
        let win = self.open_window_inner(key, pending.generation, now_ms);
        Some(ResolvedPrompt {
            prompt_id: pending.prompt_id,
            waiter_ids: pending.waiter_ids.into_iter().collect(),
            window_id: Some(win.window_id.clone()),
            expires_at_ms: Some(win.effective_expires_at_ms()),
            cooldown_until_ms: None,
        })
    }

    /// Marks `prompt_id` declined or cancelled by the user, arms the 60-second
    /// decline cooldown for its [`WindowKey`], and returns all coalesced waiter
    /// IDs to wake with `ApprovalDeclined`.
    pub fn resolve_prompt_declined(
        &mut self,
        prompt_id: &str,
        now_ms: u64,
    ) -> Option<ResolvedPrompt> {
        let key = self.key_by_prompt_id.remove(prompt_id)?;
        let pending = self.pending_by_key.remove(&key)?;
        let cooldown_until = now_ms.saturating_add(DECLINE_COOLDOWN_MS);
        self.cooldowns.insert(key, cooldown_until);
        Some(ResolvedPrompt {
            prompt_id: pending.prompt_id,
            waiter_ids: pending.waiter_ids.into_iter().collect(),
            window_id: None,
            expires_at_ms: None,
            cooldown_until_ms: Some(cooldown_until),
        })
    }

    /// Pre-approves `key` directly from the Vault UI, opening (or refreshing)
    /// the approval window and clearing any active decline cooldown.
    ///
    /// Also resolves any coalesced pending prompt for `key` if one is waiting.
    pub fn pre_approve(
        &mut self,
        key: WindowKey,
        generation: u64,
        now_ms: u64,
    ) -> (ApprovalWindowSummary, Option<ResolvedPrompt>) {
        self.reap_expired(now_ms);
        self.cooldowns.remove(&key);
        let pending = self.pending_by_key.remove(&key).inspect(|p| {
            self.key_by_prompt_id.remove(&p.prompt_id);
        });
        let win = self.open_window_inner(key, generation, now_ms);
        let summary = win.to_summary();
        let resolved = pending.map(|p| ResolvedPrompt {
            prompt_id: p.prompt_id,
            waiter_ids: p.waiter_ids.into_iter().collect(),
            window_id: Some(win.window_id.clone()),
            expires_at_ms: Some(win.effective_expires_at_ms()),
            cooldown_until_ms: None,
        });
        (summary, resolved)
    }

    fn open_window_inner(&mut self, key: WindowKey, generation: u64, now_ms: u64) -> ActiveWindow {
        if let Some(existing) = self.windows_by_key.remove(&key) {
            self.key_by_window_id.remove(&existing.window_id);
            self.clear_window_copies(&existing.window_id);
        }
        let window_id = generate_opaque_id("win");
        let hard_expires_at_ms = now_ms.saturating_add(WINDOW_HARD_MAX_MS);
        let idle_expires_at_ms = now_ms
            .saturating_add(WINDOW_IDLE_TIMEOUT_MS)
            .min(hard_expires_at_ms);
        let win = ActiveWindow {
            window_id: window_id.clone(),
            key: key.clone(),
            opened_at_ms: now_ms,
            last_used_at_ms: now_ms,
            idle_expires_at_ms,
            hard_expires_at_ms,
            generation,
        };
        self.key_by_window_id.insert(window_id, key.clone());
        self.windows_by_key.insert(key, win.clone());
        win
    }

    /// Stores a decrypted window-copy payload bound to `window_id`, `account`,
    /// and its Keychain `mdat_fingerprint`.
    pub fn put_window_copy(
        &mut self,
        window_id: &str,
        account: &str,
        mdat_fingerprint: String,
        payload: Zeroizing<Vec<u8>>,
        now_ms: u64,
    ) -> bool {
        self.reap_expired(now_ms);
        if !self.key_by_window_id.contains_key(window_id) {
            return false;
        }
        if payload.len() > MAX_WINDOW_COPY_BYTES {
            return false;
        }
        let map_key = (window_id.to_owned(), account.to_owned());
        if let Some(old) = self.window_copies.remove(&map_key) {
            self.window_copy_total_bytes = self
                .window_copy_total_bytes
                .saturating_sub(old.payload.len());
        }
        while self.window_copy_total_bytes.saturating_add(payload.len()) > MAX_WINDOW_COPY_BYTES {
            let Some(oldest_key) = self
                .window_copies
                .iter()
                .min_by_key(|(_, e)| e.last_access_seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(evicted) = self.window_copies.remove(&oldest_key) {
                self.window_copy_total_bytes = self
                    .window_copy_total_bytes
                    .saturating_sub(evicted.payload.len());
            }
        }
        self.access_seq = self.access_seq.wrapping_add(1);
        let len = payload.len();
        self.window_copies.insert(
            map_key,
            WindowCopyEntry {
                mdat_fingerprint,
                payload,
                last_access_seq: self.access_seq,
            },
        );
        self.window_copy_total_bytes = self.window_copy_total_bytes.saturating_add(len);
        true
    }

    /// Fetches a window-copy payload only if `window_id` is still live AND its
    /// `mdat_fingerprint` matches `current_mdat_fingerprint`.
    pub fn get_window_copy(
        &mut self,
        window_id: &str,
        account: &str,
        current_mdat_fingerprint: &str,
        now_ms: u64,
    ) -> Option<Zeroizing<Vec<u8>>> {
        self.reap_expired(now_ms);
        if !self.key_by_window_id.contains_key(window_id) {
            return None;
        }
        let map_key = (window_id.to_owned(), account.to_owned());
        let matches = self
            .window_copies
            .get(&map_key)
            .is_some_and(|entry| entry.mdat_fingerprint == current_mdat_fingerprint);
        if !matches {
            if let Some(stale) = self.window_copies.remove(&map_key) {
                self.window_copy_total_bytes = self
                    .window_copy_total_bytes
                    .saturating_sub(stale.payload.len());
            }
            return None;
        }
        self.access_seq = self.access_seq.wrapping_add(1);
        let entry = self.window_copies.get_mut(&map_key)?;
        entry.last_access_seq = self.access_seq;
        Some(entry.payload.clone())
    }

    /// Invalidates any window-copy cached for `(home_digest, vault_id, account)`
    /// (for example after a write to that Keychain account).
    pub fn invalidate_account_copies(&mut self, home_digest: &str, vault_id: &str, account: &str) {
        let matching_windows: BTreeSet<String> = self
            .windows_by_key
            .iter()
            .filter(|(k, _)| k.home.home_digest == home_digest && k.vault_id == vault_id)
            .map(|(_, w)| w.window_id.clone())
            .collect();
        for wid in matching_windows {
            if let Some(removed) = self.window_copies.remove(&(wid, account.to_owned())) {
                self.window_copy_total_bytes = self
                    .window_copy_total_bytes
                    .saturating_sub(removed.payload.len());
            }
        }
    }

    /// Invalidates all windows for `(home_digest, vault_id)` whose generation
    /// differs from `new_generation`.
    pub fn invalidate_project_generation(
        &mut self,
        home_digest: &str,
        vault_id: &str,
        new_generation: u64,
    ) -> Vec<String> {
        let stale_keys: Vec<WindowKey> = self
            .windows_by_key
            .iter()
            .filter(|(k, w)| {
                k.home.home_digest == home_digest
                    && k.vault_id == vault_id
                    && w.generation != new_generation
            })
            .map(|(k, _)| k.clone())
            .collect();
        let mut ended = Vec::with_capacity(stale_keys.len());
        for key in stale_keys {
            if let Some(win) = self.windows_by_key.remove(&key) {
                self.key_by_window_id.remove(&win.window_id);
                self.clear_window_copies(&win.window_id);
                ended.push(win.window_id);
            }
        }
        ended
    }

    /// Ends a single approval window by ID and wipes its window-copy cache.
    pub fn end_window(&mut self, window_id: &str) -> bool {
        let Some(key) = self.key_by_window_id.remove(window_id) else {
            return false;
        };
        self.windows_by_key.remove(&key);
        self.clear_window_copies(window_id);
        true
    }

    /// Ends all approval windows for `(home_digest, vault_id)`.
    pub fn end_project(&mut self, home_digest: &str, vault_id: &str) -> Vec<String> {
        let keys: Vec<WindowKey> = self
            .windows_by_key
            .keys()
            .filter(|k| k.home.home_digest == home_digest && k.vault_id == vault_id)
            .cloned()
            .collect();
        let mut ended = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(win) = self.windows_by_key.remove(&key) {
                self.key_by_window_id.remove(&win.window_id);
                self.clear_window_copies(&win.window_id);
                ended.push(win.window_id);
            }
        }
        ended
    }

    /// Ends all approval windows, clears all window-copy caches, and cancels
    /// pending prompts (used on sleep, fast user switch, logout, or Vault "End all").
    ///
    /// Returns the IDs of pending prompts that should be dismissed.
    pub fn end_all(&mut self) -> Vec<String> {
        let dismissed_prompts: Vec<String> = self.key_by_prompt_id.keys().cloned().collect();
        self.windows_by_key.clear();
        self.key_by_window_id.clear();
        self.pending_by_key.clear();
        self.key_by_prompt_id.clear();
        self.window_copies.clear();
        self.window_copy_total_bytes = 0;
        dismissed_prompts
    }

    /// Lists all currently live approval windows for Vault UI display.
    pub fn list_active(&mut self, now_ms: u64) -> Vec<ApprovalWindowSummary> {
        self.reap_expired(now_ms);
        self.windows_by_key
            .values()
            .map(ActiveWindow::to_summary)
            .collect()
    }

    fn clear_window_copies(&mut self, window_id: &str) {
        let keys: Vec<(String, String)> = self
            .window_copies
            .keys()
            .filter(|(wid, _)| wid == window_id)
            .cloned()
            .collect();
        for k in keys {
            if let Some(removed) = self.window_copies.remove(&k) {
                self.window_copy_total_bytes = self
                    .window_copy_total_bytes
                    .saturating_sub(removed.payload.len());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_key(class: EnvironmentClass) -> WindowKey {
        WindowKey {
            home: HomeScope {
                home_digest: "a".repeat(64),
                credential_scope: None,
            },
            vault_id: "0123456789abcdef0123456789abcdef".to_owned(),
            desktop_session_id: "501-aqua-1".to_owned(),
            environment_class: class,
            app_label: "Terminal".to_owned(),
            agent_qualifier: Some("claude".to_owned()),
        }
    }

    #[test]
    fn coalesces_concurrent_waiters_and_dismisses_prompt_only_when_last_waiter_cancels() {
        let mut mgr = WindowManager::new();
        let key = sample_key(EnvironmentClass::Development);

        let d1 = mgr.request_access(key.clone(), "w1".to_owned(), 1, 1_000);
        let prompt_id = match d1 {
            WindowAccessDecision::NeedsPrompt {
                prompt_id,
                coalesced_waiter,
            } => {
                assert!(!coalesced_waiter);
                prompt_id
            }
            other => panic!("expected first NeedsPrompt, got {other:?}"),
        };

        let d2 = mgr.request_access(key, "w2".to_owned(), 1, 1_100);
        assert_eq!(
            d2,
            WindowAccessDecision::NeedsPrompt {
                prompt_id: prompt_id.clone(),
                coalesced_waiter: true,
            }
        );

        // Canceling w1 keeps prompt alive for w2.
        assert_eq!(mgr.cancel_waiter("w1"), None);
        // Canceling w2 dismisses prompt.
        assert_eq!(mgr.cancel_waiter("w2"), Some(prompt_id));
    }

    #[test]
    fn enforces_decline_cooldown_idle_expiry_hard_cap_and_mdat_window_copy_invalidation() {
        let mut mgr = WindowManager::new();
        let key = sample_key(EnvironmentClass::Production);

        let WindowAccessDecision::NeedsPrompt { prompt_id, .. } =
            mgr.request_access(key.clone(), "w1".to_owned(), 1, 10_000)
        else {
            panic!("expected prompt");
        };
        let declined = mgr.resolve_prompt_declined(&prompt_id, 12_000).unwrap();
        assert_eq!(declined.waiter_ids, vec!["w1".to_owned()]);
        assert_eq!(declined.cooldown_until_ms, Some(72_000));

        // Inside 60 s cooldown -> CooldownActive.
        assert_eq!(
            mgr.request_access(key.clone(), "w2".to_owned(), 1, 50_000),
            WindowAccessDecision::CooldownActive {
                retry_after_ms: 22_000
            }
        );

        // Pre-approval clears cooldown immediately and opens window.
        let (summary, _) = mgr.pre_approve(key.clone(), 1, 60_000);
        let wid = summary.window_id;

        assert!(mgr.put_window_copy(
            &wid,
            "acct-1",
            "mdat-v1".to_owned(),
            Zeroizing::new(b"secret-blob".to_vec()),
            61_000,
        ));
        assert_eq!(
            mgr.get_window_copy(&wid, "acct-1", "mdat-v1", 62_000)
                .as_deref()
                .map(Vec::as_slice),
            Some(b"secret-blob".as_slice())
        );
        // Mdat change invalidates window copy immediately.
        assert_eq!(mgr.get_window_copy(&wid, "acct-1", "mdat-v2", 63_000), None);

        // Touching within 30 min extends idle, but never past 8h hard cap.
        let near_cap = 60_000 + WINDOW_HARD_MAX_MS - 5_000;
        // Keep window alive by touching every 20 min up to near_cap.
        let mut t = 60_000 + 20 * 60 * 1_000;
        while t < near_cap {
            assert!(matches!(
                mgr.request_access(key.clone(), "keep".to_owned(), 1, t),
                WindowAccessDecision::Approved { .. }
            ));
            t += 20 * 60 * 1_000;
        }
        let dec = mgr.request_access(key.clone(), "keep".to_owned(), 1, near_cap);
        assert!(matches!(
            dec,
            WindowAccessDecision::Approved {
                expires_at_ms,
                hard_expires_at_ms,
                ..
            } if expires_at_ms == hard_expires_at_ms
        ));

        // At hard cap, window expires and prompts again.
        assert!(matches!(
            mgr.request_access(key, "after".to_owned(), 1, 60_000 + WINDOW_HARD_MAX_MS),
            WindowAccessDecision::NeedsPrompt { .. }
        ));
    }
}
