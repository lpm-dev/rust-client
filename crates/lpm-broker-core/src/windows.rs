//! Approval window manager with waiter coalescing, 60-second decline cooldown,
//! pre-approval, generation invalidation, locked-memory window-copy secret
//! cache, and strict window-liveness / scope verification.

use std::collections::{BTreeMap, BTreeSet};

use lpm_broker_protocol::{ApprovalWindowSummary, EnvironmentClass, HomeScope};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::mlock::LockedBytes;
use crate::standin::generate_opaque_id;

/// Idle expiry for an approval window (30 minutes).
pub const WINDOW_IDLE_TIMEOUT_MS: u64 = 30 * 60 * 1_000;
/// Hard wall-clock cap for an approval window (8 hours).
pub const WINDOW_HARD_MAX_MS: u64 = 8 * 60 * 60 * 1_000;
/// Minimum pre-approval duration (60 seconds).
pub const MIN_PREAPPROVAL_DURATION_SECS: u64 = 60;
/// Maximum pre-approval duration (8 hours).
pub const MAX_PREAPPROVAL_DURATION_SECS: u64 = 8 * 60 * 60;
/// Cooldown after a user declines or cancels an approval prompt (60 seconds).
pub const DECLINE_COOLDOWN_MS: u64 = 60 * 1_000;
/// Maximum time a pending prompt without resolution survives (120 seconds).
pub const PENDING_PROMPT_TTL_MS: u64 = 120 * 1_000;
/// Maximum simultaneous pending prompts tracked.
pub const MAX_PENDING_PROMPTS: usize = 128;
/// Maximum cached window-copy bytes (key + metadata + payload) across all windows (2 MiB).
pub const MAX_WINDOW_COPY_BYTES: usize = 2 * 1024 * 1024;
/// Maximum distinct window-copy entries across all windows.
pub const MAX_WINDOW_COPY_ENTRIES: usize = 256;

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
    /// Optional canonical worktree or project root scope. When set, sessions
    /// opened under this approval window must present the exact same path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_scope: Option<String>,
    /// Optional closure ceiling of broker binding IDs. When set, sessions
    /// opened under this window must request an explicit subset of these IDs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_binding_ids: Option<BTreeSet<String>>,
}

impl WindowKey {
    /// Returns true when the base caller identity matches regardless of any
    /// optional worktree or binding-closure narrowing attached to the window.
    pub fn matches_base_identity(&self, other: &Self) -> bool {
        self.home == other.home
            && self.vault_id == other.vault_id
            && self.desktop_session_id == other.desktop_session_id
            && self.environment_class == other.environment_class
            && self.app_label == other.app_label
            && self.agent_qualifier == other.agent_qualifier
    }

    /// Returns the base identity key without optional worktree/binding narrowing
    /// so decline cooldowns cannot be bypassed by varying scope fields.
    pub fn base_key(&self) -> Self {
        Self {
            home: self.home.clone(),
            vault_id: self.vault_id.clone(),
            desktop_session_id: self.desktop_session_id.clone(),
            environment_class: self.environment_class,
            app_label: self.app_label.clone(),
            agent_qualifier: self.agent_qualifier.clone(),
            worktree_scope: None,
            allowed_binding_ids: None,
        }
    }

    fn normalized(mut self) -> Self {
        if let Some(scope) = self.worktree_scope.as_deref()
            && let Some(canon) = canonicalize_worktree_scope(scope)
        {
            self.worktree_scope = Some(canon);
        }
        self
    }
}

/// Validates that a worktree scope string is an absolute, non-root path
/// without `..` traversal or control characters.
pub fn is_valid_worktree_scope(raw: &str) -> bool {
    normalize_worktree_path(raw).is_some()
}

/// Normalizes a valid absolute worktree scope into a canonical string so
/// equivalent spellings (trailing slashes, Windows `\\?\` verbatim prefixes)
/// map to the same [`WindowKey`].
pub fn canonicalize_worktree_scope(raw: &str) -> Option<String> {
    let parts = normalize_worktree_path(raw)?;
    let mut out = String::new();
    for (idx, part) in parts.iter().enumerate() {
        if part == "/" {
            if !out.ends_with('/') {
                out.push('/');
            }
        } else {
            if idx > 0 && !out.is_empty() && !out.ends_with('/') {
                out.push('/');
            }
            out.push_str(part);
        }
    }
    Some(out)
}

fn normalize_worktree_path(raw: &str) -> Option<Vec<String>> {
    use std::path::{Component, Path, Prefix};

    if raw.is_empty() || raw.len() > 4096 || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return None;
    }
    let mut parts = Vec::new();
    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            Component::CurDir => continue,
            Component::ParentDir => return None,
            Component::RootDir => parts.push("/".to_owned()),
            Component::Prefix(prefix) => {
                // Normalize Windows verbatim disk prefixes (`\\?\C:`) to match
                // ordinary drive prefixes (`C:`) cleanly across callers.
                let normalized = match prefix.kind() {
                    Prefix::VerbatimDisk(d) | Prefix::Disk(d) => {
                        format!("{}:", (d as char).to_ascii_uppercase())
                    }
                    _ => prefix.as_os_str().to_string_lossy().into_owned(),
                };
                parts.push(normalized);
            }
            Component::Normal(seg) => {
                has_normal = true;
                parts.push(seg.to_string_lossy().into_owned());
            }
        }
    }
    has_normal.then_some(parts)
}

/// Returns true when `candidate` and `approved_root` represent the exact same
/// normalized absolute non-root worktree path (so nested worktrees such as
/// `/repo/.claude/worktrees/agent-b` never match an approval for `/repo`).
fn worktree_paths_equal(approved_root: &str, candidate: &str) -> bool {
    match (
        normalize_worktree_path(approved_root),
        normalize_worktree_path(candidate),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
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
        coalesced_waiter: bool,
    },
    CooldownActive {
        retry_after_ms: u64,
    },
    /// Mac screen is locked; no new approval window may open until unlock.
    ScreenLocked,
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

/// Summary of windows and prompts removed during a management/reaping operation.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WindowRemoval {
    pub ended_window_ids: Vec<String>,
    pub dismissed_prompt_ids: Vec<String>,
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
    created_at_ms: u64,
}

#[derive(Clone)]
struct WindowCopyEntry {
    mdat_fingerprint: String,
    payload: LockedBytes,
    accounted_bytes: usize,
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

    /// Reaps expired windows, stale pending prompts, and elapsed decline
    /// cooldowns, returning every ended window ID and dismissed prompt ID so
    /// callers can synchronously wipe dependent caches.
    pub fn reap_expired(&mut self, now_ms: u64) -> WindowRemoval {
        let mut removal = WindowRemoval::default();
        let expired_keys: Vec<WindowKey> = self
            .windows_by_key
            .iter()
            .filter(|(_, w)| w.is_expired(now_ms))
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired_keys {
            if let Some(win) = self.windows_by_key.remove(&key) {
                self.key_by_window_id.remove(&win.window_id);
                self.clear_window_copies(&win.window_id);
                removal.ended_window_ids.push(win.window_id);
            }
        }

        let expired_prompts: Vec<WindowKey> = self
            .pending_by_key
            .iter()
            .filter(|(_, p)| now_ms.saturating_sub(p.created_at_ms) >= PENDING_PROMPT_TTL_MS)
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired_prompts {
            if let Some(p) = self.pending_by_key.remove(&key) {
                self.key_by_prompt_id.remove(&p.prompt_id);
                removal.dismissed_prompt_ids.push(p.prompt_id);
            }
        }

        self.cooldowns.retain(|_, &mut until| now_ms < until);
        removal
    }

    /// Verifies that `window_id` is live at `now_ms` AND matches the full caller
    /// key (`home`, `vault_id`, `desktop_session_id`, `environment_class`,
    /// `app_label`, `agent_qualifier`, `worktree_scope`, `allowed_binding_ids`)
    /// AND `expected_generation`. Narrowed/scoped windows fail closed for
    /// unscoped whole-account level-2 cache requests.
    pub fn verify_window_for_scope(
        &mut self,
        window_id: &str,
        expected_key: &WindowKey,
        expected_generation: u64,
        now_ms: u64,
    ) -> (Option<u64>, WindowRemoval) {
        let removal = self.reap_expired(now_ms);
        let expiry = self.key_by_window_id.get(window_id).and_then(|key| {
            let win = self.windows_by_key.get(key)?;
            if win.key == *expected_key && win.generation == expected_generation {
                Some(win.effective_expires_at_ms())
            } else {
                None
            }
        });
        (expiry, removal)
    }

    /// Verifies an approval window for opening a Level-3 broker session,
    /// enforcing both base caller identity/generation AND any optional
    /// worktree or binding-closure ceiling bound to the approval window.
    pub fn verify_window_for_session_scope(
        &mut self,
        window_id: &str,
        expected_base_key: &WindowKey,
        expected_generation: u64,
        requested_project_root: Option<&str>,
        requested_binding_ids: Option<&[String]>,
        now_ms: u64,
    ) -> (Result<u64, &'static str>, WindowRemoval) {
        let removal = self.reap_expired(now_ms);
        let outcome = match self
            .key_by_window_id
            .get(window_id)
            .and_then(|key| self.windows_by_key.get(key))
        {
            None => Err(
                "approval window is missing, expired, or does not match caller scope and policy generation",
            ),
            Some(win)
                if !win.key.matches_base_identity(expected_base_key)
                    || win.generation != expected_generation =>
            {
                Err(
                    "approval window is missing, expired, or does not match caller scope and policy generation",
                )
            }
            Some(win) => {
                if let Some(approved_wt) = win.key.worktree_scope.as_deref()
                    && !requested_project_root
                        .is_some_and(|req| worktree_paths_equal(approved_wt, req))
                {
                    Err("approval window is scoped to a different worktree")
                } else if let Some(approved_bindings) = win.key.allowed_binding_ids.as_ref() {
                    match requested_binding_ids {
                        Some(req_ids)
                            if req_ids.iter().all(|id| approved_bindings.contains(id)) =>
                        {
                            Ok(win.effective_expires_at_ms())
                        }
                        _ => Err("requested broker bindings exceed the approved contract closure"),
                    }
                } else {
                    Ok(win.effective_expires_at_ms())
                }
            }
        };
        (outcome, removal)
    }

    /// Evaluates access for `key` at `now_ms`.
    ///
    /// When `screen_locked` is true, existing live windows continue working and
    /// refresh their 30-minute idle timer (still capped by the 8-hour hard
    /// limit), while new prompts are refused with
    /// [`WindowAccessDecision::ScreenLocked`].
    ///
    /// Returns `(decision, removal)` where `removal` lists any windows or
    /// prompts evicted due to expiry or generation mismatch.
    pub fn request_access(
        &mut self,
        key: WindowKey,
        waiter_id: String,
        current_generation: u64,
        screen_locked: bool,
        now_ms: u64,
    ) -> (WindowAccessDecision, WindowRemoval) {
        let key = key.normalized();
        let mut removal = self.reap_expired(now_ms);

        // If the project's policy generation advanced, drop stale window first.
        let stale = self
            .windows_by_key
            .get(&key)
            .is_some_and(|w| w.generation != current_generation);
        if stale && let Some(old) = self.windows_by_key.remove(&key) {
            self.key_by_window_id.remove(&old.window_id);
            self.clear_window_copies(&old.window_id);
            removal.ended_window_ids.push(old.window_id);
        }

        if let Some(win) = self.windows_by_key.get_mut(&key) {
            win.last_used_at_ms = now_ms;
            win.idle_expires_at_ms = now_ms
                .saturating_add(WINDOW_IDLE_TIMEOUT_MS)
                .min(win.hard_expires_at_ms);
            return (
                WindowAccessDecision::Approved {
                    window_id: win.window_id.clone(),
                    expires_at_ms: win.effective_expires_at_ms(),
                    hard_expires_at_ms: win.hard_expires_at_ms,
                    generation: win.generation,
                },
                removal,
            );
        }

        if screen_locked {
            return (WindowAccessDecision::ScreenLocked, removal);
        }

        let stale_pending = self
            .pending_by_key
            .get(&key)
            .is_some_and(|p| p.generation != current_generation);
        if stale_pending && let Some(old_prompt) = self.pending_by_key.remove(&key) {
            self.key_by_prompt_id.remove(&old_prompt.prompt_id);
            removal.dismissed_prompt_ids.push(old_prompt.prompt_id);
        }

        // Join an already-open prompt for the exact same key before checking
        // cooldowns so coalesced waiters are not falsely rejected.
        if let Some(pending) = self.pending_by_key.get_mut(&key) {
            pending.waiter_ids.insert(waiter_id);
            return (
                WindowAccessDecision::NeedsPrompt {
                    prompt_id: pending.prompt_id.clone(),
                    coalesced_waiter: true,
                },
                removal,
            );
        }

        let base = key.base_key();
        if let Some(&until) = self.cooldowns.get(&base)
            && now_ms < until
        {
            return (
                WindowAccessDecision::CooldownActive {
                    retry_after_ms: until - now_ms,
                },
                removal,
            );
        }

        // Keep any in-flight pending prompt for the same base identity intact
        // instead of cancelling/evicting it when a sibling scope arrives: this
        // preserves the user's active dialog and ensures a decline still arms
        // the base-key cooldown while preventing prompt multiplication.
        if let Some(existing) = self
            .pending_by_key
            .iter()
            .find(|(existing_key, _)| existing_key.matches_base_identity(&key))
            .map(|(_, pending)| pending)
        {
            let retry_after_ms = existing
                .created_at_ms
                .saturating_add(PENDING_PROMPT_TTL_MS)
                .saturating_sub(now_ms)
                .max(1);
            return (
                WindowAccessDecision::CooldownActive { retry_after_ms },
                removal,
            );
        }

        // Bound total pending prompts so orphaned waiters cannot grow unbounded.
        if self.pending_by_key.len() >= MAX_PENDING_PROMPTS
            && let Some(oldest_key) = self
                .pending_by_key
                .iter()
                .min_by_key(|(_, p)| p.created_at_ms)
                .map(|(k, _)| k.clone())
            && let Some(evicted) = self.pending_by_key.remove(&oldest_key)
        {
            self.key_by_prompt_id.remove(&evicted.prompt_id);
            removal.dismissed_prompt_ids.push(evicted.prompt_id);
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
                created_at_ms: now_ms,
            },
        );
        (
            WindowAccessDecision::NeedsPrompt {
                prompt_id,
                coalesced_waiter: false,
            },
            removal,
        )
    }

    /// Removes a disconnected caller from EVERY pending prompt it joined.
    ///
    /// Returns every prompt ID that became empty (signaling the host to dismiss
    /// those Touch ID / approval dialogs).
    pub fn cancel_waiter(&mut self, waiter_id: &str) -> Vec<String> {
        let mut emptied_keys = Vec::new();
        for (key, pending) in &mut self.pending_by_key {
            if pending.waiter_ids.remove(waiter_id) && pending.waiter_ids.is_empty() {
                emptied_keys.push(key.clone());
            }
        }
        let mut dismissed = Vec::with_capacity(emptied_keys.len());
        for key in emptied_keys {
            if let Some(removed) = self.pending_by_key.remove(&key) {
                self.key_by_prompt_id.remove(&removed.prompt_id);
                dismissed.push(removed.prompt_id);
            }
        }
        dismissed
    }

    /// Marks `prompt_id` approved by the user after reaping any expired prompts,
    /// opens the approval window, and returns `(resolved, removal)`.
    pub fn resolve_prompt_approved(
        &mut self,
        prompt_id: &str,
        now_ms: u64,
    ) -> (Option<(ResolvedPrompt, Option<String>)>, WindowRemoval) {
        let removal = self.reap_expired(now_ms);
        let Some(key) = self.key_by_prompt_id.remove(prompt_id) else {
            return (None, removal);
        };
        let Some(pending) = self.pending_by_key.remove(&key) else {
            return (None, removal);
        };
        self.cooldowns.remove(&key.base_key());
        let (win, replaced) = self.open_window_inner(key, pending.generation, None, now_ms);
        (
            Some((
                ResolvedPrompt {
                    prompt_id: pending.prompt_id,
                    waiter_ids: pending.waiter_ids.into_iter().collect(),
                    window_id: Some(win.window_id.clone()),
                    expires_at_ms: Some(win.effective_expires_at_ms()),
                    cooldown_until_ms: None,
                },
                replaced,
            )),
            removal,
        )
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
        let base = key.base_key();
        let cooldown_until = now_ms.saturating_add(DECLINE_COOLDOWN_MS);
        self.cooldowns.insert(base, cooldown_until);
        Some(ResolvedPrompt {
            prompt_id: pending.prompt_id,
            waiter_ids: pending.waiter_ids.into_iter().collect(),
            window_id: None,
            expires_at_ms: None,
            cooldown_until_ms: Some(cooldown_until),
        })
    }

    /// Pre-approves `key` directly from the Vault UI for `generation` (and
    /// optional `duration_secs` clamped to `60..=28_800`), opening/refreshing
    /// the approval window and clearing any decline cooldown.
    pub fn pre_approve(
        &mut self,
        key: WindowKey,
        generation: u64,
        duration_secs: Option<u64>,
        now_ms: u64,
    ) -> (ApprovalWindowSummary, Option<ResolvedPrompt>, WindowRemoval) {
        let key = key.normalized();
        let mut removal = self.reap_expired(now_ms);
        self.cooldowns.remove(&key.base_key());
        let pending = self.pending_by_key.remove(&key).inspect(|p| {
            self.key_by_prompt_id.remove(&p.prompt_id);
        });
        let (win, replaced) = self.open_window_inner(key, generation, duration_secs, now_ms);
        if let Some(old_wid) = replaced {
            removal.ended_window_ids.push(old_wid);
        }
        let summary = win.to_summary();
        let resolved = pending.map(|p| ResolvedPrompt {
            prompt_id: p.prompt_id,
            waiter_ids: p.waiter_ids.into_iter().collect(),
            window_id: Some(win.window_id.clone()),
            expires_at_ms: Some(win.effective_expires_at_ms()),
            cooldown_until_ms: None,
        });
        (summary, resolved, removal)
    }

    fn open_window_inner(
        &mut self,
        key: WindowKey,
        generation: u64,
        duration_secs: Option<u64>,
        now_ms: u64,
    ) -> (ActiveWindow, Option<String>) {
        let mut replaced_id = None;
        if let Some(existing) = self.windows_by_key.remove(&key) {
            self.key_by_window_id.remove(&existing.window_id);
            self.clear_window_copies(&existing.window_id);
            replaced_id = Some(existing.window_id);
        }
        let window_id = generate_opaque_id("win");
        let hard_ms = duration_secs.map_or(WINDOW_HARD_MAX_MS, |secs| {
            secs.clamp(MIN_PREAPPROVAL_DURATION_SECS, MAX_PREAPPROVAL_DURATION_SECS)
                .saturating_mul(1_000)
        });
        let hard_expires_at_ms = now_ms.saturating_add(hard_ms);
        let idle_ms = WINDOW_IDLE_TIMEOUT_MS.min(hard_ms);
        let idle_expires_at_ms = now_ms.saturating_add(idle_ms).min(hard_expires_at_ms);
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
        (win, replaced_id)
    }

    /// Stores a decrypted window-copy payload in `mlock`-pinned memory bound to
    /// `window_id`, `account`, and `mdat_fingerprint`.
    pub fn put_window_copy(
        &mut self,
        window_id: &str,
        account: &str,
        mdat_fingerprint: String,
        payload: &[u8],
        now_ms: u64,
    ) -> (bool, WindowRemoval) {
        let removal = self.reap_expired(now_ms);
        if !self.key_by_window_id.contains_key(window_id) {
            return (false, removal);
        }
        let accounted_bytes = window_id
            .len()
            .saturating_add(account.len())
            .saturating_add(mdat_fingerprint.len())
            .saturating_add(payload.len())
            .saturating_add(64);
        if accounted_bytes > MAX_WINDOW_COPY_BYTES {
            return (false, removal);
        }
        let map_key = (window_id.to_owned(), account.to_owned());
        if let Some(old) = self.window_copies.remove(&map_key) {
            self.window_copy_total_bytes = self
                .window_copy_total_bytes
                .saturating_sub(old.accounted_bytes);
        }
        while self.window_copies.len() >= MAX_WINDOW_COPY_ENTRIES
            || self.window_copy_total_bytes.saturating_add(accounted_bytes) > MAX_WINDOW_COPY_BYTES
        {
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
                    .saturating_sub(evicted.accounted_bytes);
            }
        }
        self.access_seq = self.access_seq.wrapping_add(1);
        let locked = LockedBytes::from_slice(payload);
        self.window_copies.insert(
            map_key,
            WindowCopyEntry {
                mdat_fingerprint,
                payload: locked,
                accounted_bytes,
                last_access_seq: self.access_seq,
            },
        );
        self.window_copy_total_bytes = self.window_copy_total_bytes.saturating_add(accounted_bytes);
        (true, removal)
    }

    /// Fetches a window-copy payload only if `window_id` is live AND its
    /// `mdat_fingerprint` matches `current_mdat_fingerprint`.
    pub fn get_window_copy(
        &mut self,
        window_id: &str,
        account: &str,
        current_mdat_fingerprint: &str,
        now_ms: u64,
    ) -> (Option<Zeroizing<Vec<u8>>>, WindowRemoval) {
        let removal = self.reap_expired(now_ms);
        if !self.key_by_window_id.contains_key(window_id) {
            return (None, removal);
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
                    .saturating_sub(stale.accounted_bytes);
            }
            return (None, removal);
        }
        self.access_seq = self.access_seq.wrapping_add(1);
        let payload = self.window_copies.get_mut(&map_key).map(|entry| {
            entry.last_access_seq = self.access_seq;
            Zeroizing::new(entry.payload.as_slice().to_vec())
        });
        (payload, removal)
    }

    /// Invalidates all windows and pending prompts for `vault_id` whose
    /// generation differs from `new_generation`.
    pub fn invalidate_vault_generation(
        &mut self,
        vault_id: &str,
        new_generation: u64,
    ) -> WindowRemoval {
        let mut removal = WindowRemoval::default();
        let stale_keys: Vec<WindowKey> = self
            .windows_by_key
            .iter()
            .filter(|(k, w)| k.vault_id == vault_id && w.generation != new_generation)
            .map(|(k, _)| k.clone())
            .collect();
        for key in stale_keys {
            if let Some(win) = self.windows_by_key.remove(&key) {
                self.key_by_window_id.remove(&win.window_id);
                self.clear_window_copies(&win.window_id);
                removal.ended_window_ids.push(win.window_id);
            }
        }
        let stale_prompts: Vec<WindowKey> = self
            .pending_by_key
            .iter()
            .filter(|(k, p)| k.vault_id == vault_id && p.generation != new_generation)
            .map(|(k, _)| k.clone())
            .collect();
        for key in stale_prompts {
            if let Some(p) = self.pending_by_key.remove(&key) {
                self.key_by_prompt_id.remove(&p.prompt_id);
                removal.dismissed_prompt_ids.push(p.prompt_id);
            }
        }
        removal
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

    /// Ends all approval windows and pending prompts for `vault_id`.
    pub fn end_vault(&mut self, vault_id: &str) -> WindowRemoval {
        let mut removal = WindowRemoval::default();
        let keys: Vec<WindowKey> = self
            .windows_by_key
            .keys()
            .filter(|k| k.vault_id == vault_id)
            .cloned()
            .collect();
        for key in keys {
            if let Some(win) = self.windows_by_key.remove(&key) {
                self.key_by_window_id.remove(&win.window_id);
                self.clear_window_copies(&win.window_id);
                removal.ended_window_ids.push(win.window_id);
            }
        }
        let prompt_keys: Vec<WindowKey> = self
            .pending_by_key
            .keys()
            .filter(|k| k.vault_id == vault_id)
            .cloned()
            .collect();
        for key in prompt_keys {
            if let Some(p) = self.pending_by_key.remove(&key) {
                self.key_by_prompt_id.remove(&p.prompt_id);
                removal.dismissed_prompt_ids.push(p.prompt_id);
            }
        }
        removal
    }

    /// Ends all approval windows, clears all window-copy caches, and cancels
    /// pending prompts.
    pub fn end_all(&mut self) -> WindowRemoval {
        let removal = WindowRemoval {
            ended_window_ids: self.key_by_window_id.keys().cloned().collect(),
            dismissed_prompt_ids: self.key_by_prompt_id.keys().cloned().collect(),
        };
        self.windows_by_key.clear();
        self.key_by_window_id.clear();
        self.pending_by_key.clear();
        self.key_by_prompt_id.clear();
        self.window_copies.clear();
        self.window_copy_total_bytes = 0;
        removal
    }

    /// Lists all currently live approval windows for Vault UI display.
    pub fn list_active(&mut self, now_ms: u64) -> (Vec<ApprovalWindowSummary>, WindowRemoval) {
        let removal = self.reap_expired(now_ms);
        let list = self
            .windows_by_key
            .values()
            .map(ActiveWindow::to_summary)
            .collect();
        (list, removal)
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
                    .saturating_sub(removed.accounted_bytes);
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
            worktree_scope: None,
            allowed_binding_ids: None,
        }
    }

    #[test]
    fn coalesces_concurrent_waiters_and_cancels_across_all_prompts() {
        let mut mgr = WindowManager::new();
        let dev_key = sample_key(EnvironmentClass::Development);
        let prod_key = sample_key(EnvironmentClass::Production);

        let (
            WindowAccessDecision::NeedsPrompt {
                prompt_id: p_dev,
                coalesced_waiter: false,
            },
            _,
        ) = mgr.request_access(dev_key.clone(), "w1".to_owned(), 1, false, 1_000)
        else {
            panic!("expected first dev prompt");
        };
        let (d2, _) = mgr.request_access(dev_key, "w2".to_owned(), 1, false, 1_100);
        assert_eq!(
            d2,
            WindowAccessDecision::NeedsPrompt {
                prompt_id: p_dev.clone(),
                coalesced_waiter: true,
            }
        );

        let (
            WindowAccessDecision::NeedsPrompt {
                prompt_id: p_prod, ..
            },
            _,
        ) = mgr.request_access(prod_key, "w2".to_owned(), 1, false, 1_200)
        else {
            panic!("expected prod prompt");
        };

        // Canceling w1 leaves p_dev alive for w2.
        assert!(mgr.cancel_waiter("w1").is_empty());
        // Canceling w2 dismisses BOTH p_dev and p_prod in one pass.
        let mut dismissed = mgr.cancel_waiter("w2");
        dismissed.sort();
        let mut expected = vec![p_dev, p_prod];
        expected.sort();
        assert_eq!(dismissed, expected);
    }

    #[test]
    fn pre_approval_honors_generation_and_duration_and_screen_lock_blocks_new_prompts() {
        let mut mgr = WindowManager::new();
        let key = sample_key(EnvironmentClass::Production);

        // Screen locked refuses opening a new prompt.
        let (dec, _) = mgr.request_access(key.clone(), "w-lock".to_owned(), 3, true, 10_000);
        assert_eq!(dec, WindowAccessDecision::ScreenLocked);

        // Pre-approval with generation 3 and 120 s duration satisfies request_access(gen 3).
        let (summary, _, _) = mgr.pre_approve(key.clone(), 3, Some(120), 60_000);
        assert_eq!(summary.hard_expires_at_ms, 60_000 + 120_000);
        assert_eq!(summary.idle_expires_at_ms, 60_000 + 120_000);

        let (dec, _) = mgr.request_access(key.clone(), "w1".to_owned(), 3, false, 65_000);
        assert!(matches!(
            dec,
            WindowAccessDecision::Approved {
                window_id,
                generation: 3,
                ..
            } if window_id == summary.window_id
        ));

        // Window-copy mdat invalidation.
        let (stored, _) = mgr.put_window_copy(
            &summary.window_id,
            "acct-1",
            "mdat-v1".to_owned(),
            b"secret-blob",
            66_000,
        );
        assert!(stored);
        let (hit, _) = mgr.get_window_copy(&summary.window_id, "acct-1", "mdat-v1", 67_000);
        assert_eq!(
            hit.as_deref().map(Vec::as_slice),
            Some(b"secret-blob".as_slice())
        );
        let (miss, _) = mgr.get_window_copy(&summary.window_id, "acct-1", "mdat-v2", 68_000);
        assert!(miss.is_none());

        // At 120 s duration expiry, window expires and prompts again.
        let (after, removal) = mgr.request_access(key, "w2".to_owned(), 3, false, 60_000 + 120_000);
        assert!(matches!(after, WindowAccessDecision::NeedsPrompt { .. }));
        assert_eq!(removal.ended_window_ids, vec![summary.window_id]);
    }

    #[test]
    fn active_window_refreshes_idle_timer_while_screen_locked_and_expired_prompt_cannot_approve() {
        let mut mgr = WindowManager::new();
        let key = sample_key(EnvironmentClass::Development);
        let (summary, _, _) = mgr.pre_approve(key.clone(), 2, Some(7200), 1_000);

        // Using the window every 20 min while screen is locked keeps it alive past 30 min.
        let (d1, _) =
            mgr.request_access(key.clone(), "w1".to_owned(), 2, true, 1_000 + 20 * 60_000);
        assert!(matches!(d1, WindowAccessDecision::Approved { .. }));
        let (d2, _) =
            mgr.request_access(key.clone(), "w1".to_owned(), 2, true, 1_000 + 40 * 60_000);
        assert!(matches!(d2, WindowAccessDecision::Approved { .. }));

        // Scope check rejects mismatched app, desktop session, or generation.
        let mut wrong_app = key.clone();
        wrong_app.app_label = "Cursor".to_owned();
        assert!(
            mgr.verify_window_for_scope(&summary.window_id, &wrong_app, 2, 1_000 + 41 * 60_000)
                .0
                .is_none()
        );
        assert!(
            mgr.verify_window_for_scope(&summary.window_id, &key, 3, 1_000 + 41 * 60_000)
                .0
                .is_none()
        );
        assert!(
            mgr.verify_window_for_scope(&summary.window_id, &key, 2, 1_000 + 41 * 60_000)
                .0
                .is_some()
        );

        // A prompt past PENDING_PROMPT_TTL_MS cannot be approved.
        let prod_key = sample_key(EnvironmentClass::Production);
        let (WindowAccessDecision::NeedsPrompt { prompt_id, .. }, _) =
            mgr.request_access(prod_key, "w-exp".to_owned(), 1, false, 10_000)
        else {
            panic!("expected prompt");
        };
        let (resolved, removal) =
            mgr.resolve_prompt_approved(&prompt_id, 10_000 + PENDING_PROMPT_TTL_MS + 1);
        assert!(resolved.is_none());
        assert_eq!(removal.dismissed_prompt_ids, vec![prompt_id]);
    }

    #[test]
    fn single_pending_prompt_per_base_identity_preserves_active_prompt_and_cooldown() {
        #[cfg(windows)]
        fn sample_wt(suffix: &str) -> String {
            format!("C:\\repo\\worktrees\\{suffix}")
        }
        #[cfg(not(windows))]
        fn sample_wt(suffix: &str) -> String {
            format!("/repo/worktrees/{suffix}")
        }

        let mut mgr = WindowManager::new();
        assert!(!is_valid_worktree_scope(""));
        assert!(!is_valid_worktree_scope("/"));
        assert!(!is_valid_worktree_scope("relative/path"));
        assert!(!is_valid_worktree_scope(&sample_wt("a/../escape")));
        let wt_a = sample_wt("agent-a");
        let wt_b = sample_wt("agent-b");
        assert!(is_valid_worktree_scope(&wt_a));
        assert_eq!(
            canonicalize_worktree_scope(&wt_a),
            canonicalize_worktree_scope(&format!("{wt_a}/")),
            "trailing slash must normalize to the same WindowKey"
        );
        #[cfg(windows)]
        assert_eq!(
            canonicalize_worktree_scope(r"\\?\C:\repo\worktrees\agent-a"),
            canonicalize_worktree_scope(r"C:\repo\worktrees\agent-a")
        );

        let mut key_a = sample_key(EnvironmentClass::Development);
        key_a.worktree_scope = Some(wt_a);
        let mut key_b = key_a.clone();
        key_b.worktree_scope = Some(wt_b);

        let (WindowAccessDecision::NeedsPrompt { prompt_id: pa, .. }, _) =
            mgr.request_access(key_a.clone(), "w1".into(), 1, false, 1_000)
        else {
            panic!("expected prompt A");
        };
        // A sibling scope on the same base identity must NOT cancel prompt A.
        let (decision_b, removal_b) =
            mgr.request_access(key_b.clone(), "w2".into(), 1, false, 1_001);
        assert!(
            matches!(decision_b, WindowAccessDecision::CooldownActive { .. }),
            "sibling scope while prompt A is pending must wait rather than evicting A"
        );
        assert!(
            removal_b.dismissed_prompt_ids.is_empty(),
            "prompt A must stay active for the user to answer"
        );
        // Declining A arms the base-key cooldown for both A and B.
        mgr.resolve_prompt_declined(&pa, 1_002)
            .expect("prompt A must remain resolvable and decline cleanly");
        let (retry_b, _) = mgr.request_access(key_b, "w3".into(), 1, false, 1_003);
        assert!(
            matches!(retry_b, WindowAccessDecision::CooldownActive { .. }),
            "base-key cooldown must block sibling scope after decline"
        );
        let (retry_a, _) = mgr.request_access(key_a, "w4".into(), 1, false, 1_004);
        assert!(
            matches!(retry_a, WindowAccessDecision::CooldownActive { .. }),
            "base-key cooldown must remain active after decline"
        );
    }
}
