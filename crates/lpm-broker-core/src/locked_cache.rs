//! Locked-screen in-memory secret cache pinned with `mlock`, enforcing strict
//! 8-project, 256-entry, and 1 MiB global LRU caps, strict project +
//! environment-class isolation, and locked-screen-only reads.

use std::collections::{BTreeMap, BTreeSet};

use lpm_broker_protocol::EnvironmentClass;
use zeroize::Zeroizing;

use crate::mlock::LockedBytes;

/// Maximum distinct `(home_digest, vault_id)` projects retained simultaneously.
pub const MAX_CACHED_PROJECTS: usize = 8;
/// Maximum total accounted bytes (keys + metadata + payloads) across all entries (1 MiB).
pub const MAX_CACHE_TOTAL_BYTES: usize = 1024 * 1024;
/// Maximum distinct entries retained globally across all cached projects.
pub const MAX_CACHE_ENTRIES: usize = 256;
/// Maximum lifetime of approval-off entries (12 h from creation and at most
/// 12 h after screen lock).
pub const APPROVAL_OFF_POST_LOCK_MAX_MS: u64 = 12 * 60 * 60 * 1_000;

/// Composite lookup key enforcing strict project + environment-class isolation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LockedCacheKey {
    pub home_digest: String,
    pub vault_id: String,
    pub environment_class: EnvironmentClass,
    pub account: String,
}

impl LockedCacheKey {
    fn project_ref(&self) -> (&str, &str) {
        (&self.home_digest, &self.vault_id)
    }

    fn metadata_bytes(&self) -> usize {
        self.home_digest
            .len()
            .saturating_add(self.vault_id.len())
            .saturating_add(self.account.len())
            .saturating_add(64)
    }
}

/// Expiry semantics for a cached entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheApprovalMode {
    /// Entry belongs to a live approval window and expires/clears with it.
    WindowBound {
        window_id: String,
        expires_at_ms: u64,
    },
    /// Project has approval-off caching enabled; expires at most 12 h from
    /// creation (and at most 12 h after screen lock), or immediately on
    /// sleep/logout/FUS/End/policy-change.
    ApprovalOff,
}

#[derive(Clone)]
struct CacheEntry {
    payload: LockedBytes,
    accounted_bytes: usize,
    mode: CacheApprovalMode,
    created_at_ms: u64,
    last_access_seq: u64,
}

/// Pure sans-IO locked-screen secret cache.
#[derive(Default)]
pub struct LockedScreenCache {
    entries: BTreeMap<LockedCacheKey, CacheEntry>,
    total_bytes: usize,
    access_seq: u64,
    screen_locked_at_ms: Option<u64>,
}

impl LockedScreenCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records that the Mac screen locked at `now_ms`.
    pub fn on_screen_lock(&mut self, now_ms: u64) {
        if self.screen_locked_at_ms.is_none() {
            self.screen_locked_at_ms = Some(now_ms);
        }
    }

    /// Records that the Mac screen unlocked.
    pub fn on_screen_unlock(&mut self) {
        self.screen_locked_at_ms = None;
    }

    /// Returns true if the screen is currently marked locked.
    #[inline]
    pub fn is_screen_locked(&self) -> bool {
        self.screen_locked_at_ms.is_some()
    }

    /// Reaps any entries that have expired under either window expiry or the
    /// 12-hour post-lock approval-off cap.
    pub fn reap_expired(&mut self, now_ms: u64) {
        let approval_off_expired = self.screen_locked_at_ms.is_some_and(|locked_at| {
            now_ms.saturating_sub(locked_at) >= APPROVAL_OFF_POST_LOCK_MAX_MS
        });

        let expired_keys: Vec<LockedCacheKey> = self
            .entries
            .iter()
            .filter(|(_, entry)| match &entry.mode {
                CacheApprovalMode::WindowBound { expires_at_ms, .. } => now_ms >= *expires_at_ms,
                CacheApprovalMode::ApprovalOff => {
                    approval_off_expired
                        || now_ms.saturating_sub(entry.created_at_ms)
                            >= APPROVAL_OFF_POST_LOCK_MAX_MS
                }
            })
            .map(|(k, _)| k.clone())
            .collect();

        for key in expired_keys {
            self.remove_entry(&key);
        }
    }

    /// Inserts or replaces a cached payload, enforcing the 8-project,
    /// 256-entry, and 1 MiB accounted-byte caps via LRU eviction.
    ///
    /// While the screen is locked, introducing a new `(home, vault, class)`
    /// scope is refused so locked-screen agents can only read previously
    /// cached scopes.
    pub fn put(
        &mut self,
        key: LockedCacheKey,
        payload: &[u8],
        mode: CacheApprovalMode,
        now_ms: u64,
    ) -> bool {
        self.reap_expired(now_ms);
        if self.is_screen_locked() {
            let scope_exists = self.entries.keys().any(|k| {
                k.home_digest == key.home_digest
                    && k.vault_id == key.vault_id
                    && k.environment_class == key.environment_class
            });
            if !scope_exists {
                return false;
            }
        }
        let accounted_bytes = key.metadata_bytes().saturating_add(payload.len());
        if accounted_bytes > MAX_CACHE_TOTAL_BYTES {
            return false;
        }
        if let CacheApprovalMode::WindowBound { expires_at_ms, .. } = mode
            && now_ms >= expires_at_ms
        {
            return false;
        }

        self.remove_entry(&key);

        let project_already_present = self
            .entries
            .keys()
            .any(|k| k.project_ref() == key.project_ref());
        let project_count = self.project_count();
        if !project_already_present && project_count >= MAX_CACHED_PROJECTS {
            let overflow = project_count + 1 - MAX_CACHED_PROJECTS;
            for _ in 0..overflow {
                if let Some((lru_home, lru_vault)) = self.least_recently_used_project() {
                    self.clear_project(&lru_home, &lru_vault);
                }
            }
        }

        while self.entries.len() >= MAX_CACHE_ENTRIES
            || self.total_bytes.saturating_add(accounted_bytes) > MAX_CACHE_TOTAL_BYTES
        {
            let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_access_seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.remove_entry(&oldest_key);
        }

        self.access_seq = self.access_seq.wrapping_add(1);
        let locked = LockedBytes::from_slice(payload);
        self.entries.insert(
            key,
            CacheEntry {
                payload: locked,
                accounted_bytes,
                mode,
                created_at_ms: now_ms,
                last_access_seq: self.access_seq,
            },
        );
        self.total_bytes = self.total_bytes.saturating_add(accounted_bytes);
        true
    }

    /// Reads a cached payload ONLY while the Mac screen is locked, returning
    /// `None` whenever unlocked, expired, or mismatched on `required_window_id`.
    pub fn get(
        &mut self,
        key: &LockedCacheKey,
        required_window_id: Option<&str>,
        now_ms: u64,
    ) -> Option<Zeroizing<Vec<u8>>> {
        if !self.is_screen_locked() {
            return None;
        }
        self.reap_expired(now_ms);
        let entry = self.entries.get_mut(key)?;
        match (&entry.mode, required_window_id) {
            (CacheApprovalMode::WindowBound { window_id, .. }, Some(req)) if window_id == req => {}
            (CacheApprovalMode::ApprovalOff, None) => {}
            _ => return None,
        }
        self.access_seq = self.access_seq.wrapping_add(1);
        entry.last_access_seq = self.access_seq;
        Some(Zeroizing::new(entry.payload.as_slice().to_vec()))
    }

    /// Clears all entries bound to `window_id`.
    pub fn clear_window(&mut self, window_id: &str) {
        let keys: Vec<LockedCacheKey> = self
            .entries
            .iter()
            .filter(|(_, entry)| {
                matches!(
                    &entry.mode,
                    CacheApprovalMode::WindowBound { window_id: wid, .. } if wid == window_id
                )
            })
            .map(|(k, _)| k.clone())
            .collect();
        for key in keys {
            self.remove_entry(&key);
        }
    }

    /// Clears all entries belonging to `(home_digest, vault_id)`.
    pub fn clear_project(&mut self, home_digest: &str, vault_id: &str) {
        let keys: Vec<LockedCacheKey> = self
            .entries
            .keys()
            .filter(|k| k.home_digest == home_digest && k.vault_id == vault_id)
            .cloned()
            .collect();
        for key in keys {
            self.remove_entry(&key);
        }
    }

    /// Clears all entries belonging to `vault_id` across all homes.
    pub fn clear_vault(&mut self, vault_id: &str) {
        let keys: Vec<LockedCacheKey> = self
            .entries
            .keys()
            .filter(|k| k.vault_id == vault_id)
            .cloned()
            .collect();
        for key in keys {
            self.remove_entry(&key);
        }
    }

    /// Wipes every cached entry immediately.
    pub fn clear_all(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
    }

    #[inline]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn project_count(&self) -> usize {
        let projects: BTreeSet<(&str, &str)> = self
            .entries
            .keys()
            .map(LockedCacheKey::project_ref)
            .collect();
        projects.len()
    }

    fn remove_entry(&mut self, key: &LockedCacheKey) {
        if let Some(removed) = self.entries.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.accounted_bytes);
        }
    }

    fn least_recently_used_project(&self) -> Option<(String, String)> {
        let mut project_max_seq: BTreeMap<(&str, &str), u64> = BTreeMap::new();
        for (k, entry) in &self.entries {
            let pid = k.project_ref();
            project_max_seq
                .entry(pid)
                .and_modify(|s| *s = (*s).max(entry.last_access_seq))
                .or_insert(entry.last_access_seq);
        }
        project_max_seq
            .into_iter()
            .min_by_key(|(_, seq)| *seq)
            .map(|((h, v), _)| (h.to_owned(), v.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(project_idx: usize, class: EnvironmentClass, account: &str) -> LockedCacheKey {
        LockedCacheKey {
            home_digest: "a".repeat(64),
            vault_id: format!("{project_idx:032x}"),
            environment_class: class,
            account: account.to_owned(),
        }
    }

    #[test]
    fn refuses_reads_while_unlocked_and_enforces_eight_project_and_one_mib_lru_caps() {
        let mut cache = LockedScreenCache::new();
        for i in 0..MAX_CACHED_PROJECTS {
            assert!(cache.put(
                key(i, EnvironmentClass::Development, "values"),
                &vec![b'x'; 1024],
                CacheApprovalMode::ApprovalOff,
                1_000,
            ));
        }
        assert_eq!(cache.project_count(), 8);

        // Unlocked reads must ALWAYS return None.
        assert!(
            cache
                .get(
                    &key(0, EnvironmentClass::Development, "values"),
                    None,
                    1_050
                )
                .is_none()
        );

        cache.on_screen_lock(1_060);
        // Touch project 0 while locked so project 1 becomes LRU.
        assert!(
            cache
                .get(
                    &key(0, EnvironmentClass::Development, "values"),
                    None,
                    1_100
                )
                .is_some()
        );

        // Introducing a brand-new project or class while screen is locked is refused.
        assert!(!cache.put(
            key(8, EnvironmentClass::Development, "values"),
            &vec![b'y'; 1024],
            CacheApprovalMode::ApprovalOff,
            1_150,
        ));

        // Unlocking allows inserting a 9th project, evicting project 1 (LRU) while keeping project 0.
        cache.on_screen_unlock();
        assert!(cache.put(
            key(8, EnvironmentClass::Development, "values"),
            &vec![b'y'; 1024],
            CacheApprovalMode::ApprovalOff,
            1_200,
        ));
        assert_eq!(cache.project_count(), 8);
        cache.on_screen_lock(1_250);
        assert!(
            cache
                .get(
                    &key(1, EnvironmentClass::Development, "values"),
                    None,
                    1_300
                )
                .is_none()
        );
        assert!(
            cache
                .get(
                    &key(0, EnvironmentClass::Development, "values"),
                    None,
                    1_300
                )
                .is_some()
        );

        // Unlocking and inserting a 900 KiB blob forces LRU byte eviction to stay <= 1 MiB.
        cache.on_screen_unlock();
        assert!(cache.put(
            key(0, EnvironmentClass::Production, "big"),
            &vec![b'z'; 900 * 1024],
            CacheApprovalMode::ApprovalOff,
            1_400,
        ));
        assert!(cache.total_bytes() <= MAX_CACHE_TOTAL_BYTES);

        // Single entry larger than 1 MiB is rejected cleanly.
        assert!(!cache.put(
            key(0, EnvironmentClass::Production, "oversize"),
            &vec![0u8; MAX_CACHE_TOTAL_BYTES + 1],
            CacheApprovalMode::ApprovalOff,
            1_500,
        ));
    }

    #[test]
    fn expires_approval_off_entries_twelve_hours_after_lock_and_isolates_classes() {
        let mut cache = LockedScreenCache::new();
        let dev = key(1, EnvironmentClass::Development, "values");
        let prod = key(1, EnvironmentClass::Production, "values");
        assert!(cache.put(
            dev.clone(),
            b"dev-only",
            CacheApprovalMode::ApprovalOff,
            1_000,
        ));

        cache.on_screen_lock(2_000);
        assert!(cache.get(&prod, None, 2_000).is_none());
        assert!(
            cache
                .get(&dev, None, 1_000 + APPROVAL_OFF_POST_LOCK_MAX_MS - 1)
                .is_some()
        );
        assert!(
            cache
                .get(&dev, None, 1_000 + APPROVAL_OFF_POST_LOCK_MAX_MS)
                .is_none()
        );
    }
}
