//! Locked-screen in-memory secret cache with strict 8-project and 1 MiB global
//! LRU eviction caps, per-project & per-environment-class isolation, and
//! `Zeroizing` wiping on every eviction or invalidation.

use std::collections::{BTreeMap, BTreeSet};

use lpm_broker_protocol::EnvironmentClass;
use zeroize::Zeroizing;

/// Maximum distinct `(home_digest, vault_id)` projects retained simultaneously.
pub const MAX_CACHED_PROJECTS: usize = 8;
/// Maximum total payload bytes retained across all cached entries (1 MiB).
pub const MAX_CACHE_TOTAL_BYTES: usize = 1024 * 1024;
/// Maximum time approval-off entries stay usable after the screen locks (12 h).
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
    fn project_id(&self) -> (String, String) {
        (self.home_digest.clone(), self.vault_id.clone())
    }
}

/// Expiry semantics for a cached entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheApprovalMode {
    /// Entry belongs to an approval window and expires with that window.
    WindowBound {
        window_id: String,
        expires_at_ms: u64,
    },
    /// Project has approval-off caching enabled; expires 12 h after screen lock
    /// or immediately on sleep/logout/FUS/End/policy-change.
    ApprovalOff,
}

#[derive(Clone)]
struct CacheEntry {
    payload: Zeroizing<Vec<u8>>,
    mode: CacheApprovalMode,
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
                CacheApprovalMode::ApprovalOff => approval_off_expired,
            })
            .map(|(k, _)| k.clone())
            .collect();

        for key in expired_keys {
            self.remove_entry(&key);
        }
    }

    /// Inserts or replaces a cached payload, enforcing the 1 MiB global byte cap
    /// and 8-project global cap via LRU eviction.
    ///
    /// Returns `false` if `payload.len() > MAX_CACHE_TOTAL_BYTES` or the entry
    /// is already expired at `now_ms`.
    pub fn put(
        &mut self,
        key: LockedCacheKey,
        payload: Zeroizing<Vec<u8>>,
        mode: CacheApprovalMode,
        now_ms: u64,
    ) -> bool {
        self.reap_expired(now_ms);
        if payload.len() > MAX_CACHE_TOTAL_BYTES {
            return false;
        }
        if let CacheApprovalMode::WindowBound { expires_at_ms, .. } = mode
            && now_ms >= expires_at_ms
        {
            return false;
        }

        // Remove any previous version of this exact key first.
        self.remove_entry(&key);

        // Enforce 8-project cap before inserting a new project.
        let target_project = key.project_id();
        let existing_projects = self.distinct_projects();
        if !existing_projects.contains(&target_project)
            && existing_projects.len() >= MAX_CACHED_PROJECTS
        {
            let overflow = existing_projects.len() + 1 - MAX_CACHED_PROJECTS;
            for _ in 0..overflow {
                if let Some(lru_project) = self.least_recently_used_project() {
                    self.clear_project(&lru_project.0, &lru_project.1);
                }
            }
        }

        // Enforce 1 MiB global byte cap via LRU entry eviction.
        while self.total_bytes.saturating_add(payload.len()) > MAX_CACHE_TOTAL_BYTES {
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
        let len = payload.len();
        self.entries.insert(
            key,
            CacheEntry {
                payload,
                mode,
                last_access_seq: self.access_seq,
            },
        );
        self.total_bytes = self.total_bytes.saturating_add(len);
        true
    }

    /// Reads a cached payload if present and unexpired, updating LRU recency.
    pub fn get(&mut self, key: &LockedCacheKey, now_ms: u64) -> Option<Zeroizing<Vec<u8>>> {
        self.reap_expired(now_ms);
        let entry = self.entries.get_mut(key)?;
        self.access_seq = self.access_seq.wrapping_add(1);
        entry.last_access_seq = self.access_seq;
        Some(entry.payload.clone())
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

    /// Wipes every cached entry immediately (sleep, logout, FUS, End all, policy change).
    pub fn clear_all(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
    }

    #[inline]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn project_count(&self) -> usize {
        self.distinct_projects().len()
    }

    fn remove_entry(&mut self, key: &LockedCacheKey) {
        if let Some(removed) = self.entries.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.payload.len());
        }
    }

    fn distinct_projects(&self) -> BTreeSet<(String, String)> {
        self.entries
            .keys()
            .map(LockedCacheKey::project_id)
            .collect()
    }

    fn least_recently_used_project(&self) -> Option<(String, String)> {
        let mut project_max_seq: BTreeMap<(String, String), u64> = BTreeMap::new();
        for (k, entry) in &self.entries {
            let pid = k.project_id();
            project_max_seq
                .entry(pid)
                .and_modify(|s| *s = (*s).max(entry.last_access_seq))
                .or_insert(entry.last_access_seq);
        }
        project_max_seq
            .into_iter()
            .min_by_key(|(_, seq)| *seq)
            .map(|(pid, _)| pid)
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
    fn enforces_eight_project_lru_cap_and_one_mib_byte_cap() {
        let mut cache = LockedScreenCache::new();
        for i in 0..MAX_CACHED_PROJECTS {
            assert!(cache.put(
                key(i, EnvironmentClass::Development, "values"),
                Zeroizing::new(vec![b'x'; 1024]),
                CacheApprovalMode::ApprovalOff,
                1_000,
            ));
        }
        assert_eq!(cache.project_count(), 8);

        // Touch project 0 so project 1 becomes LRU.
        assert!(
            cache
                .get(&key(0, EnvironmentClass::Development, "values"), 1_100)
                .is_some()
        );

        // Inserting 9th project evicts project 1 (LRU), preserving project 0.
        assert!(cache.put(
            key(8, EnvironmentClass::Development, "values"),
            Zeroizing::new(vec![b'y'; 1024]),
            CacheApprovalMode::ApprovalOff,
            1_200,
        ));
        assert_eq!(cache.project_count(), 8);
        assert!(
            cache
                .get(&key(1, EnvironmentClass::Development, "values"), 1_300)
                .is_none()
        );
        assert!(
            cache
                .get(&key(0, EnvironmentClass::Development, "values"), 1_300)
                .is_some()
        );

        // Inserting a 900 KiB blob forces LRU byte eviction to stay <= 1 MiB.
        assert!(cache.put(
            key(0, EnvironmentClass::Production, "big"),
            Zeroizing::new(vec![b'z'; 900 * 1024]),
            CacheApprovalMode::ApprovalOff,
            1_400,
        ));
        assert!(cache.total_bytes() <= MAX_CACHE_TOTAL_BYTES);

        // Single entry larger than 1 MiB is rejected cleanly.
        assert!(!cache.put(
            key(0, EnvironmentClass::Production, "oversize"),
            Zeroizing::new(vec![0u8; MAX_CACHE_TOTAL_BYTES + 1]),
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
            Zeroizing::new(b"dev-only".to_vec()),
            CacheApprovalMode::ApprovalOff,
            1_000,
        ));
        assert!(cache.get(&prod, 1_000).is_none());

        cache.on_screen_lock(2_000);
        assert!(
            cache
                .get(&dev, 2_000 + APPROVAL_OFF_POST_LOCK_MAX_MS - 1)
                .is_some()
        );
        assert!(
            cache
                .get(&dev, 2_000 + APPROVAL_OFF_POST_LOCK_MAX_MS)
                .is_none()
        );
    }
}
