//! Compact binary index for warm virtual-store link reuse on Unix and Windows.
//!
//! Stores verified `(graph_key_digest -> source_sri_hash, deps_hash,
//! dep_dirs_fingerprint, package.json stamp, pkg_dir stamp, sidecar stamp,
//! capture timestamp, flags)` records at `<v2_root>/warm-link-index.bin`.
//!
//! On warm installs under `ObjectIntegrityPolicy::Source` (with source analysis
//! disabled), `Store::try_warm_link_hit` validates `pkg_dir`, `package.json`,
//! `.lpm-link-meta.json`, and the dependency parent directories via
//! `symlink_metadata` stamps (plus `objects/<sri>` existence) without reading
//! or JSON-parsing sidecars or walking every dependency symlink.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::graph_key::GraphKey;
use super::link_meta::LINK_META_SCHEMA_VERSION;
use super::store::{DepLink, LINK_NODE_MODULES, link_entry_package_dir};

const WARM_INDEX_MAGIC: &[u8; 8] = b"LPMWLI04";
pub(crate) const WARM_INDEX_FILENAME: &str = "warm-link-index.bin";
const WARM_INDEX_LOCK_FILENAME: &str = "warm-link-index.lock";
const WARM_INDEX_HEADER_BYTES: usize = 16;
const WARM_INDEX_MAX_ENTRIES: usize = 38_000;
const STAMP_BYTES: usize = 8 + 8 + 4 + 8 + 4 + 8 + 16;
const RECORD_BYTES: usize = 32 + 32 + 32 + 16 + STAMP_BYTES * 5 + 8 + 4 + 1;
const WARM_INDEX_MAX_BYTES: u64 =
    (WARM_INDEX_HEADER_BYTES + WARM_INDEX_MAX_ENTRIES * RECORD_BYTES) as u64;
const RACILY_CLEAN_WINDOW_NANOS: i128 = 2_000_000_000;
const WARM_INDEX_LOCK_TIMEOUT: Duration = Duration::from_millis(500);

/// Flag bit indicating this link entry itself holds the direct-renamed object
/// (`objects/<sri>` was moved into `links/<key>/node_modules/<pkg>`) and
/// `object_record_stamp` pins `objects/.lpm-object-meta/<sri>.json`.
pub(crate) const FLAG_SELF_ADOPTED: u8 = 1 << 0;
/// Flag bit indicating `TreeSnapshot` is embedded inside `.lpm-link-meta.json`
/// (no separate `.lpm-tree-snapshot.json` file exists, so `sidecar_stamp` pins
/// both sidecar and snapshot and `snapshot_stamp` is `FileStamp::ZERO`).
pub(crate) const FLAG_EMBEDDED_SNAPSHOT: u8 = 1 << 1;
/// Flag bit indicating this record was captured at the end of a cold install on
/// a fine-grained unforgeable `ctime` volume (Linux 6.13+ `FS_MGTIME` or macOS
/// APFS) where every recorded `ctime` was strictly `< captured_at`. Only
/// accepted on lookup when the active volume still trusts fine `ctime` guards.
pub(crate) const FLAG_FINE_CTIME_CAPTURED: u8 = 1 << 2;
const KNOWN_FLAGS_MASK: u8 = FLAG_SELF_ADOPTED | FLAG_EMBEDDED_SNAPSHOT | FLAG_FINE_CTIME_CAPTURED;

const _: () = assert!(WARM_INDEX_MAX_BYTES <= 16 * 1024 * 1024);

fn rules_tag() -> [u8; 4] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"lpm-warm-rules-v3\0");
    hasher.update(lpm_security::INSTALL_SCRIPT_RULES.as_bytes());
    hasher.update(b"\0");
    hasher.update(&LINK_META_SCHEMA_VERSION.to_le_bytes());
    let digest = hasher.finalize();
    [
        digest.as_bytes()[0],
        digest.as_bytes()[1],
        digest.as_bytes()[2],
        digest.as_bytes()[3],
    ]
}

/// Fast identity hasher for pre-hashed 32-byte BLAKE3 digests.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct DigestBuildHasher;

pub(crate) struct DigestHasher(u64);

impl BuildHasher for DigestBuildHasher {
    type Hasher = DigestHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        DigestHasher(0)
    }
}

impl Hasher for DigestHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        if bytes.len() >= 8 {
            self.0 = u64::from_le_bytes(bytes[..8].try_into().unwrap_or([0; 8]));
        } else {
            let mut acc = self.0;
            for &b in bytes {
                acc = acc.rotate_left(8) ^ u64::from(b);
            }
            self.0 = acc;
        }
    }
}

type DigestMap<V> = HashMap<[u8; 32], V, DigestBuildHasher>;
type DigestSet = HashSet<[u8; 32], DigestBuildHasher>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileStamp {
    pub(crate) size: u64,
    pub(crate) mtime_secs: i64,
    pub(crate) ctime_secs: i64,
    pub(crate) dev: u64,
    pub(crate) ino_lo: u64,
    #[cfg(not(unix))]
    pub(crate) ino_hi: u64,
    pub(crate) mtime_nanos: u32,
    pub(crate) ctime_nanos: u32,
}

impl FileStamp {
    pub(crate) const ZERO: Self = Self {
        size: 0,
        mtime_secs: 0,
        ctime_secs: 0,
        dev: 0,
        ino_lo: 0,
        #[cfg(not(unix))]
        ino_hi: 0,
        mtime_nanos: 0,
        ctime_nanos: 0,
    };

    #[cfg(not(windows))]
    pub(crate) fn from_file_metadata(meta: &std::fs::Metadata) -> Option<Self> {
        if lpm_common::is_symlink_or_junction(meta) || !meta.is_file() {
            return None;
        }
        Self::from_metadata_inner(meta, meta.len())
    }

    #[cfg(not(windows))]
    pub(crate) fn from_dir_metadata(meta: &std::fs::Metadata) -> Option<Self> {
        if lpm_common::is_symlink_or_junction(meta) || !meta.is_dir() {
            return None;
        }
        Self::from_metadata_inner(meta, 0)
    }

    /// Capture a regular-file stamp directly from `path` without following
    /// links. On Windows this opens the path with `FILE_READ_ATTRIBUTES` to
    /// collect `LastWriteTime`, `ChangeTime`, `VolumeSerialNumber`, and
    /// `FILE_ID_128` (returning `None` on FAT32/exFAT where `ChangeTime` is
    /// absent).
    pub(crate) fn from_file_path(path: &Path) -> Option<Self> {
        #[cfg(windows)]
        {
            lpm_common::windows_regular_file_stamp_from_path(path)
                .and_then(Self::from_windows_stamp)
        }
        #[cfg(not(windows))]
        {
            let meta = std::fs::symlink_metadata(path).ok()?;
            Self::from_file_metadata(&meta)
        }
    }

    /// Capture a directory stamp directly from `path` without following links.
    pub(crate) fn from_dir_path(path: &Path) -> Option<Self> {
        #[cfg(windows)]
        {
            lpm_common::windows_dir_stamp_from_path(path).and_then(Self::from_windows_stamp)
        }
        #[cfg(not(windows))]
        {
            let meta = std::fs::symlink_metadata(path).ok()?;
            Self::from_dir_metadata(&meta)
        }
    }

    #[cfg(windows)]
    pub(crate) fn from_windows_stamp(stamp: lpm_common::WindowsFileStamp) -> Option<Self> {
        if stamp.ctime_ns == 0 || (stamp.identity.volume == 0 && stamp.identity.file_id == 0) {
            return None;
        }
        let mtime_secs = i64::try_from(stamp.mtime_ns / 1_000_000_000).ok()?;
        let mtime_nanos = (stamp.mtime_ns % 1_000_000_000) as u32;
        let ctime_secs = i64::try_from(stamp.ctime_ns / 1_000_000_000).ok()?;
        let ctime_nanos = (stamp.ctime_ns % 1_000_000_000) as u32;
        Some(Self {
            size: stamp.len,
            mtime_secs,
            ctime_secs,
            dev: stamp.identity.volume,
            ino_lo: stamp.identity.file_id as u64,
            #[cfg(not(unix))]
            ino_hi: (stamp.identity.file_id >> 64) as u64,
            mtime_nanos,
            ctime_nanos,
        })
    }

    #[cfg(unix)]
    #[allow(clippy::unnecessary_cast)]
    pub(crate) fn from_unix_stat_file(st: &libc::stat) -> Option<Self> {
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return None;
        }
        Self::from_unix_stat_inner(st, u64::try_from(st.st_size).ok()?)
    }

    #[cfg(unix)]
    #[allow(clippy::unnecessary_cast)]
    pub(crate) fn from_unix_stat_dir(st: &libc::stat) -> Option<Self> {
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return None;
        }
        Self::from_unix_stat_inner(st, 0)
    }

    #[cfg(unix)]
    #[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
    fn from_unix_stat_inner(st: &libc::stat, size: u64) -> Option<Self> {
        Some(Self {
            size,
            mtime_secs: st.st_mtime as i64,
            ctime_secs: st.st_ctime as i64,
            dev: u64::try_from(st.st_dev).ok()?,
            ino_lo: u64::try_from(st.st_ino).ok()?,
            mtime_nanos: u32::try_from(st.st_mtime_nsec).unwrap_or(0),
            ctime_nanos: u32::try_from(st.st_ctime_nsec).unwrap_or(0),
        })
    }

    #[cfg(not(windows))]
    fn from_metadata_inner(meta: &std::fs::Metadata, size: u64) -> Option<Self> {
        let modified = meta.modified().ok()?;
        let (mtime_secs, mtime_nanos) = system_time_parts(modified)?;
        #[cfg(unix)]
        let (ctime_secs, ctime_nanos, dev, ino_lo) = {
            use std::os::unix::fs::MetadataExt as _;
            (
                meta.ctime(),
                u32::try_from(meta.ctime_nsec()).unwrap_or(0),
                meta.dev(),
                meta.ino(),
            )
        };
        #[cfg(not(unix))]
        let (ctime_secs, ctime_nanos, dev, ino_lo) = (0, 0, 0, 0u64);
        Some(Self {
            size,
            mtime_secs,
            ctime_secs,
            dev,
            ino_lo,
            #[cfg(not(unix))]
            ino_hi: 0,
            mtime_nanos,
            ctime_nanos,
        })
    }

    #[inline]
    pub(crate) fn ctime_nanos_i128(&self) -> i128 {
        i128::from(self.ctime_secs) * 1_000_000_000 + i128::from(self.ctime_nanos)
    }

    #[inline]
    pub(crate) fn latest_change_nanos(&self) -> i128 {
        let mtime_ns = i128::from(self.mtime_secs) * 1_000_000_000 + i128::from(self.mtime_nanos);
        if self.ctime_secs != 0 || self.ctime_nanos != 0 {
            mtime_ns.max(self.ctime_nanos_i128())
        } else {
            mtime_ns
        }
    }

    #[inline]
    pub(crate) fn ino_u128(&self) -> u128 {
        #[cfg(unix)]
        {
            u128::from(self.ino_lo)
        }
        #[cfg(not(unix))]
        {
            u128::from(self.ino_lo) | (u128::from(self.ino_hi) << 64)
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&self.mtime_secs.to_le_bytes());
        out.extend_from_slice(&self.mtime_nanos.to_le_bytes());
        out.extend_from_slice(&self.ctime_secs.to_le_bytes());
        out.extend_from_slice(&self.ctime_nanos.to_le_bytes());
        out.extend_from_slice(&self.dev.to_le_bytes());
        out.extend_from_slice(&self.ino_u128().to_le_bytes());
    }

    fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
            let end = pos.checked_add(n)?;
            let slice = bytes.get(*pos..end)?;
            *pos = end;
            Some(slice)
        };
        let size = u64::from_le_bytes(take(pos, 8)?.try_into().ok()?);
        let mtime_secs = i64::from_le_bytes(take(pos, 8)?.try_into().ok()?);
        let mtime_nanos = u32::from_le_bytes(take(pos, 4)?.try_into().ok()?);
        let ctime_secs = i64::from_le_bytes(take(pos, 8)?.try_into().ok()?);
        let ctime_nanos = u32::from_le_bytes(take(pos, 4)?.try_into().ok()?);
        let dev = u64::from_le_bytes(take(pos, 8)?.try_into().ok()?);
        let ino = u128::from_le_bytes(take(pos, 16)?.try_into().ok()?);
        #[cfg(unix)]
        if (ino >> 64) != 0 {
            return None;
        }
        Some(Self {
            size,
            mtime_secs,
            ctime_secs,
            dev,
            ino_lo: ino as u64,
            #[cfg(not(unix))]
            ino_hi: (ino >> 64) as u64,
            mtime_nanos,
            ctime_nanos,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WarmLinkRecord {
    pub(crate) source_sri_hash: [u8; 32],
    pub(crate) deps_hash: [u8; 32],
    pub(crate) dep_dirs_fingerprint: [u8; 16],
    pub(crate) pkg_json_stamp: FileStamp,
    pub(crate) pkg_dir_stamp: FileStamp,
    pub(crate) sidecar_stamp: FileStamp,
    pub(crate) snapshot_stamp: FileStamp,
    pub(crate) object_record_stamp: FileStamp,
    pub(crate) captured_at_secs: i64,
    pub(crate) captured_at_nanos: u32,
    pub(crate) flags: u8,
}

impl WarmLinkRecord {
    #[inline]
    pub(crate) fn is_self_adopted(&self) -> bool {
        (self.flags & FLAG_SELF_ADOPTED) != 0
    }

    #[inline]
    pub(crate) fn is_embedded_snapshot(&self) -> bool {
        (self.flags & FLAG_EMBEDDED_SNAPSHOT) != 0
    }

    #[inline]
    pub(crate) fn is_fine_ctime_captured(&self) -> bool {
        (self.flags & FLAG_FINE_CTIME_CAPTURED) != 0
    }

    #[inline]
    pub(crate) fn captured_at_unix_nanos(&self) -> i128 {
        i128::from(self.captured_at_secs) * 1_000_000_000 + i128::from(self.captured_at_nanos)
    }

    #[inline]
    pub(crate) fn max_recorded_change_nanos(&self) -> i128 {
        let base = self
            .pkg_json_stamp
            .latest_change_nanos()
            .max(self.pkg_dir_stamp.latest_change_nanos());
        if self.is_self_adopted() {
            base.max(self.object_record_stamp.latest_change_nanos())
        } else {
            base
        }
    }

    /// Maximum kernel-managed `ctime` across the content-identifying stamps
    /// (`pkg_json`, `pkg_dir`, and `object_record` when self-adopted). Excludes
    /// `sidecar_stamp` and `snapshot_stamp` because `touch_on_disk` refreshes
    /// `sidecar_stamp` in place after the touch cooldown.
    #[inline]
    pub(crate) fn max_recorded_ctime_nanos(&self) -> i128 {
        let base = self
            .pkg_json_stamp
            .ctime_nanos_i128()
            .max(self.pkg_dir_stamp.ctime_nanos_i128());
        if self.is_self_adopted() {
            base.max(self.object_record_stamp.ctime_nanos_i128())
        } else {
            base
        }
    }

    /// True iff no unknown flag bits are set, `captured <= now_nanos`, and
    /// either:
    /// - standard record: captured at least `RACILY_CLEAN_WINDOW_NANOS` after
    ///   its own recorded stamps and observed dep-dir timestamps, or
    /// - `FLAG_FINE_CTIME_CAPTURED`: `fine_ctime_trusted` is true (active
    ///   volume has fine-grained unforgeable `ctime` and clone guards are not
    ///   distrusted) and every recorded/observed `ctime` is strictly `< captured`.
    #[inline]
    pub(crate) fn is_non_racy_at_lookup(
        &self,
        observed_dep_dirs_max_change: i128,
        observed_dep_dirs_max_ctime: i128,
        now_nanos: i128,
        fine_ctime_trusted: bool,
    ) -> bool {
        if (self.flags & !KNOWN_FLAGS_MASK) != 0 {
            return false;
        }
        let captured = self.captured_at_unix_nanos();
        if captured > now_nanos {
            return false;
        }
        if self.is_fine_ctime_captured() {
            if !fine_ctime_trusted {
                return false;
            }
            let max_ctime = self
                .max_recorded_ctime_nanos()
                .max(observed_dep_dirs_max_ctime);
            return max_ctime > 0 && max_ctime < captured;
        }
        let latest = self
            .max_recorded_change_nanos()
            .max(observed_dep_dirs_max_change);
        captured.saturating_sub(latest) >= RACILY_CLEAN_WINDOW_NANOS
    }

    #[inline]
    fn same_content_identity(&self, other: &Self) -> bool {
        self.pkg_dir_stamp == other.pkg_dir_stamp
            && self.pkg_json_stamp == other.pkg_json_stamp
            && self.snapshot_stamp == other.snapshot_stamp
            && self.object_record_stamp == other.object_record_stamp
            && (self.flags & !FLAG_FINE_CTIME_CAPTURED) == (other.flags & !FLAG_FINE_CTIME_CAPTURED)
    }

    pub(crate) fn sidecar_mtime(&self) -> Option<SystemTime> {
        if self.sidecar_stamp.mtime_secs == 0 && self.sidecar_stamp.mtime_nanos == 0 {
            return None;
        }
        system_time_from_parts(
            self.sidecar_stamp.mtime_secs,
            self.sidecar_stamp.mtime_nanos,
        )
    }
}

pub(crate) struct WarmLinkIndex {
    path: PathBuf,
    lock_path: PathBuf,
    entries: DigestMap<WarmLinkRecord>,
    /// Lazily populated only for keys mutated since load/last flush so
    /// read-only warm installs avoid cloning the entire `entries` map.
    overwritten_baselines: DigestMap<Option<WarmLinkRecord>>,
    pending_inserts: DigestMap<WarmLinkRecord>,
    pending_updates: DigestMap<(WarmLinkRecord, WarmLinkRecord)>,
    pending_removals: DigestSet,
    dirty: bool,
    enabled: bool,
}

impl WarmLinkIndex {
    pub(crate) fn load(store_root: &Path) -> Self {
        let enabled = !warm_index_disabled_by_env();
        let path = store_root.join(WARM_INDEX_FILENAME);
        let lock_path = store_root.join(WARM_INDEX_LOCK_FILENAME);
        let entries = if enabled {
            lpm_common::read_file_capped_unlinked(&path, WARM_INDEX_MAX_BYTES)
                .ok()
                .and_then(|(bytes, _)| decode_warm_index(&bytes))
                .unwrap_or_default()
        } else {
            DigestMap::default()
        };
        Self {
            path,
            lock_path,
            entries,
            overwritten_baselines: DigestMap::default(),
            pending_inserts: DigestMap::default(),
            pending_updates: DigestMap::default(),
            pending_removals: DigestSet::default(),
            dirty: false,
            enabled,
        }
    }

    #[inline]
    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        !self.enabled || self.entries.is_empty()
    }

    #[inline]
    pub(crate) fn contains_key(&self, key: &[u8; 32]) -> bool {
        self.enabled && self.entries.contains_key(key)
    }

    #[inline]
    pub(crate) fn get(&self, key: &[u8; 32]) -> Option<WarmLinkRecord> {
        if !self.enabled {
            return None;
        }
        self.entries.get(key).copied()
    }

    pub(crate) fn insert(&mut self, key: [u8; 32], record: WarmLinkRecord) {
        if !self.enabled {
            return;
        }
        if self.entries.get(&key) == Some(&record) {
            return;
        }
        self.overwritten_baselines
            .entry(key)
            .or_insert_with(|| self.entries.get(&key).copied());
        evict_if_full(
            &mut self.entries,
            Some(&mut self.overwritten_baselines),
            &key,
        );
        self.entries.insert(key, record);
        self.pending_removals.remove(&key);
        self.pending_updates.remove(&key);
        self.pending_inserts.insert(key, record);
        self.dirty = true;
    }

    /// Stage an in-place refresh (such as a post-touch `sidecar_stamp` update)
    /// that only applies on flush if disk still holds `expected_old`, so a
    /// delayed writer can never resurrect a tombstoned key.
    pub(crate) fn update_existing(
        &mut self,
        key: [u8; 32],
        expected_old: WarmLinkRecord,
        updated: WarmLinkRecord,
    ) {
        if !self.enabled || expected_old == updated {
            return;
        }
        if self.pending_removals.contains(&key) || self.entries.get(&key) != Some(&expected_old) {
            return;
        }
        self.entries.insert(key, updated);
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.pending_inserts.entry(key)
        {
            e.insert(updated);
        } else {
            let base = self
                .pending_updates
                .get(&key)
                .map_or(expected_old, |(orig, _)| *orig);
            self.pending_updates.insert(key, (base, updated));
        }
        self.dirty = true;
    }

    pub(crate) fn remove(&mut self, key: &[u8; 32]) {
        self.overwritten_baselines
            .entry(*key)
            .or_insert_with(|| self.entries.get(key).copied());
        self.pending_inserts.remove(key);
        self.pending_updates.remove(key);
        self.pending_removals.insert(*key);
        self.entries.remove(key);
        self.dirty = true;
    }

    pub(crate) fn apply_pending_removals(&mut self, keys: &[[u8; 32]]) {
        for key in keys {
            self.remove(key);
        }
    }

    pub(crate) fn has_pending_removal(&self, key: &[u8; 32]) -> bool {
        self.pending_removals.contains(key)
    }

    pub(crate) fn take_flush_snapshot(&mut self) -> Option<WarmLinkFlushSnapshot> {
        if !self.enabled
            || (!self.dirty
                && self.pending_inserts.is_empty()
                && self.pending_updates.is_empty()
                && self.pending_removals.is_empty())
        {
            return None;
        }
        let pending_inserts = std::mem::take(&mut self.pending_inserts);
        let pending_updates = std::mem::take(&mut self.pending_updates);
        let pending_removals = std::mem::take(&mut self.pending_removals);
        let overwritten_baselines = std::mem::take(&mut self.overwritten_baselines);
        self.dirty = false;
        Some(WarmLinkFlushSnapshot {
            path: self.path.clone(),
            lock_path: self.lock_path.clone(),
            pending_inserts,
            pending_updates,
            pending_removals,
            overwritten_baselines,
        })
    }

    pub(crate) fn finish_flush_snapshot(&mut self, merged: DigestMap<WarmLinkRecord>) {
        // Re-apply any concurrent local edits made while the disk flush ran
        // outside the RwLock, keeping in-memory state consistent with disk.
        self.overwritten_baselines.clear();
        for &key in &self.pending_removals {
            self.overwritten_baselines
                .insert(key, merged.get(&key).copied());
        }
        for &key in self.pending_inserts.keys() {
            self.overwritten_baselines
                .entry(key)
                .or_insert_with(|| merged.get(&key).copied());
        }
        let mut next = merged;
        for key in &self.pending_removals {
            next.remove(key);
        }
        let mut stale_updates = Vec::new();
        for (&key, &(expected_old, updated)) in &self.pending_updates {
            if next.get(&key) == Some(&expected_old) {
                next.insert(key, updated);
            } else {
                stale_updates.push(key);
            }
        }
        for key in stale_updates {
            self.pending_updates.remove(&key);
        }
        for (&key, &record) in &self.pending_inserts {
            next.insert(key, record);
        }
        self.entries = next;
    }

    pub(crate) fn restore_failed_flush_snapshot(&mut self, snapshot: WarmLinkFlushSnapshot) {
        // Overwrite with the original pre-flush baselines (including `None` for
        // keys that did not exist before the failed flush) so subsequent edits
        // or retries never mistake an uncommitted local insert for a disk baseline.
        for (key, baseline) in snapshot.overwritten_baselines {
            self.overwritten_baselines.insert(key, baseline);
        }
        for key in snapshot.pending_removals {
            if !self.pending_inserts.contains_key(&key) {
                self.pending_removals.insert(key);
                self.pending_updates.remove(&key);
                self.entries.remove(&key);
            }
        }
        for (key, (orig, updated)) in snapshot.pending_updates {
            if !self.pending_removals.contains(&key) && !self.pending_inserts.contains_key(&key) {
                self.pending_updates
                    .entry(key)
                    .and_modify(|(existing_orig, _)| *existing_orig = orig)
                    .or_insert((orig, updated));
            }
        }
        for (key, record) in snapshot.pending_inserts {
            if !self.pending_removals.contains(&key) {
                if let Some((_, newer)) = self.pending_updates.remove(&key) {
                    self.pending_inserts.insert(key, newer);
                } else {
                    self.pending_inserts.entry(key).or_insert(record);
                }
            }
        }
        self.dirty = true;
    }

    #[cfg(test)]
    pub(crate) fn flush(&mut self) {
        if let Some(snapshot) = self.take_flush_snapshot() {
            match snapshot.flush_to_disk() {
                Ok(merged) => self.finish_flush_snapshot(merged),
                Err(snapshot) => self.restore_failed_flush_snapshot(*snapshot),
            }
        }
    }

    /// Apply tombstone removals directly to an existing on-disk index without
    /// creating a new index or lock file when no index exists yet.
    pub(crate) fn flush_removals_if_exists(store_root: &Path, keys: &[[u8; 32]]) {
        if keys.is_empty() {
            return;
        }
        let path = store_root.join(WARM_INDEX_FILENAME);
        if !std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_file()) {
            return;
        }
        let lock_path = store_root.join(WARM_INDEX_LOCK_FILENAME);
        let Ok(Some(_guard)) = lpm_common::acquire_single_file_exclusive_lock_within(
            &lock_path,
            WARM_INDEX_LOCK_TIMEOUT,
        ) else {
            return;
        };
        let Some(mut merged) = lpm_common::read_file_capped_unlinked(&path, WARM_INDEX_MAX_BYTES)
            .ok()
            .and_then(|(bytes, _)| decode_warm_index(&bytes))
        else {
            return;
        };
        let mut changed = false;
        for key in keys {
            if merged.remove(key).is_some() {
                changed = true;
            }
        }
        if !changed {
            return;
        }
        let encoded = encode_warm_index(&merged);
        let _ = lpm_common::write_file_atomic_with_options(
            &path,
            encoded,
            lpm_common::AtomicWriteOptions::new().owner_only(),
        );
    }
}

pub(crate) struct WarmLinkFlushSnapshot {
    path: PathBuf,
    lock_path: PathBuf,
    pending_inserts: DigestMap<WarmLinkRecord>,
    pending_updates: DigestMap<(WarmLinkRecord, WarmLinkRecord)>,
    pending_removals: HashSet<[u8; 32], DigestBuildHasher>,
    overwritten_baselines: DigestMap<Option<WarmLinkRecord>>,
}

impl WarmLinkFlushSnapshot {
    pub(crate) fn flush_to_disk(self) -> Result<DigestMap<WarmLinkRecord>, Box<Self>> {
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        // Serialize read-merge-write across concurrent processes/workspace
        // members with a bounded timeout so a suspended holder never hangs install.
        let Ok(Some(_guard)) = lpm_common::acquire_single_file_exclusive_lock_within(
            &self.lock_path,
            WARM_INDEX_LOCK_TIMEOUT,
        ) else {
            return Err(Box::new(self));
        };
        let mut merged = lpm_common::read_file_capped_unlinked(&self.path, WARM_INDEX_MAX_BYTES)
            .ok()
            .and_then(|(bytes, _)| decode_warm_index(&bytes))
            .unwrap_or_default();
        let mut changed = false;
        for key in &self.pending_removals {
            if merged.remove(key).is_some() {
                changed = true;
            }
        }
        for (&key, &(expected_old, updated)) in &self.pending_updates {
            if merged.get(&key) == Some(&expected_old) {
                merged.insert(key, updated);
                changed = true;
            }
        }
        for (&key, &record) in &self.pending_inserts {
            if let Some(existing) = merged.get(&key) {
                if *existing != record
                    && record.captured_at_unix_nanos() >= existing.captured_at_unix_nanos()
                {
                    merged.insert(key, record);
                    changed = true;
                }
            } else if self
                .overwritten_baselines
                .get(&key)
                .and_then(Option::as_ref)
                .is_some_and(|base| base.same_content_identity(&record))
            {
                // Another writer tombstoned this exact version on disk after we loaded it.
                continue;
            } else {
                evict_if_full(&mut merged, None, &key);
                merged.insert(key, record);
                changed = true;
            }
        }
        if !changed {
            return Ok(merged);
        }
        let encoded = encode_warm_index(&merged);
        if lpm_common::write_file_atomic_with_options(
            &self.path,
            encoded,
            lpm_common::AtomicWriteOptions::new().owner_only(),
        )
        .is_ok()
        {
            Ok(merged)
        } else {
            Err(Box::new(self))
        }
    }
}

fn evict_if_full(
    entries: &mut DigestMap<WarmLinkRecord>,
    mut overwritten_baselines: Option<&mut DigestMap<Option<WarmLinkRecord>>>,
    incoming_key: &[u8; 32],
) {
    if entries.len() < WARM_INDEX_MAX_ENTRIES || entries.contains_key(incoming_key) {
        return;
    }
    let target_keep = WARM_INDEX_MAX_ENTRIES - (WARM_INDEX_MAX_ENTRIES / 4);
    let mut ages: Vec<(i64, u32, [u8; 32])> = entries
        .iter()
        .map(|(&k, r)| (r.sidecar_stamp.mtime_secs, r.sidecar_stamp.mtime_nanos, k))
        .collect();
    let drop_count = ages.len().saturating_sub(target_keep);
    if drop_count > 0 && drop_count < ages.len() {
        ages.select_nth_unstable_by(drop_count, |a, b| (a.0, a.1).cmp(&(b.0, b.1)));
        for &(_, _, k) in &ages[..drop_count] {
            if let Some(evicted) = entries.remove(&k)
                && let Some(baselines) = overwritten_baselines.as_deref_mut()
            {
                baselines.entry(k).or_insert(Some(evicted));
            }
        }
    }
}

pub(crate) fn warm_index_disabled_by_env() -> bool {
    std::env::var("LPM_WARM_LINK_INDEX").is_ok_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        )
    })
}

#[inline]
pub(crate) fn hash_source_sri(source_sri: &str) -> [u8; 32] {
    *blake3::hash(source_sri.as_bytes()).as_bytes()
}

pub(crate) fn hash_deps(deps: &[DepLink]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"lpm-warm-deps-v2\0");
    hasher.update(&LINK_META_SCHEMA_VERSION.to_le_bytes());
    hasher.update(b"\0");
    if deps.len() <= 1 {
        for dep in deps {
            hasher.update(dep.local.as_bytes());
            hasher.update(b"\0");
            hasher.update(dep.target.digest());
            hasher.update(b"\0");
        }
    } else {
        let mut order: Vec<usize> = (0..deps.len()).collect();
        order.sort_unstable_by(|&a, &b| {
            deps[a]
                .local
                .cmp(&deps[b].local)
                .then_with(|| deps[a].target.digest().cmp(deps[b].target.digest()))
        });
        for idx in order {
            let dep = &deps[idx];
            hasher.update(dep.local.as_bytes());
            hasher.update(b"\0");
            hasher.update(dep.target.digest());
            hasher.update(b"\0");
        }
    }
    *hasher.finalize().as_bytes()
}

#[cfg(unix)]
pub(crate) fn open_real_dir_fd(path: &Path) -> Option<std::os::fd::OwnedFd> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .ok()
        .map(Into::into)
}

#[cfg(unix)]
pub(crate) fn fstatat_rel_exists(dir_fd: std::os::fd::RawFd, rel: &str) -> bool {
    let Ok(c_rel) = std::ffi::CString::new(rel) else {
        return false;
    };
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir_fd` is a valid open directory fd, `c_rel` is NUL-terminated,
    // and `st` is writable.
    unsafe {
        libc::fstatat(
            dir_fd,
            c_rel.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        ) == 0
    }
}

#[cfg(unix)]
pub(crate) fn fstatat_rel_file_stamp(dir_fd: std::os::fd::RawFd, rel: &str) -> Option<FileStamp> {
    let c_rel = std::ffi::CString::new(rel).ok()?;
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir_fd` is a valid open directory fd, `c_rel` is NUL-terminated,
    // and `st` is writable.
    if unsafe {
        libc::fstatat(
            dir_fd,
            c_rel.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return None;
    }
    // SAFETY: `fstatat` succeeded and initialized `st`.
    let st = unsafe { st.assume_init() };
    FileStamp::from_unix_stat_file(&st)
}

#[cfg(unix)]
pub(crate) fn fstatat_rel_dir_stamp(dir_fd: std::os::fd::RawFd, rel: &str) -> Option<FileStamp> {
    let c_rel = std::ffi::CString::new(rel).ok()?;
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir_fd` is a valid open directory fd, `c_rel` is NUL-terminated,
    // and `st` is writable.
    if unsafe {
        libc::fstatat(
            dir_fd,
            c_rel.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return None;
    }
    // SAFETY: `fstatat` succeeded and initialized `st`.
    let st = unsafe { st.assume_init() };
    FileStamp::from_unix_stat_dir(&st)
}

/// Computes a 128-bit fingerprint over the `(dev, ino, mtime, ctime)` metadata
/// of every directory holding dependency symlinks for `final_dir`:
/// `links/<key>/node_modules`, any `@scope` subdirectory holding a scoped dep,
/// and `pkg_dir/node_modules` (plus `@scope` if scoped) when a self-named dep
/// exists. Also returns `(max_change_nanos, max_ctime_nanos)` across those
/// directories for racily-clean and fine-ctime validation.
pub(crate) fn compute_dep_dirs_fingerprint(
    final_dir: &Path,
    key: &GraphKey,
    deps: &[DepLink],
) -> Option<([u8; 16], i128, i128)> {
    #[cfg(unix)]
    if let Some(dir_fd) = open_real_dir_fd(final_dir) {
        use std::os::fd::AsRawFd as _;
        return compute_dep_dirs_fingerprint_with_fd(dir_fd.as_raw_fd(), key, deps);
    }
    compute_dep_dirs_fingerprint_by_path(final_dir, key, deps)
}

#[cfg(unix)]
pub(crate) fn compute_dep_dirs_fingerprint_with_fd(
    final_dir_fd: std::os::fd::RawFd,
    key: &GraphKey,
    deps: &[DepLink],
) -> Option<([u8; 16], i128, i128)> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"lpm-warm-dep-dirs-v1\0");

    let nm_stamp = fstatat_rel_dir_stamp(final_dir_fd, LINK_NODE_MODULES)?;
    hash_dir_stamp(&mut hasher, b"", &nm_stamp);
    let mut max_change = nm_stamp.latest_change_nanos();
    let mut max_ctime = nm_stamp.ctime_nanos_i128();

    let mut extra_scopes: Vec<&str> = Vec::new();
    if let Some((own_scope, _)) = key.name().split_once('/')
        && own_scope.starts_with('@')
    {
        extra_scopes.push(own_scope);
    }
    let mut self_named_scope: Option<&str> = None;
    let mut has_self_named = false;
    for dep in deps {
        let is_self = dep.local == key.name();
        if is_self {
            has_self_named = true;
            if let Some((scope, _)) = dep.local.split_once('/')
                && scope.starts_with('@')
            {
                self_named_scope = Some(scope);
            }
        } else if let Some((scope, _)) = dep.local.split_once('/')
            && scope.starts_with('@')
        {
            extra_scopes.push(scope);
        }
    }
    let mut rel_buf = String::with_capacity(64);
    if !extra_scopes.is_empty() {
        extra_scopes.sort_unstable();
        extra_scopes.dedup();
        for scope in extra_scopes {
            rel_buf.clear();
            rel_buf.push_str(LINK_NODE_MODULES);
            rel_buf.push('/');
            rel_buf.push_str(scope);
            let stamp = fstatat_rel_dir_stamp(final_dir_fd, &rel_buf)?;
            hash_dir_stamp(&mut hasher, scope.as_bytes(), &stamp);
            max_change = max_change.max(stamp.latest_change_nanos());
            max_ctime = max_ctime.max(stamp.ctime_nanos_i128());
        }
    }
    if has_self_named {
        rel_buf.clear();
        rel_buf.push_str(LINK_NODE_MODULES);
        rel_buf.push('/');
        rel_buf.push_str(key.name());
        rel_buf.push('/');
        rel_buf.push_str(LINK_NODE_MODULES);
        let stamp = fstatat_rel_dir_stamp(final_dir_fd, &rel_buf)?;
        hash_dir_stamp(&mut hasher, b"self:nm", &stamp);
        max_change = max_change.max(stamp.latest_change_nanos());
        max_ctime = max_ctime.max(stamp.ctime_nanos_i128());
        if let Some(scope) = self_named_scope {
            rel_buf.push('/');
            rel_buf.push_str(scope);
            let stamp = fstatat_rel_dir_stamp(final_dir_fd, &rel_buf)?;
            hash_dir_stamp(&mut hasher, scope.as_bytes(), &stamp);
            max_change = max_change.max(stamp.latest_change_nanos());
            max_ctime = max_ctime.max(stamp.ctime_nanos_i128());
        }
    }

    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    Some((out, max_change, max_ctime))
}

fn compute_dep_dirs_fingerprint_by_path(
    final_dir: &Path,
    key: &GraphKey,
    deps: &[DepLink],
) -> Option<([u8; 16], i128, i128)> {
    let nm_dir = final_dir.join(LINK_NODE_MODULES);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"lpm-warm-dep-dirs-v1\0");

    let nm_stamp = FileStamp::from_dir_path(&nm_dir)?;
    hash_dir_stamp(&mut hasher, b"", &nm_stamp);
    let mut max_change = nm_stamp.latest_change_nanos();
    let mut max_ctime = nm_stamp.ctime_nanos_i128();

    let mut extra_scopes: Vec<&str> = Vec::new();
    if let Some((own_scope, _)) = key.name().split_once('/')
        && own_scope.starts_with('@')
    {
        extra_scopes.push(own_scope);
    }
    let mut self_named_scope: Option<&str> = None;
    let mut has_self_named = false;
    for dep in deps {
        let is_self = dep.local == key.name();
        if is_self {
            has_self_named = true;
            if let Some((scope, _)) = dep.local.split_once('/')
                && scope.starts_with('@')
            {
                self_named_scope = Some(scope);
            }
        } else if let Some((scope, _)) = dep.local.split_once('/')
            && scope.starts_with('@')
        {
            extra_scopes.push(scope);
        }
    }
    if !extra_scopes.is_empty() {
        extra_scopes.sort_unstable();
        extra_scopes.dedup();
        for scope in extra_scopes {
            let scope_dir = nm_dir.join(scope);
            let stamp = FileStamp::from_dir_path(&scope_dir)?;
            hash_dir_stamp(&mut hasher, scope.as_bytes(), &stamp);
            max_change = max_change.max(stamp.latest_change_nanos());
            max_ctime = max_ctime.max(stamp.ctime_nanos_i128());
        }
    }
    if has_self_named {
        let inner_nm = link_entry_package_dir(final_dir, key).join(LINK_NODE_MODULES);
        let stamp = FileStamp::from_dir_path(&inner_nm)?;
        hash_dir_stamp(&mut hasher, b"self:nm", &stamp);
        max_change = max_change.max(stamp.latest_change_nanos());
        max_ctime = max_ctime.max(stamp.ctime_nanos_i128());
        if let Some(scope) = self_named_scope {
            let inner_scope = inner_nm.join(scope);
            let stamp = FileStamp::from_dir_path(&inner_scope)?;
            hash_dir_stamp(&mut hasher, scope.as_bytes(), &stamp);
            max_change = max_change.max(stamp.latest_change_nanos());
            max_ctime = max_ctime.max(stamp.ctime_nanos_i128());
        }
    }

    #[cfg(windows)]
    if !deps.is_empty() {
        // On Windows, `FSCTL_SET_REPARSE_POINT` can retarget an existing
        // junction in place without updating its parent directory's timestamp.
        // Stamp each dependency reparse point itself (which updates its own
        // `ChangeTime` on any in-place retarget) so warm hits cannot miss it.
        let mut order: Vec<usize> = (0..deps.len()).collect();
        order.sort_unstable_by(|&a, &b| deps[a].local.cmp(&deps[b].local));
        for idx in order {
            let dep = &deps[idx];
            let link_path = if dep.local == key.name() {
                link_entry_package_dir(final_dir, key)
                    .join(LINK_NODE_MODULES)
                    .join(&dep.local)
            } else {
                nm_dir.join(&dep.local)
            };
            let stamp = lpm_common::windows_reparse_point_stamp_from_path(&link_path)
                .and_then(FileStamp::from_windows_stamp)?;
            hash_dir_stamp(&mut hasher, dep.local.as_bytes(), &stamp);
            max_change = max_change.max(stamp.latest_change_nanos());
            max_ctime = max_ctime.max(stamp.ctime_nanos_i128());
        }
    }

    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    Some((out, max_change, max_ctime))
}

#[inline]
fn hash_dir_stamp(hasher: &mut blake3::Hasher, label: &[u8], stamp: &FileStamp) {
    hasher.update(label);
    hasher.update(b"\0");
    hasher.update(&stamp.dev.to_le_bytes());
    hasher.update(&stamp.ino_u128().to_le_bytes());
    hasher.update(&stamp.mtime_secs.to_le_bytes());
    hasher.update(&stamp.mtime_nanos.to_le_bytes());
    hasher.update(&stamp.ctime_secs.to_le_bytes());
    hasher.update(&stamp.ctime_nanos.to_le_bytes());
}

/// Validates `pkg_dir/package.json` using `lpm_security`'s exact install-script
/// rules (`manifest_text_is_scriptless` + `has_binding_gyp`) so warm-index
/// classification cannot drift from `build_state.rs`.
/// Also returns the `FileStamp` captured from the opened `package.json` fd in
/// the same read, avoiding a second stat syscall.
pub(crate) fn inspect_package_manifest_is_scriptless(pkg_dir: &Path) -> Option<(bool, FileStamp)> {
    let pkg_json = pkg_dir.join("package.json");
    #[cfg(windows)]
    let (content, stamp) = {
        let (content, win_stamp) = lpm_common::read_text_file_capped_nofollow_with_windows_stamp(
            &pkg_json,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        .ok()?;
        let stamp = FileStamp::from_windows_stamp(win_stamp)?;
        (content, stamp)
    };
    #[cfg(not(windows))]
    let (content, stamp) = {
        let (content, meta) = lpm_common::read_text_file_capped_nofollow_with_metadata(
            &pkg_json,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        .ok()?;
        let stamp = FileStamp::from_file_metadata(&meta)?;
        (content, stamp)
    };
    let has_binding_gyp = lpm_security::native_build::has_binding_gyp(pkg_dir);
    let scriptless =
        lpm_security::script_hash::manifest_text_is_scriptless(&content, has_binding_gyp)
            .unwrap_or(false);
    Some((scriptless, stamp))
}

pub(crate) fn now_unix_nanos() -> i128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| {
        i128::from(d.as_secs()) * 1_000_000_000 + i128::from(d.subsec_nanos())
    })
}

pub(crate) fn now_unix_parts() -> (i64, u32) {
    system_time_parts(SystemTime::now()).unwrap_or((0, 0))
}

pub(crate) fn is_capture_non_racy(captured_at_nanos: i128, max_change_nanos: i128) -> bool {
    captured_at_nanos.saturating_sub(max_change_nanos) >= RACILY_CLEAN_WINDOW_NANOS
}

pub(crate) fn system_time_parts(time: SystemTime) -> Option<(i64, u32)> {
    match time.duration_since(UNIX_EPOCH) {
        Ok(dur) => Some((i64::try_from(dur.as_secs()).ok()?, dur.subsec_nanos())),
        Err(err) => {
            let dur = err.duration();
            let secs = i64::try_from(dur.as_secs()).ok()?;
            if dur.subsec_nanos() == 0 {
                Some((-secs, 0))
            } else {
                Some((-secs - 1, 1_000_000_000 - dur.subsec_nanos()))
            }
        }
    }
}

fn system_time_from_parts(secs: i64, nanos: u32) -> Option<SystemTime> {
    if nanos >= 1_000_000_000 {
        return None;
    }
    if secs >= 0 {
        UNIX_EPOCH.checked_add(Duration::new(secs as u64, nanos))
    } else {
        let abs_secs = secs.checked_neg()? as u64;
        if nanos == 0 {
            UNIX_EPOCH.checked_sub(Duration::new(abs_secs, 0))
        } else {
            let sub_secs = abs_secs.checked_sub(1)?;
            UNIX_EPOCH.checked_sub(Duration::new(sub_secs, 1_000_000_000 - nanos))
        }
    }
}

fn encode_warm_index(entries: &DigestMap<WarmLinkRecord>) -> Vec<u8> {
    let count = entries.len().min(WARM_INDEX_MAX_ENTRIES);
    let mut out = Vec::with_capacity(WARM_INDEX_HEADER_BYTES + count.saturating_mul(RECORD_BYTES));
    out.extend_from_slice(WARM_INDEX_MAGIC);
    out.extend_from_slice(&rules_tag());
    out.extend_from_slice(&(count as u32).to_le_bytes());
    for (key, rec) in entries.iter().take(count) {
        out.extend_from_slice(key);
        out.extend_from_slice(&rec.source_sri_hash);
        out.extend_from_slice(&rec.deps_hash);
        out.extend_from_slice(&rec.dep_dirs_fingerprint);
        rec.pkg_json_stamp.encode_into(&mut out);
        rec.pkg_dir_stamp.encode_into(&mut out);
        rec.sidecar_stamp.encode_into(&mut out);
        rec.snapshot_stamp.encode_into(&mut out);
        rec.object_record_stamp.encode_into(&mut out);
        out.extend_from_slice(&rec.captured_at_secs.to_le_bytes());
        out.extend_from_slice(&rec.captured_at_nanos.to_le_bytes());
        out.push(rec.flags);
    }
    out
}

fn decode_warm_index(bytes: &[u8]) -> Option<DigestMap<WarmLinkRecord>> {
    if bytes.len() < WARM_INDEX_HEADER_BYTES
        || &bytes[..8] != WARM_INDEX_MAGIC
        || bytes[8..12] != rules_tag()
    {
        return None;
    }
    let count = usize::try_from(u32::from_le_bytes(bytes[12..16].try_into().ok()?)).ok()?;
    if count > WARM_INDEX_MAX_ENTRIES {
        return None;
    }
    let expected_len = WARM_INDEX_HEADER_BYTES.checked_add(count.checked_mul(RECORD_BYTES)?)?;
    if bytes.len() != expected_len {
        return None;
    }
    let mut entries: DigestMap<WarmLinkRecord> =
        HashMap::with_capacity_and_hasher(count, DigestBuildHasher);
    let mut pos = WARM_INDEX_HEADER_BYTES;
    let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
        let end = pos.checked_add(n)?;
        let slice = bytes.get(*pos..end)?;
        *pos = end;
        Some(slice)
    };
    for _ in 0..count {
        let key: [u8; 32] = take(&mut pos, 32)?.try_into().ok()?;
        let source_sri_hash: [u8; 32] = take(&mut pos, 32)?.try_into().ok()?;
        let deps_hash: [u8; 32] = take(&mut pos, 32)?.try_into().ok()?;
        let dep_dirs_fingerprint: [u8; 16] = take(&mut pos, 16)?.try_into().ok()?;
        let pkg_json_stamp = FileStamp::decode_from(bytes, &mut pos)?;
        let pkg_dir_stamp = FileStamp::decode_from(bytes, &mut pos)?;
        let sidecar_stamp = FileStamp::decode_from(bytes, &mut pos)?;
        let snapshot_stamp = FileStamp::decode_from(bytes, &mut pos)?;
        let object_record_stamp = FileStamp::decode_from(bytes, &mut pos)?;
        let captured_at_secs = i64::from_le_bytes(take(&mut pos, 8)?.try_into().ok()?);
        let captured_at_nanos = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?);
        let flags = *take(&mut pos, 1)?.first()?;
        entries.insert(
            key,
            WarmLinkRecord {
                source_sri_hash,
                deps_hash,
                dep_dirs_fingerprint,
                pkg_json_stamp,
                pkg_dir_stamp,
                sidecar_stamp,
                snapshot_stamp,
                object_record_stamp,
                captured_at_secs,
                captured_at_nanos,
                flags,
            },
        );
    }
    Some(entries)
}

#[inline]
pub(crate) fn key_digest(key: &GraphKey) -> [u8; 32] {
    *key.digest()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_stamp(size: u64, mtime_secs: i64, ino: u128) -> FileStamp {
        FileStamp {
            size,
            mtime_secs,
            ctime_secs: mtime_secs,
            dev: 42,
            ino_lo: ino as u64,
            #[cfg(not(unix))]
            ino_hi: (ino >> 64) as u64,
            mtime_nanos: 123_456_789,
            ctime_nanos: 123_456_789,
        }
    }

    #[test]
    fn warm_index_roundtrips_records_and_rejects_corrupt_payloads() {
        let mut map: DigestMap<WarmLinkRecord> = HashMap::with_hasher(DigestBuildHasher);
        let key = [0x11; 32];
        let rec = WarmLinkRecord {
            source_sri_hash: [0x22; 32],
            deps_hash: [0x33; 32],
            dep_dirs_fingerprint: [0x44; 16],
            pkg_json_stamp: sample_stamp(420, 1_700_000_000, 9999),
            pkg_dir_stamp: sample_stamp(0, 1_700_000_000, 10000),
            sidecar_stamp: sample_stamp(180, 1_700_000_000, 10001),
            snapshot_stamp: sample_stamp(260, 1_700_000_000, 10002),
            object_record_stamp: FileStamp::ZERO,
            captured_at_secs: 1_700_000_005,
            captured_at_nanos: 0,
            flags: 0,
        };
        map.insert(key, rec);
        let encoded = encode_warm_index(&map);
        let decoded = decode_warm_index(&encoded).expect("valid index must decode");
        assert_eq!(decoded.get(&key), Some(&rec));
        assert!(rec.is_non_racy_at_lookup(
            1_700_000_000 * 1_000_000_000,
            1_700_000_000 * 1_000_000_000,
            1_700_000_010 * 1_000_000_000,
            false,
        ));
        // Self-adopted and embedded-snapshot flags are valid; unknown flag bits must be rejected.
        let self_adopted = WarmLinkRecord {
            flags: FLAG_SELF_ADOPTED | FLAG_EMBEDDED_SNAPSHOT,
            snapshot_stamp: FileStamp::ZERO,
            object_record_stamp: sample_stamp(240, 1_700_000_000, 10003),
            ..rec
        };
        assert!(self_adopted.is_self_adopted());
        assert!(self_adopted.is_embedded_snapshot());
        assert!(self_adopted.is_non_racy_at_lookup(
            1_700_000_000 * 1_000_000_000,
            1_700_000_000 * 1_000_000_000,
            1_700_000_010 * 1_000_000_000,
            false,
        ));
        assert!(
            !WarmLinkRecord { flags: 0x80, ..rec }.is_non_racy_at_lookup(
                1_700_000_000 * 1_000_000_000,
                1_700_000_000 * 1_000_000_000,
                1_700_000_010 * 1_000_000_000,
                true,
            )
        );

        // A record captured inside the 2s window stays racy even far in the future...
        let racy = WarmLinkRecord {
            captured_at_secs: 1_700_000_000,
            captured_at_nanos: 200_000_000,
            ..rec
        };
        assert!(!racy.is_non_racy_at_lookup(
            1_700_000_000 * 1_000_000_000,
            1_700_000_000 * 1_000_000_000,
            1_700_001_000 * 1_000_000_000,
            true,
        ));
        // ...unless captured under `FLAG_FINE_CTIME_CAPTURED` with every ctime < captured
        // AND the active volume still trusts fine ctime guards.
        let fine_ctime = WarmLinkRecord {
            flags: FLAG_FINE_CTIME_CAPTURED | FLAG_EMBEDDED_SNAPSHOT,
            snapshot_stamp: FileStamp::ZERO,
            ..racy
        };
        assert!(fine_ctime.is_non_racy_at_lookup(
            1_700_000_000 * 1_000_000_000,
            1_700_000_000 * 1_000_000_000,
            1_700_000_001 * 1_000_000_000,
            true,
        ));
        assert!(!fine_ctime.is_non_racy_at_lookup(
            1_700_000_000 * 1_000_000_000,
            1_700_000_000 * 1_000_000_000,
            1_700_000_001 * 1_000_000_000,
            false,
        ));
        // Same-tick dep-dir ctime (>= captured) must fail fine-ctime validation.
        assert!(!fine_ctime.is_non_racy_at_lookup(
            1_700_000_000 * 1_000_000_000 + 200_000_000,
            1_700_000_000 * 1_000_000_000 + 200_000_000,
            1_700_000_001 * 1_000_000_000,
            true,
        ));

        assert!(decode_warm_index(b"").is_none());
        assert!(decode_warm_index(b"BADMAGIC\x00\x00\x00\x00\x00\x00\x00\x00").is_none());
        let mut bad_rules = encoded.clone();
        bad_rules[8] ^= 0xff;
        assert!(decode_warm_index(&bad_rules).is_none());
        assert!(decode_warm_index(&encoded[..encoded.len() - 1]).is_none());
        let mut oversized = Vec::from(&WARM_INDEX_MAGIC[..]);
        oversized.extend_from_slice(&rules_tag());
        oversized.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_warm_index(&oversized).is_none());
    }

    #[test]
    fn inspect_package_manifest_handles_escapes_descriptions_scripts_and_malformed_json() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"plain","description":"run npm install to start","scripts":{"test":"echo \"ok\""}}"#,
        )
        .unwrap();
        assert!(
            inspect_package_manifest_is_scriptless(dir.path())
                .unwrap()
                .0
        );

        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"native","scripts":{"postinstall":"node build.js"}}"#,
        )
        .unwrap();
        assert!(
            !inspect_package_manifest_is_scriptless(dir.path())
                .unwrap()
                .0
        );

        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"escaped","scripts":{"\u0069nstall":"node build.js"}}"#,
        )
        .unwrap();
        assert!(
            !inspect_package_manifest_is_scriptless(dir.path())
                .unwrap()
                .0
        );

        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"bad-scripts","scripts":42}"#,
        )
        .unwrap();
        assert!(
            inspect_package_manifest_is_scriptless(dir.path())
                .unwrap()
                .0
        );

        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"null-scripts","scripts":null}"#,
        )
        .unwrap();
        assert!(
            inspect_package_manifest_is_scriptless(dir.path())
                .unwrap()
                .0
        );

        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"non-string-phase","scripts":{"postinstall":42}}"#,
        )
        .unwrap();
        assert!(
            !inspect_package_manifest_is_scriptless(dir.path())
                .unwrap()
                .0
        );

        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws-script","scripts":{"postinstall":"   "}}"#,
        )
        .unwrap();
        assert!(
            !inspect_package_manifest_is_scriptless(dir.path())
                .unwrap()
                .0
        );

        std::fs::write(dir.path().join("package.json"), r#"{malformed"#).unwrap();
        assert!(
            !inspect_package_manifest_is_scriptless(dir.path())
                .unwrap()
                .0
        );

        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"lone-surrogate","scripts":{"test":"\uD800"}}"#,
        )
        .unwrap();
        assert!(
            !inspect_package_manifest_is_scriptless(dir.path())
                .unwrap()
                .0
        );

        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"gyp-only","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join("binding.gyp"), "{}").unwrap();
        assert!(
            !inspect_package_manifest_is_scriptless(dir.path())
                .unwrap()
                .0
        );

        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            let real_pkg = outside.path().join("package.json");
            std::fs::write(&real_pkg, r#"{"name":"outside","version":"1.0.0"}"#).unwrap();
            let sym_dir = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(&real_pkg, sym_dir.path().join("package.json")).unwrap();
            assert!(
                inspect_package_manifest_is_scriptless(sym_dir.path()).is_none(),
                "symlinked package.json must be rejected without following"
            );
        }
    }

    #[test]
    fn warm_index_flush_merges_concurrent_updates_and_tombstones() {
        let dir = tempfile::tempdir().unwrap();
        let rec_a = WarmLinkRecord {
            source_sri_hash: [1; 32],
            deps_hash: [2; 32],
            dep_dirs_fingerprint: [3; 16],
            pkg_json_stamp: sample_stamp(10, 100, 1),
            pkg_dir_stamp: sample_stamp(0, 100, 2),
            sidecar_stamp: sample_stamp(20, 100, 3),
            snapshot_stamp: sample_stamp(30, 100, 4),
            object_record_stamp: FileStamp::ZERO,
            captured_at_secs: 105,
            captured_at_nanos: 0,
            flags: 0,
        };
        let rec_b = WarmLinkRecord {
            source_sri_hash: [4; 32],
            ..rec_a
        };

        let mut idx1 = WarmLinkIndex::load(dir.path());
        let mut idx2 = WarmLinkIndex::load(dir.path());
        idx1.insert([0xaa; 32], rec_a);
        idx1.flush();

        idx2.insert([0xbb; 32], rec_b);
        idx2.flush();

        let reloaded = WarmLinkIndex::load(dir.path());
        assert_eq!(reloaded.get(&[0xaa; 32]), Some(rec_a));
        assert_eq!(reloaded.get(&[0xbb; 32]), Some(rec_b));

        // A delayed sidecar-touch writer must not resurrect a key tombstoned on disk.
        let mut delayed = WarmLinkIndex::load(dir.path());
        let touched_a = WarmLinkRecord {
            sidecar_stamp: sample_stamp(20, 700, 3),
            ..rec_a
        };
        delayed.update_existing([0xaa; 32], rec_a, touched_a);

        let mut invalidator = WarmLinkIndex::load(dir.path());
        invalidator.remove(&[0xaa; 32]);
        invalidator.flush();

        delayed.flush();
        let after_delayed = WarmLinkIndex::load(dir.path());
        assert_eq!(
            after_delayed.get(&[0xaa; 32]),
            None,
            "delayed writer must not resurrect a tombstoned key"
        );
        assert_eq!(after_delayed.get(&[0xbb; 32]), Some(rec_b));

        // Tombstone-only flush when no index exists must not create one.
        let empty_dir = tempfile::tempdir().unwrap();
        WarmLinkIndex::flush_removals_if_exists(empty_dir.path(), &[[0xaa; 32]]);
        assert!(!empty_dir.path().join(WARM_INDEX_FILENAME).exists());
    }

    #[test]
    fn warm_index_update_existing_ignores_tombstone_and_restores_chained_failed_flush() {
        let dir = tempfile::tempdir().unwrap();
        let rec_v0 = WarmLinkRecord {
            source_sri_hash: [1; 32],
            deps_hash: [2; 32],
            pkg_dir_stamp: sample_stamp(10, 100, 1),
            pkg_json_stamp: sample_stamp(10, 200, 2),
            sidecar_stamp: sample_stamp(10, 300, 3),
            snapshot_stamp: sample_stamp(10, 400, 4),
            object_record_stamp: FileStamp::ZERO,
            dep_dirs_fingerprint: [3; 16],
            captured_at_secs: 20,
            captured_at_nanos: 0,
            flags: 0,
        };
        let rec_v1 = WarmLinkRecord {
            sidecar_stamp: sample_stamp(20, 500, 3),
            ..rec_v0
        };
        let rec_v2 = WarmLinkRecord {
            sidecar_stamp: sample_stamp(30, 600, 3),
            ..rec_v0
        };

        let mut idx = WarmLinkIndex::load(dir.path());
        idx.insert([0x11; 32], rec_v0);
        idx.flush();

        // Removing a key prevents a stale concurrent `update_existing` from resurrecting it.
        idx.remove(&[0x11; 32]);
        idx.update_existing([0x11; 32], rec_v0, rec_v1);
        assert_eq!(idx.get(&[0x11; 32]), None);

        // Chained updates across a failed flush preserve original base `rec_v0` -> `rec_v2`.
        idx.insert([0x22; 32], rec_v0);
        idx.flush();
        idx.update_existing([0x22; 32], rec_v0, rec_v1);
        let failed_snapshot = idx.take_flush_snapshot().unwrap();
        idx.update_existing([0x22; 32], rec_v1, rec_v2);
        idx.restore_failed_flush_snapshot(failed_snapshot);
        idx.flush();

        let reloaded = WarmLinkIndex::load(dir.path());
        assert_eq!(reloaded.get(&[0x22; 32]), Some(rec_v2));
    }
}
