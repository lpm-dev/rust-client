use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _, OpenOptionsSyncExt as _};
use lpm_common::LpmRoot;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) const INPUT_HASH_CACHE_DIR_NAME: &str = ".input-hashes";
const MAGIC: &[u8; 8] = b"LPMTIH02";
const HEADER_BYTES: usize = 12;
const MAX_CACHE_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ENTRIES: usize = 200_000;
const MAX_PATH_BYTES: usize = 16 * 1024;
const MAX_IDENTITY_BYTES: usize = 256;
const RACILY_CLEAN_GUARD_SECS: u64 = 2;
const SAVE_LOCK_TIMEOUT: Duration = Duration::from_millis(250);
const MAX_IN_PROCESS_PROJECTS: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
struct CachedHashEntry {
    identity: Vec<u8>,
    sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug)]
struct EntrySpan {
    path_start: u32,
    path_len: u32,
    id_start: u32,
    id_len: u16,
    hash_start: u32,
}

/// The entries of an `.input-hashes` file, as offsets into the bytes read.
#[derive(Default)]
struct DecodedCache {
    raw: Vec<u8>,
    slots: Vec<EntrySpan>,
    /// Power-of-two open-addressing table storing indices into `slots`
    /// (`u32::MAX` marks an empty bucket).
    table: Vec<u32>,
    live_count: usize,
}

impl DecodedCache {
    fn lookup(&self, rel_path_bytes: &[u8]) -> Option<(&[u8], [u8; 32])> {
        if self.table.is_empty() {
            return None;
        }
        let mask = self.table.len() - 1;
        let mut slot_pos = (fnv1a_64(rel_path_bytes) as usize) & mask;
        loop {
            let idx = self.table[slot_pos];
            if idx == u32::MAX {
                return None;
            }
            let span = self.slots[idx as usize];
            let path =
                &self.raw[span.path_start as usize..(span.path_start + span.path_len) as usize];
            if path == rel_path_bytes {
                let id = &self.raw
                    [span.id_start as usize..(span.id_start as usize + usize::from(span.id_len))];
                let mut sha256 = [0u8; 32];
                sha256.copy_from_slice(
                    &self.raw[span.hash_start as usize..span.hash_start as usize + 32],
                );
                return Some((id, sha256));
            }
            slot_pos = (slot_pos + 1) & mask;
        }
    }

    fn iter_live(&self) -> impl Iterator<Item = (&[u8], &[u8], &[u8; 32])> + '_ {
        self.table.iter().filter_map(|&idx| {
            if idx == u32::MAX {
                return None;
            }
            let span = self.slots[idx as usize];
            let path =
                &self.raw[span.path_start as usize..(span.path_start + span.path_len) as usize];
            let id = &self.raw
                [span.id_start as usize..(span.id_start as usize + usize::from(span.id_len))];
            let hash: &[u8; 32] = self.raw[span.hash_start as usize..span.hash_start as usize + 32]
                .try_into()
                .ok()?;
            Some((path, id, hash))
        })
    }

    fn live_len(&self) -> usize {
        self.live_count
    }
}

#[inline]
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CacheFileStamp {
    identity: lpm_common::FileIdentity,
    len: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
}

impl CacheFileStamp {
    fn from_open_file(file: &std::fs::File, metadata: &std::fs::Metadata) -> Option<Self> {
        let identity = lpm_common::FileIdentity::from_open_file(file).ok()?;
        let modified = metadata.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
        Some(Self {
            identity,
            len: metadata.len(),
            mtime_secs: modified.as_secs(),
            mtime_nanos: modified.subsec_nanos(),
        })
    }
}

struct InProcessCacheEntry {
    stamp: CacheFileStamp,
    entries: Arc<DecodedCache>,
}

static IN_PROCESS_CACHE: LazyLock<Mutex<HashMap<PathBuf, InProcessCacheEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[cfg(test)]
thread_local! {
    static TEST_HASH_CACHE_ROOT: std::cell::RefCell<Option<LpmRoot>> =
        const { std::cell::RefCell::new(None) };
    static HASH_CACHE_HITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn with_test_hash_cache_root<T>(root: &LpmRoot, f: impl FnOnce() -> T) -> T {
    struct Reset(Option<LpmRoot>);
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_HASH_CACHE_ROOT.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }
    let previous = TEST_HASH_CACHE_ROOT.with(|slot| slot.borrow_mut().replace(root.clone()));
    let _reset = Reset(previous);
    f()
}

#[cfg(test)]
pub(crate) fn take_hash_cache_hits() -> usize {
    HASH_CACHE_HITS.with(|count| count.replace(0))
}

pub(crate) struct InputHashCache {
    root: Option<LpmRoot>,
    project_key: Option<String>,
    loaded_stamp: Option<CacheFileStamp>,
    entries: Arc<DecodedCache>,
    pending_inserts: HashMap<Vec<u8>, CachedHashEntry>,
    dirty: bool,
}

impl InputHashCache {
    pub(crate) fn load_for_project(canonical_project: &Path) -> Self {
        let Some(root) = resolve_cache_root() else {
            return Self::disabled();
        };
        Self::load_for_project_with_root(root, canonical_project)
    }

    fn load_for_project_with_root(root: LpmRoot, canonical_project: &Path) -> Self {
        let project_key = project_cache_key(canonical_project);
        let file_name = format!("{project_key}.bin");
        let load_entries = || {
            read_verified_cache_entries(&root, &file_name)
                .unwrap_or_else(|| (None, Arc::new(DecodedCache::default())))
        };
        let (loaded_stamp, entries) =
            match lpm_common::with_shared_lock(root.cache_clean_lock(), || Ok(load_entries())) {
                Ok(loaded) => loaded,
                // Read-only cache roots may not allow creating `.clean.lock`; fall
                // back to an unlocked verified read instead of disabling hits.
                Err(_) => load_entries(),
            };
        Self {
            root: Some(root),
            project_key: Some(project_key),
            loaded_stamp,
            entries,
            pending_inserts: HashMap::new(),
            dirty: false,
        }
    }

    pub(crate) fn disabled() -> Self {
        Self {
            root: None,
            project_key: None,
            loaded_stamp: None,
            entries: Arc::new(DecodedCache::default()),
            pending_inserts: HashMap::new(),
            dirty: false,
        }
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.root.is_some()
    }

    pub(crate) fn lookup(&self, rel_path_bytes: &[u8], identity: &[u8]) -> Option<[u8; 32]> {
        if let Some(entry) = self.pending_inserts.get(rel_path_bytes) {
            if entry.identity.as_slice() == identity {
                #[cfg(test)]
                HASH_CACHE_HITS.with(|count| count.set(count.get() + 1));
                return Some(entry.sha256);
            }
            return None;
        }
        let (cached_id, sha256) = self.entries.lookup(rel_path_bytes)?;
        if cached_id == identity {
            #[cfg(test)]
            HASH_CACHE_HITS.with(|count| count.set(count.get() + 1));
            Some(sha256)
        } else {
            None
        }
    }

    /// Inserts a file digest whose post-read metadata remained outside the
    /// racily-clean window relative to the read's start time. Unsettled files
    /// must never be passed here so unrelated saves cannot promote racy entries
    /// into trusted hits.
    pub(crate) fn insert_settled(
        &mut self,
        rel_path_bytes: Vec<u8>,
        identity: Vec<u8>,
        sha256: [u8; 32],
    ) {
        if self.root.is_none()
            || rel_path_bytes.is_empty()
            || rel_path_bytes.len() > MAX_PATH_BYTES
            || identity.is_empty()
            || identity.len() > MAX_IDENTITY_BYTES
        {
            return;
        }
        let unchanged = if let Some(existing) = self.pending_inserts.get(&rel_path_bytes) {
            existing.identity == identity && existing.sha256 == sha256
        } else {
            self.entries
                .lookup(&rel_path_bytes)
                .is_some_and(|(existing_id, existing_hash)| {
                    existing_id == identity.as_slice() && existing_hash == sha256
                })
        };
        if unchanged {
            return;
        }
        self.pending_inserts
            .insert(rel_path_bytes, CachedHashEntry { identity, sha256 });
        self.dirty = true;
    }

    pub(crate) fn save_if_dirty(&mut self) {
        if !self.dirty || self.pending_inserts.is_empty() {
            return;
        }
        let (Some(root), Some(project_key)) = (self.root.clone(), self.project_key.clone()) else {
            return;
        };

        let _ = lpm_common::with_shared_lock(root.cache_clean_lock(), || {
            let Ok(Some((dir, dir_path))) = crate::cache::open_input_hash_cache_dir(&root, true)
            else {
                return Ok(());
            };
            let lock_path = root
                .cache_tasks()
                .join(".locks")
                .join(format!("input-hash-{project_key}.lock"));
            let Ok(Some(_guard)) =
                lpm_common::acquire_single_file_exclusive_lock_within(lock_path, SAVE_LOCK_TIMEOUT)
            else {
                return Ok(());
            };

            let file_name = format!("{project_key}.bin");
            let full_path = dir_path.join(&file_name);

            // Merge onto the latest verified on-disk snapshot so concurrent
            // tasks in the same project preserve each other's cached hashes.
            let base_entries = match read_verified_cache_entries_in_dir(&dir, &dir_path, &file_name)
            {
                Some((stamp, disk_entries)) if stamp != self.loaded_stamp => disk_entries,
                Some(_) => Arc::clone(&self.entries),
                None => Arc::new(DecodedCache::default()),
            };

            let encoded =
                encode_merged_entries(&self.pending_inserts, &base_entries, MAX_CACHE_FILE_BYTES);
            let write_result = lpm_common::write_file_atomic_in_dir_with_options(
                &dir,
                std::ffi::OsStr::new(&file_name),
                lpm_common::AtomicWriteOptions::new().owner_only(),
                |file| {
                    file.write_all(&encoded)?;
                    Ok::<(), std::io::Error>(())
                },
            );
            match write_result {
                Ok(()) => {
                    let persisted = Arc::new(decode_slab(encoded).unwrap_or_default());
                    let new_stamp =
                        open_verified_cache_file(&dir, &file_name).and_then(|(file, metadata)| {
                            CacheFileStamp::from_open_file(&file, &metadata)
                        });
                    if let Some(stamp) = new_stamp {
                        store_in_process_cache(full_path, stamp, Arc::clone(&persisted));
                    }
                    self.loaded_stamp = new_stamp;
                    self.entries = persisted;
                    self.pending_inserts.clear();
                    self.dirty = false;
                }
                Err(error) => {
                    tracing::debug!("failed to persist task input hash cache: {error}");
                }
            }
            Ok(())
        });
    }
}

fn resolve_cache_root() -> Option<LpmRoot> {
    #[cfg(test)]
    {
        TEST_HASH_CACHE_ROOT.with(|slot| slot.borrow().clone())
    }
    #[cfg(not(test))]
    {
        if std::env::var_os("LPM_TASK_HASH_CACHE").is_some_and(|v| v == "0") {
            return None;
        }
        LpmRoot::from_env().ok()
    }
}

fn project_cache_key(canonical_project: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(canonical_project.as_os_str().as_encoded_bytes());
    hex::encode(hasher.finalize())
}

/// Encodes `pending` entries first and then non-overlapping `base` entries up
/// to both `MAX_ENTRIES` and `max_file_bytes`.
fn encode_merged_entries(
    pending: &HashMap<Vec<u8>, CachedHashEntry>,
    base: &DecodedCache,
    max_file_bytes: u64,
) -> Vec<u8> {
    let max_bytes = usize::try_from(max_file_bytes).unwrap_or(usize::MAX);
    let unique_hint = pending
        .len()
        .saturating_add(base.live_len())
        .min(MAX_ENTRIES);
    let initial_cap = HEADER_BYTES
        .saturating_add(unique_hint.saturating_mul(128))
        .min(max_bytes)
        .min(16 * 1024 * 1024);
    let mut encoded = Vec::with_capacity(initial_cap);
    encoded.extend_from_slice(MAGIC);
    encoded.extend_from_slice(&0u32.to_le_bytes());

    let mut written_count: u32 = 0;

    let mut push_entry = |path_bytes: &[u8], identity: &[u8], sha256: &[u8; 32]| -> bool {
        if written_count as usize >= MAX_ENTRIES {
            return false;
        }
        let Ok(path_len) = u32::try_from(path_bytes.len()) else {
            return true;
        };
        let Ok(id_len) = u16::try_from(identity.len()) else {
            return true;
        };
        if path_bytes.is_empty()
            || path_bytes.len() > MAX_PATH_BYTES
            || identity.is_empty()
            || identity.len() > MAX_IDENTITY_BYTES
        {
            return true;
        }
        let record_len = 4usize
            .saturating_add(path_bytes.len())
            .saturating_add(2)
            .saturating_add(identity.len())
            .saturating_add(32);
        if encoded.len().saturating_add(record_len) > max_bytes {
            return false;
        }
        encoded.extend_from_slice(&path_len.to_le_bytes());
        encoded.extend_from_slice(path_bytes);
        encoded.extend_from_slice(&id_len.to_le_bytes());
        encoded.extend_from_slice(identity);
        encoded.extend_from_slice(sha256);
        written_count += 1;
        true
    };

    for (path_bytes, entry) in pending {
        if !push_entry(path_bytes, &entry.identity, &entry.sha256) {
            break;
        }
    }
    for (path_bytes, identity, sha256) in base.iter_live() {
        if pending.contains_key(path_bytes) {
            continue;
        }
        if !push_entry(path_bytes, identity, sha256) {
            break;
        }
    }

    encoded[8..12].copy_from_slice(&written_count.to_le_bytes());
    encoded
}

fn decode_slab(raw: Vec<u8>) -> Option<DecodedCache> {
    if raw.len() < HEADER_BYTES || &raw[..8] != MAGIC {
        return None;
    }
    let count = u32::from_le_bytes(raw.get(8..12)?.try_into().ok()?) as usize;
    if count > MAX_ENTRIES {
        return None;
    }
    let mut cursor = HEADER_BYTES;
    let mut slots = Vec::with_capacity(count);
    for _ in 0..count {
        let path_len_end = cursor.checked_add(4)?;
        let path_len = u32::from_le_bytes(raw.get(cursor..path_len_end)?.try_into().ok()?) as usize;
        if path_len == 0 || path_len > MAX_PATH_BYTES {
            return None;
        }
        cursor = path_len_end;
        let path_start = u32::try_from(cursor).ok()?;
        let path_end = cursor.checked_add(path_len)?;
        raw.get(cursor..path_end)?;
        cursor = path_end;

        let id_len_end = cursor.checked_add(2)?;
        let id_len = u16::from_le_bytes(raw.get(cursor..id_len_end)?.try_into().ok()?) as usize;
        if id_len == 0 || id_len > MAX_IDENTITY_BYTES {
            return None;
        }
        cursor = id_len_end;
        let id_start = u32::try_from(cursor).ok()?;
        let id_end = cursor.checked_add(id_len)?;
        raw.get(cursor..id_end)?;
        cursor = id_end;

        let hash_start = u32::try_from(cursor).ok()?;
        let hash_end = cursor.checked_add(32)?;
        raw.get(cursor..hash_end)?;
        cursor = hash_end;

        slots.push(EntrySpan {
            path_start,
            path_len: path_len as u32,
            id_start,
            id_len: id_len as u16,
            hash_start,
        });
    }
    if cursor != raw.len() {
        return None;
    }

    if slots.is_empty() {
        return Some(DecodedCache {
            raw,
            slots,
            table: Vec::new(),
            live_count: 0,
        });
    }

    // Load factor <= 0.5 guarantees short linear probe runs.
    let table_len = (slots.len().saturating_mul(2)).next_power_of_two().max(8);
    let mask = table_len - 1;
    let mut table = vec![u32::MAX; table_len];
    let mut live_count = 0usize;
    for (idx, span) in slots.iter().enumerate() {
        let path = &raw[span.path_start as usize..(span.path_start + span.path_len) as usize];
        let mut slot_pos = (fnv1a_64(path) as usize) & mask;
        loop {
            let existing = table[slot_pos];
            if existing == u32::MAX {
                table[slot_pos] = idx as u32;
                live_count += 1;
                break;
            }
            let prev = slots[existing as usize];
            let prev_path =
                &raw[prev.path_start as usize..(prev.path_start + prev.path_len) as usize];
            if prev_path == path {
                table[slot_pos] = idx as u32;
                break;
            }
            slot_pos = (slot_pos + 1) & mask;
        }
    }

    Some(DecodedCache {
        raw,
        slots,
        table,
        live_count,
    })
}

type CachedEntriesMap = Arc<DecodedCache>;
type LoadedCacheEntries = (Option<CacheFileStamp>, CachedEntriesMap);

fn read_verified_cache_entries(root: &LpmRoot, file_name: &str) -> Option<LoadedCacheEntries> {
    let (dir, dir_path) = crate::cache::open_input_hash_cache_dir(root, false).ok()??;
    read_verified_cache_entries_in_dir(&dir, &dir_path, file_name)
}

fn read_verified_cache_entries_in_dir(
    dir: &cap_std::fs::Dir,
    dir_path: &Path,
    file_name: &str,
) -> Option<LoadedCacheEntries> {
    let (file, metadata) = open_verified_cache_file(dir, file_name)?;
    let full_path = dir_path.join(file_name);
    let stamp = CacheFileStamp::from_open_file(&file, &metadata);
    if let Some(stamp) = stamp
        && let Some(cached) = lookup_in_process_cache(&full_path, stamp)
    {
        return Some((Some(stamp), cached));
    }
    let (bytes, _) =
        lpm_common::read_file_capped_from_open_file(file, &full_path, MAX_CACHE_FILE_BYTES).ok()?;
    let decoded = Arc::new(decode_slab(bytes)?);
    if let Some(stamp) = stamp {
        store_in_process_cache(full_path, stamp, Arc::clone(&decoded));
    }
    Some((stamp, decoded))
}

fn open_verified_cache_file(
    dir: &cap_std::fs::Dir,
    file_name: &str,
) -> Option<(std::fs::File, std::fs::Metadata)> {
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No).nonblock(true);
    let file = dir.open_with(file_name, &options).ok()?.into_std();
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAX_CACHE_FILE_BYTES {
        return None;
    }
    if !cache_file_is_owner_only(dir, &file, &metadata) {
        return None;
    }
    Some((file, metadata))
}

fn cache_file_is_owner_only(
    dir: &cap_std::fs::Dir,
    file: &std::fs::File,
    metadata: &std::fs::Metadata,
) -> bool {
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt as _;
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let Ok(dir_meta) = dir.dir_metadata() else {
            return false;
        };
        let uid = lpm_common::bounded_read::current_uid();
        if dir_meta.uid() != uid || metadata.uid() != uid {
            return false;
        }
        if dir_meta.mode() & 0o077 != 0 || metadata.permissions().mode() & 0o077 != 0 {
            return false;
        }
        #[cfg(target_os = "macos")]
        {
            if lpm_common::macos_acl::has_extended_acl(dir).unwrap_or(true)
                || lpm_common::macos_acl::has_extended_acl(file).unwrap_or(true)
            {
                return false;
            }
        }
        #[cfg(not(target_os = "macos"))]
        let _ = file;
        true
    }
    #[cfg(windows)]
    {
        use cap_fs_ext::OpenOptionsMaybeDirExt as _;
        use cap_std::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            READ_CONTROL,
        };

        let _ = metadata;
        let mut dir_options = cap_std::fs::OpenOptions::new();
        dir_options
            .access_mode(READ_CONTROL)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .follow(FollowSymlinks::No)
            .maybe_dir(true);
        let Ok(dir_handle) = dir.open_with(".", &dir_options) else {
            return false;
        };
        let dir_file = dir_handle.into_std();
        lpm_common::owner_only::owned_by_current_user_or_admin(&dir_file).unwrap_or(false)
            && lpm_common::owner_only::keeps_others_out(&dir_file).unwrap_or(false)
            && lpm_common::owner_only::owned_by_current_user_or_admin(file).unwrap_or(false)
            && lpm_common::owner_only::keeps_others_out(file).unwrap_or(false)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (dir, file, metadata);
        true
    }
}

fn lookup_in_process_cache(path: &Path, stamp: CacheFileStamp) -> Option<Arc<DecodedCache>> {
    let guard = IN_PROCESS_CACHE
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    guard
        .get(path)
        .filter(|entry| entry.stamp == stamp)
        .map(|entry| Arc::clone(&entry.entries))
}

fn store_in_process_cache(path: PathBuf, stamp: CacheFileStamp, entries: Arc<DecodedCache>) {
    let mut guard = IN_PROCESS_CACHE
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if guard.len() >= MAX_IN_PROCESS_PROJECTS && !guard.contains_key(&path) {
        guard.clear();
    }
    guard.insert(path, InProcessCacheEntry { stamp, entries });
}

/// Returns true only when `metadata`'s modification and status-change
/// timestamps are both strictly older than `read_started - 2s` and not in the
/// future. Same-tick writes on coarse-timestamp filesystems therefore cannot
/// poison persistent input hashes.
#[cfg(unix)]
pub(crate) fn is_settled_unix(metadata: &std::fs::Metadata, read_started: SystemTime) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    let Ok(started_dur) = read_started.duration_since(UNIX_EPOCH) else {
        return false;
    };
    let Some(cutoff) = started_dur.checked_sub(Duration::from_secs(RACILY_CLEAN_GUARD_SECS)) else {
        return false;
    };
    let mtime_secs = metadata.mtime();
    let mtime_nanos = metadata.mtime_nsec();
    let ctime_secs = metadata.ctime();
    let ctime_nanos = metadata.ctime_nsec();
    if mtime_secs < 0 || mtime_nanos < 0 || ctime_secs < 0 || ctime_nanos < 0 {
        return false;
    }
    let mtime = Duration::new(mtime_secs as u64, (mtime_nanos as u32).min(999_999_999));
    let ctime = Duration::new(ctime_secs as u64, (ctime_nanos as u32).min(999_999_999));
    mtime < cutoff && ctime < cutoff
}

#[cfg(windows)]
pub(crate) fn is_settled_windows(
    stamp: &lpm_common::WindowsFileStamp,
    read_started: SystemTime,
) -> bool {
    let Ok(started_dur) = read_started.duration_since(UNIX_EPOCH) else {
        return false;
    };
    let Some(cutoff) = started_dur.checked_sub(Duration::from_secs(RACILY_CLEAN_GUARD_SECS)) else {
        return false;
    };
    let Ok(cutoff_ns) = u64::try_from(cutoff.as_nanos()) else {
        return false;
    };
    stamp.mtime_ns < cutoff_ns && stamp.ctime_ns < cutoff_ns
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settled_guard_rejects_fresh_and_future_timestamps() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("src.ts");
        std::fs::write(&file_path, "export const x = 1;").unwrap();

        #[cfg(unix)]
        {
            let meta = std::fs::symlink_metadata(&file_path).unwrap();
            assert!(!is_settled_unix(&meta, SystemTime::now()));
            assert!(is_settled_unix(
                &meta,
                SystemTime::now() + Duration::from_secs(10)
            ));
            // Future file timestamp relative to `read_started` is rejected.
            assert!(!is_settled_unix(&meta, UNIX_EPOCH + Duration::from_secs(5)));
        }
        #[cfg(windows)]
        {
            let stamp = lpm_common::windows_regular_file_stamp_from_path(&file_path).unwrap();
            assert!(!is_settled_windows(&stamp, SystemTime::now()));
            assert!(is_settled_windows(
                &stamp,
                SystemTime::now() + Duration::from_secs(10)
            ));
            assert!(!is_settled_windows(
                &stamp,
                UNIX_EPOCH + Duration::from_secs(5)
            ));
        }
    }

    #[test]
    fn concurrent_project_saves_merge_entries_without_clobbering() {
        let root_dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(root_dir.path());
        let project = tempfile::tempdir().unwrap();

        let mut cache_a = InputHashCache::load_for_project_with_root(root.clone(), project.path());
        let mut cache_b = InputHashCache::load_for_project_with_root(root.clone(), project.path());

        cache_a.insert_settled(b"src/a.ts".to_vec(), vec![1], [0xaau8; 32]);
        cache_b.insert_settled(b"src/b.ts".to_vec(), vec![2], [0xbbu8; 32]);

        cache_a.save_if_dirty();
        cache_b.save_if_dirty();

        let reloaded = InputHashCache::load_for_project_with_root(root, project.path());
        assert_eq!(reloaded.lookup(b"src/a.ts", &[1]), Some([0xaau8; 32]));
        assert_eq!(reloaded.lookup(b"src/b.ts", &[2]), Some([0xbbu8; 32]));
    }

    #[test]
    fn encode_prioritizes_pending_entries_and_matches_persisted_map() {
        let mut base_pending = HashMap::new();
        for i in 0..50u32 {
            base_pending.insert(
                format!("src/old-{i:04}.ts").into_bytes(),
                CachedHashEntry {
                    identity: vec![1, 2, 3, 4],
                    sha256: [i as u8; 32],
                },
            );
        }
        let base_bytes = encode_merged_entries(
            &base_pending,
            &DecodedCache::default(),
            MAX_CACHE_FILE_BYTES,
        );
        let base = decode_slab(base_bytes).expect("base encode must decode");

        let mut pending = HashMap::new();
        pending.insert(
            b"src/new.ts".to_vec(),
            CachedHashEntry {
                identity: vec![9, 9, 9, 9],
                sha256: [0xffu8; 32],
            },
        );
        let encoded = encode_merged_entries(&pending, &base, 256);
        assert!(encoded.len() <= 256);
        let decoded = decode_slab(encoded).expect("capped encode must decode cleanly");
        assert_eq!(
            decoded.lookup(b"src/new.ts"),
            Some((&[9, 9, 9, 9][..], [0xffu8; 32]))
        );
        assert!(decoded.live_len() < base.live_len());
    }

    #[test]
    fn decoder_rejects_truncated_and_trailing_byte_files() {
        let mut pending = HashMap::new();
        pending.insert(
            b"src.ts".to_vec(),
            CachedHashEntry {
                identity: vec![1, 2, 3, 4],
                sha256: [0xabu8; 32],
            },
        );
        let bytes = encode_merged_entries(&pending, &DecodedCache::default(), MAX_CACHE_FILE_BYTES);
        assert!(decode_slab(bytes.clone()).is_some());

        let mut truncated = bytes.clone();
        truncated.pop();
        assert!(decode_slab(truncated).is_none());

        let mut trailing = bytes;
        trailing.push(0);
        assert!(decode_slab(trailing).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn world_readable_cache_file_is_ignored_on_load() {
        use std::os::unix::fs::PermissionsExt as _;

        let root_dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(root_dir.path());
        let project = tempfile::tempdir().unwrap();

        let mut cache = InputHashCache::load_for_project_with_root(root.clone(), project.path());
        cache.insert_settled(b"src/a.ts".to_vec(), vec![1], [0x11u8; 32]);
        cache.save_if_dirty();

        let key = project_cache_key(project.path());
        let cache_file = root
            .cache_tasks()
            .join(INPUT_HASH_CACHE_DIR_NAME)
            .join(format!("{key}.bin"));
        std::fs::set_permissions(&cache_file, std::fs::Permissions::from_mode(0o644)).unwrap();

        let reloaded = InputHashCache::load_for_project_with_root(root, project.path());
        assert_eq!(reloaded.lookup(b"src/a.ts", &[1]), None);
    }
}
