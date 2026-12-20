use lpm_common::LpmRoot;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAGIC: &[u8; 8] = b"LPMTIH01";
const MAX_CACHE_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ENTRIES: usize = 500_000;
const MAX_PATH_BYTES: usize = 16 * 1024;
const MAX_IDENTITY_BYTES: usize = 256;
const RACILY_CLEAN_GUARD_SECS: u64 = 2;

#[derive(Clone)]
struct CachedHashEntry {
    identity: Vec<u8>,
    sha256: [u8; 32],
}

pub(crate) struct InputHashCache {
    path: Option<PathBuf>,
    written_at: Option<SystemTime>,
    entries: HashMap<Vec<u8>, CachedHashEntry>,
    dirty: bool,
}

impl InputHashCache {
    pub(crate) fn load_for_project(canonical_project: &Path) -> Self {
        if std::env::var_os("LPM_TASK_HASH_CACHE").is_some_and(|v| v == "0") {
            return Self::disabled();
        }
        let Ok(root) = LpmRoot::from_env() else {
            return Self::disabled();
        };
        let path = cache_file_path(&root, canonical_project);
        let mut cache = Self {
            path: Some(path.clone()),
            written_at: None,
            entries: HashMap::new(),
            dirty: false,
        };
        if let Ok(bytes) = read_bounded_cache_file(&path) {
            let _ = cache.decode(&bytes);
        }
        cache
    }

    pub(crate) fn disabled() -> Self {
        Self {
            path: None,
            written_at: None,
            entries: HashMap::new(),
            dirty: false,
        }
    }

    pub(crate) fn lookup(
        &self,
        rel_path_bytes: &[u8],
        identity: &[u8],
        metadata: &std::fs::Metadata,
    ) -> Option<[u8; 32]> {
        let written_at = self.written_at?;
        if !is_outside_racily_clean_window(metadata, written_at) {
            return None;
        }
        let entry = self.entries.get(rel_path_bytes)?;
        if entry.identity.as_slice() == identity {
            Some(entry.sha256)
        } else {
            None
        }
    }

    pub(crate) fn insert(&mut self, rel_path_bytes: Vec<u8>, identity: Vec<u8>, sha256: [u8; 32]) {
        if self.path.is_none()
            || rel_path_bytes.len() > MAX_PATH_BYTES
            || identity.len() > MAX_IDENTITY_BYTES
        {
            return;
        }
        if self.entries.len() >= MAX_ENTRIES && !self.entries.contains_key(&rel_path_bytes) {
            return;
        }
        let unchanged = self
            .entries
            .get(&rel_path_bytes)
            .is_some_and(|existing| existing.identity == identity && existing.sha256 == sha256);
        if unchanged {
            return;
        }
        self.entries
            .insert(rel_path_bytes, CachedHashEntry { identity, sha256 });
        self.dirty = true;
    }

    pub(crate) fn save_if_dirty(&mut self) {
        if !self.dirty {
            return;
        }
        let Some(path) = self.path.as_ref() else {
            return;
        };
        let Some(parent) = path.parent() else {
            return;
        };
        if let Err(error) = ensure_cache_dir(parent) {
            tracing::debug!("skipping task input hash cache directory creation: {error}");
            return;
        }
        let now = SystemTime::now();
        let Ok(since_epoch) = now.duration_since(UNIX_EPOCH) else {
            return;
        };
        let mut encoded = Vec::with_capacity(24 + self.entries.len().saturating_mul(128));
        encoded.extend_from_slice(MAGIC);
        encoded.extend_from_slice(&since_epoch.as_secs().to_le_bytes());
        encoded.extend_from_slice(&since_epoch.subsec_nanos().to_le_bytes());
        let count = u32::try_from(self.entries.len()).unwrap_or(u32::MAX);
        encoded.extend_from_slice(&count.to_le_bytes());
        for (path_bytes, entry) in self.entries.iter().take(count as usize) {
            let Ok(path_len) = u32::try_from(path_bytes.len()) else {
                continue;
            };
            let Ok(id_len) = u16::try_from(entry.identity.len()) else {
                continue;
            };
            encoded.extend_from_slice(&path_len.to_le_bytes());
            encoded.extend_from_slice(path_bytes);
            encoded.extend_from_slice(&id_len.to_le_bytes());
            encoded.extend_from_slice(&entry.identity);
            encoded.extend_from_slice(&entry.sha256);
        }
        let write_result = lpm_common::write_file_atomic_with(
            path,
            lpm_common::AtomicWriteOptions::new().unix_mode(0o600),
            |file| {
                file.write_all(&encoded)?;
                Ok::<(), std::io::Error>(())
            },
        );
        match write_result {
            Ok(()) => {
                self.written_at = Some(now);
                self.dirty = false;
            }
            Err(error) => {
                tracing::debug!("failed to persist task input hash cache: {error}");
            }
        }
    }

    fn decode(&mut self, bytes: &[u8]) -> Option<()> {
        if bytes.len() < 24 || &bytes[..8] != MAGIC {
            return None;
        }
        let written_secs = u64::from_le_bytes(bytes.get(8..16)?.try_into().ok()?);
        let written_nanos = u32::from_le_bytes(bytes.get(16..20)?.try_into().ok()?);
        if written_nanos >= 1_000_000_000 {
            return None;
        }
        let written_at = UNIX_EPOCH.checked_add(Duration::new(written_secs, written_nanos))?;
        let count = u32::from_le_bytes(bytes.get(20..24)?.try_into().ok()?) as usize;
        if count > MAX_ENTRIES {
            return None;
        }
        let mut cursor = 24usize;
        let mut entries = HashMap::with_capacity(count.min(4096));
        for _ in 0..count {
            let path_len_end = cursor.checked_add(4)?;
            let path_len =
                u32::from_le_bytes(bytes.get(cursor..path_len_end)?.try_into().ok()?) as usize;
            if path_len > MAX_PATH_BYTES {
                return None;
            }
            cursor = path_len_end;
            let path_end = cursor.checked_add(path_len)?;
            let path_bytes = bytes.get(cursor..path_end)?.to_vec();
            cursor = path_end;

            let id_len_end = cursor.checked_add(2)?;
            let id_len =
                u16::from_le_bytes(bytes.get(cursor..id_len_end)?.try_into().ok()?) as usize;
            if id_len > MAX_IDENTITY_BYTES {
                return None;
            }
            cursor = id_len_end;
            let id_end = cursor.checked_add(id_len)?;
            let identity = bytes.get(cursor..id_end)?.to_vec();
            cursor = id_end;

            let hash_end = cursor.checked_add(32)?;
            let sha256: [u8; 32] = bytes.get(cursor..hash_end)?.try_into().ok()?;
            cursor = hash_end;

            entries.insert(path_bytes, CachedHashEntry { identity, sha256 });
        }
        if cursor != bytes.len() {
            return None;
        }
        self.written_at = Some(written_at);
        self.entries = entries;
        Some(())
    }
}

fn cache_file_path(root: &LpmRoot, canonical_project: &Path) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(canonical_project.as_os_str().as_encoded_bytes());
    let key = hex::encode(hasher.finalize());
    root.cache_tasks()
        .with_file_name("task-input-hashes")
        .join(format!("{key}.bin"))
}

fn read_bounded_cache_file(path: &Path) -> std::io::Result<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || lpm_common::is_symlink_or_junction(&meta) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    if meta.len() > MAX_CACHE_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "cache file exceeds size cap",
        ));
    }
    std::fs::read(path)
}

fn ensure_cache_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

#[cfg(unix)]
fn is_outside_racily_clean_window(metadata: &std::fs::Metadata, written_at: SystemTime) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    let Ok(written_dur) = written_at.duration_since(UNIX_EPOCH) else {
        return false;
    };
    let Some(cutoff) = written_dur.checked_sub(Duration::from_secs(RACILY_CLEAN_GUARD_SECS)) else {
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

#[cfg(not(unix))]
fn is_outside_racily_clean_window(metadata: &std::fs::Metadata, written_at: SystemTime) -> bool {
    let Some(cutoff) = written_at.checked_sub(Duration::from_secs(RACILY_CLEAN_GUARD_SECS)) else {
        return false;
    };
    metadata.modified().is_ok_and(|modified| modified < cutoff)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_hash_cache_enforces_racily_clean_window_and_rejects_corrupt_files() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("src.ts");
        std::fs::write(&file_path, "export const x = 1;").unwrap();
        let meta = std::fs::symlink_metadata(&file_path).unwrap();
        let rel = b"src.ts".to_vec();
        let identity = vec![1, 2, 3, 4];
        let digest = [0xabu8; 32];

        let cache_path = dir.path().join("cache.bin");
        let mut cache = InputHashCache {
            path: Some(cache_path.clone()),
            written_at: None,
            entries: HashMap::new(),
            dirty: false,
        };
        cache.insert(rel.clone(), identity.clone(), digest);
        cache.save_if_dirty();

        let bytes = std::fs::read(&cache_path).unwrap();
        let mut reloaded = InputHashCache {
            path: Some(cache_path),
            written_at: None,
            entries: HashMap::new(),
            dirty: false,
        };
        assert!(reloaded.decode(&bytes).is_some());
        // Freshly written file is within the 2-second racily-clean window.
        assert!(reloaded.lookup(&rel, &identity, &meta).is_none());

        // Once the cache timestamp is sufficiently newer than the file, lookup hits.
        reloaded.written_at = Some(SystemTime::now() + Duration::from_secs(10));
        assert_eq!(reloaded.lookup(&rel, &identity, &meta), Some(digest));
        // Identity mismatch invalidates.
        assert!(reloaded.lookup(&rel, &[9, 9, 9, 9], &meta).is_none());

        // Truncated or trailing-byte binary files fail decode cleanly.
        let mut truncated = bytes.clone();
        truncated.pop();
        let mut corrupt = InputHashCache::disabled();
        assert!(corrupt.decode(&truncated).is_none());

        let mut trailing = bytes;
        trailing.push(0);
        assert!(corrupt.decode(&trailing).is_none());
    }
}
