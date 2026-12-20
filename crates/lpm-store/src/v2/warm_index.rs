//! Compact binary index for warm virtual-store link reuse.
//!
//! Stores verified `(graph_key_digest -> source_sri_hash, deps_hash,
//! package.json stat stamp, sidecar mtime, script/bin flags)` records in a
//! single file at `<v2_root>/warm-link-index.bin`. On warm installs under
//! `ObjectIntegrityPolicy::Source`, a single `symlink_metadata` check on
//! `links/<key>/node_modules/<pkg>/package.json` proves the entry is intact
//! without re-reading `objects/` sidecars, link sidecars, tree snapshots, or
//! dependency symlinks.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::graph_key::GraphKey;
use super::store::DepLink;

const WARM_INDEX_MAGIC: &[u8; 8] = b"LPMWLI01";
const WARM_INDEX_FILENAME: &str = "warm-link-index.bin";
const WARM_INDEX_MAX_BYTES: u64 = 16 * 1024 * 1024;
const WARM_INDEX_MAX_ENTRIES: usize = 100_000;
const RECORD_BYTES: usize = 32 + 32 + 32 + 8 + 8 + 4 + 8 + 4 + 8 + 8 + 8 + 4 + 8 + 4 + 1;
const RACILY_CLEAN_WINDOW_NANOS: i128 = 2_000_000_000;

pub(crate) const FLAG_HAS_INSTALL_SCRIPTS: u8 = 1 << 0;
pub(crate) const FLAG_HAS_BINS: u8 = 1 << 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PkgJsonStamp {
    pub(crate) size: u64,
    pub(crate) mtime_secs: i64,
    pub(crate) mtime_nanos: u32,
    pub(crate) ctime_secs: i64,
    pub(crate) ctime_nanos: u32,
    pub(crate) dev: u64,
    pub(crate) ino: u64,
}

impl PkgJsonStamp {
    pub(crate) fn from_metadata(meta: &std::fs::Metadata) -> Option<Self> {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return None;
        }
        let modified = meta.modified().ok()?;
        let (mtime_secs, mtime_nanos) = system_time_parts(modified)?;
        #[cfg(unix)]
        let (ctime_secs, ctime_nanos, dev, ino) = {
            use std::os::unix::fs::MetadataExt as _;
            (
                meta.ctime(),
                u32::try_from(meta.ctime_nsec()).unwrap_or(0),
                meta.dev(),
                meta.ino(),
            )
        };
        #[cfg(not(unix))]
        let (ctime_secs, ctime_nanos, dev, ino) = (0, 0, 0, 0);
        Some(Self {
            size: meta.len(),
            mtime_secs,
            mtime_nanos,
            ctime_secs,
            ctime_nanos,
            dev,
            ino,
        })
    }

    pub(crate) fn is_racily_clean_safe(&self, now_nanos: i128) -> bool {
        let mtime_ns = i128::from(self.mtime_secs) * 1_000_000_000 + i128::from(self.mtime_nanos);
        let latest = if self.ctime_secs != 0 || self.ctime_nanos != 0 {
            let ctime_ns =
                i128::from(self.ctime_secs) * 1_000_000_000 + i128::from(self.ctime_nanos);
            mtime_ns.max(ctime_ns)
        } else {
            mtime_ns
        };
        now_nanos.saturating_sub(latest) >= RACILY_CLEAN_WINDOW_NANOS
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WarmLinkRecord {
    pub(crate) source_sri_hash: [u8; 32],
    pub(crate) deps_hash: [u8; 32],
    pub(crate) pkg_json_stamp: PkgJsonStamp,
    pub(crate) pkg_dir_mtime_secs: i64,
    pub(crate) pkg_dir_mtime_nanos: u32,
    pub(crate) sidecar_mtime_secs: i64,
    pub(crate) sidecar_mtime_nanos: u32,
    pub(crate) flags: u8,
}

impl WarmLinkRecord {
    #[inline]
    pub(crate) fn has_install_scripts(&self) -> bool {
        self.flags & FLAG_HAS_INSTALL_SCRIPTS != 0
    }

    pub(crate) fn is_racily_clean_safe(&self, now_nanos: i128) -> bool {
        if !self.pkg_json_stamp.is_racily_clean_safe(now_nanos) {
            return false;
        }
        let dir_ns = i128::from(self.pkg_dir_mtime_secs) * 1_000_000_000
            + i128::from(self.pkg_dir_mtime_nanos);
        now_nanos.saturating_sub(dir_ns) >= RACILY_CLEAN_WINDOW_NANOS
    }

    pub(crate) fn sidecar_mtime(&self) -> Option<SystemTime> {
        if self.sidecar_mtime_secs == 0 && self.sidecar_mtime_nanos == 0 {
            return None;
        }
        system_time_from_parts(self.sidecar_mtime_secs, self.sidecar_mtime_nanos)
    }
}

pub(crate) struct WarmLinkIndex {
    path: PathBuf,
    entries: HashMap<[u8; 32], WarmLinkRecord>,
    dirty: bool,
    enabled: bool,
}

impl WarmLinkIndex {
    pub(crate) fn load(store_root: &Path) -> Self {
        let enabled = !warm_index_disabled_by_env();
        let path = store_root.join(WARM_INDEX_FILENAME);
        let entries = if enabled {
            lpm_common::read_file_capped(&path, WARM_INDEX_MAX_BYTES)
                .ok()
                .and_then(|bytes| decode_warm_index(&bytes))
                .unwrap_or_default()
        } else {
            HashMap::new()
        };
        Self {
            path,
            entries,
            dirty: false,
            enabled,
        }
    }

    #[inline]
    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled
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
        if self.entries.len() >= WARM_INDEX_MAX_ENTRIES && !self.entries.contains_key(&key) {
            self.entries.clear();
        }
        self.entries.insert(key, record);
        self.dirty = true;
    }

    pub(crate) fn remove(&mut self, key: &[u8; 32]) {
        if self.entries.remove(key).is_some() {
            self.dirty = true;
        }
    }

    pub(crate) fn flush(&mut self) {
        if !self.enabled || !self.dirty {
            return;
        }
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let encoded = encode_warm_index(&self.entries);
        if lpm_common::write_file_atomic_with_options(
            &self.path,
            encoded,
            lpm_common::AtomicWriteOptions::new().owner_only(),
        )
        .is_ok()
        {
            self.dirty = false;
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

pub(crate) fn hash_deps_and_tree(deps: &[DepLink], tree_digest: Option<&str>) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"lpm-warm-deps-v1\0");
    if let Some(tree) = tree_digest {
        hasher.update(b"t");
        hasher.update(tree.as_bytes());
    }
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

/// Conservatively classify whether a materialized package directory could have
/// install-phase lifecycle scripts or bin entries without full JSON parsing.
pub(crate) fn inspect_package_flags(pkg_dir: &Path) -> u8 {
    let mut flags = 0u8;
    if lpm_security::native_build::has_binding_gyp(pkg_dir) {
        flags |= FLAG_HAS_INSTALL_SCRIPTS;
    }
    let pkg_json = pkg_dir.join("package.json");
    let Ok(content) =
        lpm_common::read_text_file_capped(&pkg_json, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    else {
        return FLAG_HAS_INSTALL_SCRIPTS | FLAG_HAS_BINS;
    };
    let raw = lpm_common::strip_utf8_bom_str(&content).as_bytes();
    let has_escape = raw.contains(&b'\\');
    if has_escape || raw.windows(7).any(|w| w == b"install") {
        flags |= FLAG_HAS_INSTALL_SCRIPTS;
    }
    if has_escape || raw.windows(5).any(|w| w == b"\"bin\"") {
        flags |= FLAG_HAS_BINS;
    }
    flags
}

pub(crate) fn now_unix_nanos() -> i128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| {
        i128::from(d.as_secs()) * 1_000_000_000 + i128::from(d.subsec_nanos())
    })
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

fn encode_warm_index(entries: &HashMap<[u8; 32], WarmLinkRecord>) -> Vec<u8> {
    let count = entries.len().min(WARM_INDEX_MAX_ENTRIES);
    let mut out = Vec::with_capacity(12 + count.saturating_mul(RECORD_BYTES));
    out.extend_from_slice(WARM_INDEX_MAGIC);
    out.extend_from_slice(&(count as u32).to_le_bytes());
    for (key, rec) in entries.iter().take(count) {
        out.extend_from_slice(key);
        out.extend_from_slice(&rec.source_sri_hash);
        out.extend_from_slice(&rec.deps_hash);
        out.extend_from_slice(&rec.pkg_json_stamp.size.to_le_bytes());
        out.extend_from_slice(&rec.pkg_json_stamp.mtime_secs.to_le_bytes());
        out.extend_from_slice(&rec.pkg_json_stamp.mtime_nanos.to_le_bytes());
        out.extend_from_slice(&rec.pkg_json_stamp.ctime_secs.to_le_bytes());
        out.extend_from_slice(&rec.pkg_json_stamp.ctime_nanos.to_le_bytes());
        out.extend_from_slice(&rec.pkg_json_stamp.dev.to_le_bytes());
        out.extend_from_slice(&rec.pkg_json_stamp.ino.to_le_bytes());
        out.extend_from_slice(&rec.pkg_dir_mtime_secs.to_le_bytes());
        out.extend_from_slice(&rec.pkg_dir_mtime_nanos.to_le_bytes());
        out.extend_from_slice(&rec.sidecar_mtime_secs.to_le_bytes());
        out.extend_from_slice(&rec.sidecar_mtime_nanos.to_le_bytes());
        out.push(rec.flags);
    }
    out
}

fn decode_warm_index(bytes: &[u8]) -> Option<HashMap<[u8; 32], WarmLinkRecord>> {
    if bytes.len() < 12 || &bytes[..8] != WARM_INDEX_MAGIC {
        return None;
    }
    let count = usize::try_from(u32::from_le_bytes(bytes[8..12].try_into().ok()?)).ok()?;
    if count > WARM_INDEX_MAX_ENTRIES {
        return None;
    }
    let expected_len = 12usize.checked_add(count.checked_mul(RECORD_BYTES)?)?;
    if bytes.len() != expected_len {
        return None;
    }
    let mut entries = HashMap::with_capacity(count);
    let mut pos = 12usize;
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
        let size = u64::from_le_bytes(take(&mut pos, 8)?.try_into().ok()?);
        let mtime_secs = i64::from_le_bytes(take(&mut pos, 8)?.try_into().ok()?);
        let mtime_nanos = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?);
        let ctime_secs = i64::from_le_bytes(take(&mut pos, 8)?.try_into().ok()?);
        let ctime_nanos = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?);
        let dev = u64::from_le_bytes(take(&mut pos, 8)?.try_into().ok()?);
        let ino = u64::from_le_bytes(take(&mut pos, 8)?.try_into().ok()?);
        let pkg_dir_mtime_secs = i64::from_le_bytes(take(&mut pos, 8)?.try_into().ok()?);
        let pkg_dir_mtime_nanos = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?);
        let sidecar_mtime_secs = i64::from_le_bytes(take(&mut pos, 8)?.try_into().ok()?);
        let sidecar_mtime_nanos = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?);
        let flags = *take(&mut pos, 1)?.first()?;
        entries.insert(
            key,
            WarmLinkRecord {
                source_sri_hash,
                deps_hash,
                pkg_json_stamp: PkgJsonStamp {
                    size,
                    mtime_secs,
                    mtime_nanos,
                    ctime_secs,
                    ctime_nanos,
                    dev,
                    ino,
                },
                pkg_dir_mtime_secs,
                pkg_dir_mtime_nanos,
                sidecar_mtime_secs,
                sidecar_mtime_nanos,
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

    #[test]
    fn warm_index_roundtrips_records_and_rejects_corrupt_payloads() {
        let mut map = HashMap::new();
        let key = [0x11; 32];
        let rec = WarmLinkRecord {
            source_sri_hash: [0x22; 32],
            deps_hash: [0x33; 32],
            pkg_json_stamp: PkgJsonStamp {
                size: 420,
                mtime_secs: 1_700_000_000,
                mtime_nanos: 123_456_789,
                ctime_secs: 1_700_000_001,
                ctime_nanos: 987_654_321,
                dev: 42,
                ino: 9999,
            },
            pkg_dir_mtime_secs: 1_700_000_000,
            pkg_dir_mtime_nanos: 555_000,
            sidecar_mtime_secs: 1_700_000_002,
            sidecar_mtime_nanos: 500,
            flags: FLAG_HAS_BINS,
        };
        map.insert(key, rec);
        let encoded = encode_warm_index(&map);
        let decoded = decode_warm_index(&encoded).expect("valid index must decode");
        assert_eq!(decoded.get(&key), Some(&rec));
        assert!(!rec.has_install_scripts());

        assert!(decode_warm_index(b"").is_none());
        assert!(decode_warm_index(b"BADMAGIC\x00\x00\x00\x00").is_none());
        assert!(decode_warm_index(&encoded[..encoded.len() - 1]).is_none());
        let mut oversized = Vec::from(&WARM_INDEX_MAGIC[..]);
        oversized.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_warm_index(&oversized).is_none());
    }

    #[test]
    fn inspect_package_flags_detects_scripts_and_bins_conservatively() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"plain","version":"1.0.0"}"#,
        )
        .unwrap();
        assert_eq!(inspect_package_flags(dir.path()), 0);

        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"cli","version":"1.0.0","bin":{"cli":"./cli.js"}}"#,
        )
        .unwrap();
        assert_eq!(inspect_package_flags(dir.path()), FLAG_HAS_BINS);

        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"native","version":"1.0.0","scripts":{"postinstall":"node build.js"}}"#,
        )
        .unwrap();
        assert_eq!(inspect_package_flags(dir.path()), FLAG_HAS_INSTALL_SCRIPTS);
    }
}
