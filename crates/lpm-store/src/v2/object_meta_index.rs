//! Advisory binary index for `objects/.lpm-object-meta/*.json`.
//!
//! Warm installs previously opened, `fstat`ed, read, closed, and JSON-parsed
//! one `<sri>.json` sidecar per cached package (545–1,400 files per install).
//! This module packs those `ObjectRecord`s into a single checksummed binary
//! snapshot at `objects/.lpm-object-meta/.index` loaded once per validation
//! batch.
//!
//! The index is strictly advisory: every entry is still checked against live
//! `statx(object_dir)` and `statx(package.json)` anchors, and any miss,
//! corruption, or anchor mismatch falls back to the authoritative per-object
//! `<sri>.json` file on disk.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::integrity::{MetadataBasis, OBJECT_METADATA_DIR, TreeSnapshot};
use super::object_record::ObjectRecord;
use super::tree_hash::ClonePreservedDigests;

pub(crate) const OBJECT_META_INDEX_FILENAME: &str = ".index";
const OBJECT_META_INDEX_LOCK_FILENAME: &str = ".index.lock";
const OBJECT_META_INDEX_MAGIC: &[u8; 8] = b"LPMOIDX1";
const OBJECT_META_INDEX_HEADER_LEN: usize = OBJECT_META_INDEX_MAGIC.len() + 32;
pub(crate) const MAX_OBJECT_META_INDEX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_OBJECT_META_INDEX_ENTRIES: usize = 32_768;

// MessagePack has no native 128-bit integer type, so timestamps use exact
// little-endian `[u8; 16]` bytes inside compact positional wire structs.
#[derive(Serialize, Deserialize)]
enum CompactMetadataBasis {
    Strict,
    ClonePreserved,
    StructuralWindow,
}

#[derive(Serialize, Deserialize)]
struct CompactTreeSnapshot {
    schema: u32,
    content_integrity: String,
    layout_content_integrity: Option<String>,
    metadata_integrity: String,
    metadata_integrity_no_ctime: Option<String>,
    package_dir_mtime_nanos: Option<[u8; 16]>,
    package_dir_ctime_nanos: Option<[u8; 16]>,
    package_json_size: Option<u64>,
    package_json_mtime_nanos: Option<[u8; 16]>,
    package_json_ctime_nanos: Option<[u8; 16]>,
    package_dir_entry_count: Option<u64>,
    snapshot_captured_at_nanos: Option<[u8; 16]>,
    clone_preserved: Option<ClonePreservedDigests>,
    cloned_after_nanos: Option<[u8; 16]>,
    extracted_after_nanos: Option<[u8; 16]>,
    metadata_basis: CompactMetadataBasis,
}

#[derive(Serialize, Deserialize)]
struct CompactObjectRecord {
    schema: u32,
    source_sri: String,
    object_integrity: String,
    tree_snapshot: CompactTreeSnapshot,
    adopted_link_pkg_dir: Option<String>,
    adopted_link_graph_key_digest: Option<String>,
    readonly_files: bool,
    clean_package_root: bool,
    no_in_tree_markers: bool,
    no_optional_peers: bool,
    optional_peer_names: Option<Vec<String>>,
    has_bin: Option<bool>,
    no_lifecycle_scripts: bool,
    manifest_name: Option<String>,
    manifest_version: Option<String>,
    verified_for: Vec<String>,
    has_bundled_node_modules: Option<bool>,
    tree_content_digest: Option<String>,
    expected_file_count: Option<u64>,
    expected_total_bytes: Option<u64>,
    object_dir_mtime_nanos: Option<[u8; 16]>,
    object_dir_ctime_nanos: Option<[u8; 16]>,
    object_dir_ino: Option<u64>,
    object_dir_nlink: Option<u64>,
    package_json_ino: Option<u64>,
    package_json_mtime_nanos: Option<[u8; 16]>,
}

fn encode_opt_i128(v: Option<i128>) -> Option<[u8; 16]> {
    v.map(i128::to_le_bytes)
}

fn decode_opt_i128(v: Option<[u8; 16]>) -> Option<i128> {
    v.map(i128::from_le_bytes)
}

impl From<&TreeSnapshot> for CompactTreeSnapshot {
    fn from(snap: &TreeSnapshot) -> Self {
        let TreeSnapshot {
            schema,
            content_integrity,
            layout_content_integrity,
            metadata_integrity,
            metadata_integrity_no_ctime,
            package_dir_mtime_nanos,
            package_dir_ctime_nanos,
            package_json_size,
            package_json_mtime_nanos,
            package_json_ctime_nanos,
            package_dir_entry_count,
            snapshot_captured_at_nanos,
            clone_preserved,
            cloned_after_nanos,
            extracted_after_nanos,
            metadata_basis,
        } = snap;
        Self {
            schema: *schema,
            content_integrity: content_integrity.clone(),
            layout_content_integrity: layout_content_integrity.clone(),
            metadata_integrity: metadata_integrity.clone(),
            metadata_integrity_no_ctime: metadata_integrity_no_ctime.clone(),
            package_dir_mtime_nanos: encode_opt_i128(*package_dir_mtime_nanos),
            package_dir_ctime_nanos: encode_opt_i128(*package_dir_ctime_nanos),
            package_json_size: *package_json_size,
            package_json_mtime_nanos: encode_opt_i128(*package_json_mtime_nanos),
            package_json_ctime_nanos: encode_opt_i128(*package_json_ctime_nanos),
            package_dir_entry_count: *package_dir_entry_count,
            snapshot_captured_at_nanos: encode_opt_i128(*snapshot_captured_at_nanos),
            clone_preserved: clone_preserved.clone(),
            cloned_after_nanos: encode_opt_i128(*cloned_after_nanos),
            extracted_after_nanos: encode_opt_i128(*extracted_after_nanos),
            metadata_basis: match metadata_basis {
                MetadataBasis::Strict => CompactMetadataBasis::Strict,
                MetadataBasis::ClonePreserved => CompactMetadataBasis::ClonePreserved,
                MetadataBasis::StructuralWindow => CompactMetadataBasis::StructuralWindow,
            },
        }
    }
}

impl From<CompactTreeSnapshot> for TreeSnapshot {
    fn from(snap: CompactTreeSnapshot) -> Self {
        Self {
            schema: snap.schema,
            content_integrity: snap.content_integrity,
            layout_content_integrity: snap.layout_content_integrity,
            metadata_integrity: snap.metadata_integrity,
            metadata_integrity_no_ctime: snap.metadata_integrity_no_ctime,
            package_dir_mtime_nanos: decode_opt_i128(snap.package_dir_mtime_nanos),
            package_dir_ctime_nanos: decode_opt_i128(snap.package_dir_ctime_nanos),
            package_json_size: snap.package_json_size,
            package_json_mtime_nanos: decode_opt_i128(snap.package_json_mtime_nanos),
            package_json_ctime_nanos: decode_opt_i128(snap.package_json_ctime_nanos),
            package_dir_entry_count: snap.package_dir_entry_count,
            snapshot_captured_at_nanos: decode_opt_i128(snap.snapshot_captured_at_nanos),
            clone_preserved: snap.clone_preserved,
            cloned_after_nanos: decode_opt_i128(snap.cloned_after_nanos),
            extracted_after_nanos: decode_opt_i128(snap.extracted_after_nanos),
            metadata_basis: match snap.metadata_basis {
                CompactMetadataBasis::Strict => MetadataBasis::Strict,
                CompactMetadataBasis::ClonePreserved => MetadataBasis::ClonePreserved,
                CompactMetadataBasis::StructuralWindow => MetadataBasis::StructuralWindow,
            },
        }
    }
}

impl From<&ObjectRecord> for CompactObjectRecord {
    fn from(rec: &ObjectRecord) -> Self {
        let ObjectRecord {
            schema,
            source_sri,
            object_integrity,
            tree_snapshot,
            adopted_link_pkg_dir,
            adopted_link_graph_key_digest,
            readonly_files,
            clean_package_root,
            no_in_tree_markers,
            no_optional_peers,
            optional_peer_names,
            has_bin,
            no_lifecycle_scripts,
            manifest_name,
            manifest_version,
            verified_for,
            has_bundled_node_modules,
            tree_content_digest,
            expected_file_count,
            expected_total_bytes,
            object_dir_mtime_nanos,
            object_dir_ctime_nanos,
            object_dir_ino,
            object_dir_nlink,
            package_json_ino,
            package_json_mtime_nanos,
        } = rec;
        Self {
            schema: *schema,
            source_sri: source_sri.clone(),
            object_integrity: object_integrity.clone(),
            tree_snapshot: CompactTreeSnapshot::from(tree_snapshot),
            adopted_link_pkg_dir: adopted_link_pkg_dir.clone(),
            adopted_link_graph_key_digest: adopted_link_graph_key_digest.clone(),
            readonly_files: *readonly_files,
            clean_package_root: *clean_package_root,
            no_in_tree_markers: *no_in_tree_markers,
            no_optional_peers: *no_optional_peers,
            optional_peer_names: optional_peer_names.clone(),
            has_bin: *has_bin,
            no_lifecycle_scripts: *no_lifecycle_scripts,
            manifest_name: manifest_name.clone(),
            manifest_version: manifest_version.clone(),
            verified_for: verified_for.clone(),
            has_bundled_node_modules: *has_bundled_node_modules,
            tree_content_digest: tree_content_digest.clone(),
            expected_file_count: *expected_file_count,
            expected_total_bytes: *expected_total_bytes,
            object_dir_mtime_nanos: encode_opt_i128(*object_dir_mtime_nanos),
            object_dir_ctime_nanos: encode_opt_i128(*object_dir_ctime_nanos),
            object_dir_ino: *object_dir_ino,
            object_dir_nlink: *object_dir_nlink,
            package_json_ino: *package_json_ino,
            package_json_mtime_nanos: encode_opt_i128(*package_json_mtime_nanos),
        }
    }
}

impl From<CompactObjectRecord> for ObjectRecord {
    fn from(rec: CompactObjectRecord) -> Self {
        Self {
            schema: rec.schema,
            source_sri: rec.source_sri,
            object_integrity: rec.object_integrity,
            tree_snapshot: TreeSnapshot::from(rec.tree_snapshot),
            adopted_link_pkg_dir: rec.adopted_link_pkg_dir,
            adopted_link_graph_key_digest: rec.adopted_link_graph_key_digest,
            readonly_files: rec.readonly_files,
            clean_package_root: rec.clean_package_root,
            no_in_tree_markers: rec.no_in_tree_markers,
            no_optional_peers: rec.no_optional_peers,
            optional_peer_names: rec.optional_peer_names,
            has_bin: rec.has_bin,
            no_lifecycle_scripts: rec.no_lifecycle_scripts,
            manifest_name: rec.manifest_name,
            manifest_version: rec.manifest_version,
            verified_for: rec.verified_for,
            has_bundled_node_modules: rec.has_bundled_node_modules,
            tree_content_digest: rec.tree_content_digest,
            expected_file_count: rec.expected_file_count,
            expected_total_bytes: rec.expected_total_bytes,
            object_dir_mtime_nanos: decode_opt_i128(rec.object_dir_mtime_nanos),
            object_dir_ctime_nanos: decode_opt_i128(rec.object_dir_ctime_nanos),
            object_dir_ino: rec.object_dir_ino,
            object_dir_nlink: rec.object_dir_nlink,
            package_json_ino: rec.package_json_ino,
            package_json_mtime_nanos: decode_opt_i128(rec.package_json_mtime_nanos),
        }
    }
}

pub(crate) fn object_meta_dir_for_objects_root(objects_root: &Path) -> PathBuf {
    objects_root.join(OBJECT_METADATA_DIR)
}

pub(crate) fn object_meta_index_path(meta_dir: &Path) -> PathBuf {
    meta_dir.join(OBJECT_META_INDEX_FILENAME)
}

fn is_real_non_symlink_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| meta.is_dir() && !lpm_common::is_symlink_or_junction(&meta))
}

/// Reads and validates `objects/.lpm-object-meta/.index`.
///
/// Returns `None` on missing, symlinked, oversized, truncated, checksum-invalid,
/// or malformed files so callers transparently fall back to per-object sidecars.
pub(crate) fn read_object_meta_index(meta_dir: &Path) -> Option<HashMap<String, ObjectRecord>> {
    if !is_real_non_symlink_dir(meta_dir) {
        return None;
    }
    let path = object_meta_index_path(meta_dir);
    let raw = lpm_common::read_file_capped_nofollow(&path, MAX_OBJECT_META_INDEX_BYTES).ok()?;
    decode_object_meta_index(&raw)
}

fn encode_object_meta_index(entries: &HashMap<String, ObjectRecord>) -> Option<Vec<u8>> {
    if entries.len() > MAX_OBJECT_META_INDEX_ENTRIES {
        return None;
    }
    let wire: Vec<(&str, CompactObjectRecord)> = entries
        .iter()
        .map(|(segment, record)| (segment.as_str(), CompactObjectRecord::from(record)))
        .collect();
    let payload = rmp_serde::to_vec(&wire).ok()?;
    let total_len = OBJECT_META_INDEX_HEADER_LEN.checked_add(payload.len())?;
    if (total_len as u64) > MAX_OBJECT_META_INDEX_BYTES {
        return None;
    }
    let digest = blake3::hash(&payload);
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(OBJECT_META_INDEX_MAGIC);
    out.extend_from_slice(digest.as_bytes());
    out.extend_from_slice(&payload);
    Some(out)
}

fn decode_object_meta_index(raw: &[u8]) -> Option<HashMap<String, ObjectRecord>> {
    if raw.len() < OBJECT_META_INDEX_HEADER_LEN {
        return None;
    }
    if &raw[..OBJECT_META_INDEX_MAGIC.len()] != OBJECT_META_INDEX_MAGIC {
        return None;
    }
    let expected_digest = &raw[OBJECT_META_INDEX_MAGIC.len()..OBJECT_META_INDEX_HEADER_LEN];
    let payload = &raw[OBJECT_META_INDEX_HEADER_LEN..];
    let actual_digest = blake3::hash(payload);
    if actual_digest.as_bytes() != expected_digest {
        return None;
    }
    let wire: Vec<(String, CompactObjectRecord)> = rmp_serde::from_slice(payload).ok()?;
    if wire.len() > MAX_OBJECT_META_INDEX_ENTRIES {
        return None;
    }
    let mut parsed = HashMap::with_capacity(wire.len());
    for (segment, compact) in wire {
        let record = ObjectRecord::from(compact);
        if !segment.is_empty()
            && !segment.contains('/')
            && !segment.contains('\\')
            && record.is_valid()
        {
            parsed.insert(segment, record);
        }
    }
    Some(parsed)
}

/// Best-effort non-blocking merge of `updates` (`Some` = upsert, `None` = remove)
/// into `objects/.lpm-object-meta/.index`.
///
/// Uses a non-blocking exclusive lock and `Durability::Atomic` rename so
/// concurrent installs never block or pay `fsync` latency on an advisory cache.
pub(crate) fn merge_and_write_object_meta_index(
    meta_dir: &Path,
    updates: HashMap<String, Option<ObjectRecord>>,
) {
    if updates.is_empty() || !is_real_non_symlink_dir(meta_dir) {
        return;
    }
    let lock_path = meta_dir.join(OBJECT_META_INDEX_LOCK_FILENAME);
    let Ok(Some(_guard)) = lpm_common::acquire_single_file_exclusive_lock_within(
        &lock_path,
        std::time::Duration::ZERO,
    ) else {
        return;
    };

    let mut entries = read_object_meta_index(meta_dir).unwrap_or_default();
    let mut changed = false;
    for (segment, update) in updates {
        match update {
            Some(record) if record.is_valid() => {
                if entries.get(&segment) != Some(&record) {
                    entries.insert(segment, record);
                    changed = true;
                }
            }
            Some(_) => {}
            None => {
                if entries.remove(&segment).is_some() {
                    changed = true;
                }
            }
        }
    }
    if !changed {
        return;
    }
    if entries.len() > MAX_OBJECT_META_INDEX_ENTRIES {
        return;
    }
    let Some(bytes) = encode_object_meta_index(&entries) else {
        return;
    };
    let target = object_meta_index_path(meta_dir);
    let _ = lpm_common::write_file_atomic_with(
        &target,
        lpm_common::AtomicWriteOptions::new()
            .durability(lpm_common::atomic_write::Durability::Atomic),
        |file| {
            use std::io::Write as _;
            file.write_all(&bytes)
        },
    );
}

/// Best-effort removal of `objects/.lpm-object-meta/.index` (e.g. on prune).
pub(crate) fn remove_object_meta_index_best_effort(meta_dir: &Path) {
    if !is_real_non_symlink_dir(meta_dir) {
        return;
    }
    let _ = std::fs::remove_file(object_meta_index_path(meta_dir));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::integrity::{MetadataBasis, TreeSnapshot};
    use crate::v2::tree_hash::TreeContentSchema;

    fn sample_record(sri: &str) -> ObjectRecord {
        let digest =
            "sha256-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
        let mut rec = ObjectRecord::new(
            sri,
            digest.clone(),
            TreeSnapshot {
                schema: TreeContentSchema::SequentialV1.snapshot_schema(),
                content_integrity: digest.clone(),
                layout_content_integrity: None,
                metadata_integrity: digest,
                metadata_integrity_no_ctime: None,
                package_dir_mtime_nanos: None,
                package_dir_ctime_nanos: None,
                package_json_size: None,
                package_json_mtime_nanos: None,
                package_json_ctime_nanos: None,
                package_dir_entry_count: None,
                snapshot_captured_at_nanos: Some(2_000),
                clone_preserved: None,
                cloned_after_nanos: None,
                extracted_after_nanos: Some(1_000),
                metadata_basis: MetadataBasis::StructuralWindow,
            },
        );
        rec.expected_file_count = Some(5);
        rec.expected_total_bytes = Some(1024);
        rec.manifest_name = Some("demo".to_string());
        rec.manifest_version = Some("1.0.0".to_string());
        rec.object_dir_mtime_nanos = Some(1_700_000_000_000_000_123);
        rec.object_dir_ctime_nanos = Some(1_700_000_000_000_000_456);
        rec.package_json_mtime_nanos = Some(1_700_000_000_000_000_789);
        assert!(rec.is_valid(), "sample record must satisfy is_valid()");
        rec
    }

    #[test]
    fn object_meta_index_roundtrips_merges_and_removes_entries() {
        let dir = tempfile::tempdir().unwrap();
        let meta_dir = dir.path().join(OBJECT_METADATA_DIR);
        std::fs::create_dir_all(&meta_dir).unwrap();

        let rec_a = sample_record("sha512-AAAA");
        let rec_b = sample_record("sha512-BBBB");
        let mut batch1 = HashMap::new();
        batch1.insert("sha512-0001".to_string(), Some(rec_a.clone()));
        batch1.insert("sha512-0002".to_string(), Some(rec_b.clone()));
        merge_and_write_object_meta_index(&meta_dir, batch1);

        let loaded = read_object_meta_index(&meta_dir).expect("index should decode cleanly");
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded.get("sha512-0001"), Some(&rec_a));
        assert_eq!(loaded.get("sha512-0002"), Some(&rec_b));

        let mut batch2 = HashMap::new();
        batch2.insert("sha512-0001".to_string(), None);
        merge_and_write_object_meta_index(&meta_dir, batch2);

        let loaded2 = read_object_meta_index(&meta_dir).expect("updated index should decode");
        assert_eq!(loaded2.len(), 1);
        assert!(!loaded2.contains_key("sha512-0001"));
        assert_eq!(loaded2.get("sha512-0002"), Some(&rec_b));
    }

    #[test]
    fn object_meta_index_rejects_corrupted_checksum_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let meta_dir = dir.path().join(OBJECT_METADATA_DIR);
        std::fs::create_dir_all(&meta_dir).unwrap();

        let mut batch = HashMap::new();
        batch.insert(
            "sha512-0001".to_string(),
            Some(sample_record("sha512-AAAA")),
        );
        merge_and_write_object_meta_index(&meta_dir, batch);

        let idx_path = object_meta_index_path(&meta_dir);
        let mut corrupted = std::fs::read(&idx_path).unwrap();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0xff;
        std::fs::write(&idx_path, corrupted).unwrap();
        assert!(
            read_object_meta_index(&meta_dir).is_none(),
            "corrupted checksum must be rejected fail-closed"
        );

        #[cfg(unix)]
        {
            let real_idx = dir.path().join("outside.index");
            let mut valid = HashMap::new();
            valid.insert(
                "sha512-0001".to_string(),
                Some(sample_record("sha512-AAAA")),
            );
            let encoded = encode_object_meta_index(
                &valid
                    .into_iter()
                    .filter_map(|(k, v)| v.map(|r| (k, r)))
                    .collect(),
            )
            .unwrap();
            std::fs::write(&real_idx, encoded).unwrap();
            std::fs::remove_file(&idx_path).unwrap();
            std::os::unix::fs::symlink(&real_idx, &idx_path).unwrap();
            assert!(
                read_object_meta_index(&meta_dir).is_none(),
                "symlinked .index must be rejected"
            );
        }
    }
}
