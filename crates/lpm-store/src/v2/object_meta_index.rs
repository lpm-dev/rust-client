//! Advisory binary index for `objects/.lpm-object-meta/*.json`.
//!
//! Packs `ObjectRecord` sidecars into a single checksummed, demand-decoded file
//! at `objects/.lpm-object-meta/.index` (`LPMOIDX2`) with a sorted fixed-stride
//! lookup table. Lookups binary-search the raw table in `O(log N)` without
//! deserializing untouched entries, verify the live `<segment>.json` sidecar's
//! file identity (`ino`, `size`, `mtime`, `ctime`) via a single `fstatat`,
//! check the record's 128-bit BLAKE3 digest, and decode only that record.
//!
//! The index is strictly advisory: any missing, symlinked, revoked, modified,
//! truncated, or checksum-invalid entry transparently falls back to reading the
//! authoritative `<segment>.json` sidecar from disk.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::integrity::{MetadataBasis, OBJECT_METADATA_DIR, TreeSnapshot};
use super::object_record::ObjectRecord;
use super::tree_hash::ClonePreservedDigests;

pub(crate) const OBJECT_META_INDEX_FILENAME: &str = ".index";
const OBJECT_META_INDEX_LOCK_FILENAME: &str = ".index.lock";
const OBJECT_META_INDEX_MAGIC: &[u8; 8] = b"LPMOIDX2";
const OBJECT_META_INDEX_HEADER_LEN: usize = 56;
const MAX_SEGMENT_BYTES: usize = 160;
const TABLE_SLOT_BYTES: usize = 240;
const _: () =
    assert!(1 + MAX_SEGMENT_BYTES + 3 + 4 + 4 + 16 + 8 + 8 + 16 + 16 + 4 == TABLE_SLOT_BYTES);
pub(crate) const MAX_OBJECT_META_INDEX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_OBJECT_META_INDEX_ENTRIES: usize = 16_384;

/// File identity stamp binding an advisory `.index` record to its authoritative
/// `<segment>.json` sidecar on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SidecarFileStamp {
    pub(crate) ino: u64,
    pub(crate) size: u64,
    pub(crate) mtime_ns: i128,
    pub(crate) ctime_ns: i128,
}

impl SidecarFileStamp {
    #[cfg(windows)]
    fn from_windows_stamp(win: lpm_common::WindowsFileStamp) -> Self {
        let mut id_bytes = [0u8; 24];
        id_bytes[..8].copy_from_slice(&win.identity.volume.to_le_bytes());
        id_bytes[8..24].copy_from_slice(&win.identity.file_id.to_le_bytes());
        let id_hash = blake3::hash(&id_bytes);
        let ino = u64::from_le_bytes(id_hash.as_bytes()[..8].try_into().unwrap_or([0u8; 8]));
        Self {
            ino,
            size: win.len,
            mtime_ns: i128::from(win.mtime_ns),
            ctime_ns: i128::from(win.ctime_ns),
        }
    }

    #[cfg(not(windows))]
    pub(crate) fn from_metadata(meta: &std::fs::Metadata) -> Option<Self> {
        if !meta.is_file() || lpm_common::is_symlink_or_junction(meta) {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let mtime_ns = i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec());
            let ctime_ns = i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec());
            Some(Self {
                ino: meta.ino(),
                size: meta.len(),
                mtime_ns,
                ctime_ns,
            })
        }
        #[cfg(not(unix))]
        {
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .and_then(|d| i128::try_from(d.as_nanos()).ok())?;
            Some(Self {
                ino: 0,
                size: meta.len(),
                mtime_ns,
                ctime_ns: 0,
            })
        }
    }

    pub(crate) fn from_open_file(file: &std::fs::File) -> Option<Self> {
        #[cfg(windows)]
        {
            lpm_common::windows_regular_file_stamp_from_open_file(file)
                .map(Self::from_windows_stamp)
        }
        #[cfg(not(windows))]
        {
            let meta = file.metadata().ok()?;
            Self::from_metadata(&meta)
        }
    }

    pub(crate) fn read_path_nofollow(path: &Path) -> Option<Self> {
        #[cfg(windows)]
        {
            lpm_common::windows_regular_file_stamp_from_path(path).map(Self::from_windows_stamp)
        }
        #[cfg(not(windows))]
        {
            let meta = std::fs::symlink_metadata(path).ok()?;
            Self::from_metadata(&meta)
        }
    }

    #[cfg(unix)]
    pub(crate) fn read_sidecar_at_fd(meta_dir_fd: libc::c_int, segment: &str) -> Option<Self> {
        let seg_bytes = segment.as_bytes();
        if seg_bytes.is_empty()
            || seg_bytes.len() > MAX_SEGMENT_BYTES
            || seg_bytes.contains(&0)
            || seg_bytes.contains(&b'/')
            || seg_bytes.contains(&b'\\')
        {
            return None;
        }
        let mut name_buf = [0u8; MAX_SEGMENT_BYTES + 8];
        name_buf[..seg_bytes.len()].copy_from_slice(seg_bytes);
        name_buf[seg_bytes.len()..seg_bytes.len() + 5].copy_from_slice(b".json");
        name_buf[seg_bytes.len() + 5] = 0;
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `meta_dir_fd` is a valid directory fd, `name_buf` is NUL-terminated,
        // and `st` is writable.
        if unsafe {
            libc::fstatat(
                meta_dir_fd,
                name_buf.as_ptr().cast::<libc::c_char>(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return None;
        }
        // SAFETY: `fstatat` succeeded and initialized `st`.
        let st = unsafe { st.assume_init() };
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return None;
        }
        #[allow(clippy::unnecessary_cast)]
        let ino = st.st_ino as u64;
        Some(Self {
            ino,
            size: st.st_size.max(0) as u64,
            mtime_ns: i128::from(st.st_mtime) * 1_000_000_000 + i128::from(st.st_mtime_nsec),
            ctime_ns: i128::from(st.st_ctime) * 1_000_000_000 + i128::from(st.st_ctime_nsec),
        })
    }
}

#[derive(Serialize, Deserialize)]
enum CompactMetadataBasis {
    Strict,
    ClonePreserved,
    StructuralWindow,
}

#[derive(Serialize)]
struct CompactTreeSnapshotRef<'a> {
    schema: u32,
    content_integrity: &'a str,
    layout_content_integrity: Option<&'a str>,
    metadata_integrity: &'a str,
    metadata_integrity_no_ctime: Option<&'a str>,
    package_dir_mtime_nanos: Option<[u8; 16]>,
    package_dir_ctime_nanos: Option<[u8; 16]>,
    package_json_size: Option<u64>,
    package_json_mtime_nanos: Option<[u8; 16]>,
    package_json_ctime_nanos: Option<[u8; 16]>,
    package_dir_entry_count: Option<u64>,
    snapshot_captured_at_nanos: Option<[u8; 16]>,
    clone_preserved: Option<&'a ClonePreservedDigests>,
    cloned_after_nanos: Option<[u8; 16]>,
    extracted_after_nanos: Option<[u8; 16]>,
    metadata_basis: CompactMetadataBasis,
}

#[derive(Deserialize)]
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

#[derive(Serialize)]
struct CompactObjectRecordRef<'a> {
    schema: u32,
    source_sri: &'a str,
    object_integrity: &'a str,
    tree_snapshot: CompactTreeSnapshotRef<'a>,
    adopted_link_pkg_dir: Option<&'a str>,
    adopted_link_graph_key_digest: Option<&'a str>,
    readonly_files: bool,
    clean_package_root: bool,
    no_in_tree_markers: bool,
    no_optional_peers: bool,
    optional_peer_names: Option<&'a [String]>,
    has_bin: Option<bool>,
    no_lifecycle_scripts: bool,
    manifest_name: Option<&'a str>,
    manifest_version: Option<&'a str>,
    verified_for: &'a [String],
    has_bundled_node_modules: Option<bool>,
    tree_content_digest: Option<&'a str>,
    expected_file_count: Option<u64>,
    expected_total_bytes: Option<u64>,
    object_dir_mtime_nanos: Option<[u8; 16]>,
    object_dir_ctime_nanos: Option<[u8; 16]>,
    object_dir_ino: Option<u64>,
    object_dir_nlink: Option<u64>,
    package_json_ino: Option<u64>,
    package_json_mtime_nanos: Option<[u8; 16]>,
}

#[derive(Deserialize)]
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

impl<'a> From<&'a TreeSnapshot> for CompactTreeSnapshotRef<'a> {
    fn from(snap: &'a TreeSnapshot) -> Self {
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
            content_integrity: content_integrity.as_str(),
            layout_content_integrity: layout_content_integrity.as_deref(),
            metadata_integrity: metadata_integrity.as_str(),
            metadata_integrity_no_ctime: metadata_integrity_no_ctime.as_deref(),
            package_dir_mtime_nanos: encode_opt_i128(*package_dir_mtime_nanos),
            package_dir_ctime_nanos: encode_opt_i128(*package_dir_ctime_nanos),
            package_json_size: *package_json_size,
            package_json_mtime_nanos: encode_opt_i128(*package_json_mtime_nanos),
            package_json_ctime_nanos: encode_opt_i128(*package_json_ctime_nanos),
            package_dir_entry_count: *package_dir_entry_count,
            snapshot_captured_at_nanos: encode_opt_i128(*snapshot_captured_at_nanos),
            clone_preserved: clone_preserved.as_ref(),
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

impl<'a> From<&'a ObjectRecord> for CompactObjectRecordRef<'a> {
    fn from(rec: &'a ObjectRecord) -> Self {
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
            source_sri: source_sri.as_str(),
            object_integrity: object_integrity.as_str(),
            tree_snapshot: CompactTreeSnapshotRef::from(tree_snapshot),
            adopted_link_pkg_dir: adopted_link_pkg_dir.as_deref(),
            adopted_link_graph_key_digest: adopted_link_graph_key_digest.as_deref(),
            readonly_files: *readonly_files,
            clean_package_root: *clean_package_root,
            no_in_tree_markers: *no_in_tree_markers,
            no_optional_peers: *no_optional_peers,
            optional_peer_names: optional_peer_names.as_deref(),
            has_bin: *has_bin,
            no_lifecycle_scripts: *no_lifecycle_scripts,
            manifest_name: manifest_name.as_deref(),
            manifest_version: manifest_version.as_deref(),
            verified_for: verified_for.as_slice(),
            has_bundled_node_modules: *has_bundled_node_modules,
            tree_content_digest: tree_content_digest.as_deref(),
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

#[derive(Clone, Copy)]
struct TableSlot {
    seg_len: u8,
    seg_buf: [u8; MAX_SEGMENT_BYTES],
    rec_off: u32,
    rec_len: u32,
    rec_blake3: [u8; 16],
    stamp: SidecarFileStamp,
}

impl TableSlot {
    fn segment_bytes(&self) -> &[u8] {
        &self.seg_buf[..usize::from(self.seg_len)]
    }

    fn write_into(&self, out: &mut Vec<u8>) {
        out.push(self.seg_len);
        out.extend_from_slice(&self.seg_buf);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&self.rec_off.to_le_bytes());
        out.extend_from_slice(&self.rec_len.to_le_bytes());
        out.extend_from_slice(&self.rec_blake3);
        out.extend_from_slice(&self.stamp.ino.to_le_bytes());
        out.extend_from_slice(&self.stamp.size.to_le_bytes());
        out.extend_from_slice(&self.stamp.mtime_ns.to_le_bytes());
        out.extend_from_slice(&self.stamp.ctime_ns.to_le_bytes());
        out.extend_from_slice(&[0u8; 4]);
    }

    fn read_from(slot: &[u8]) -> Option<Self> {
        if slot.len() != TABLE_SLOT_BYTES {
            return None;
        }
        let seg_len = slot[0];
        if seg_len == 0 || usize::from(seg_len) > MAX_SEGMENT_BYTES {
            return None;
        }
        let mut seg_buf = [0u8; MAX_SEGMENT_BYTES];
        let seg_end = 1 + MAX_SEGMENT_BYTES;
        seg_buf.copy_from_slice(&slot[1..seg_end]);
        let fields = seg_end + 3;
        let rec_off = u32::from_le_bytes(slot[fields..fields + 4].try_into().ok()?);
        let rec_len = u32::from_le_bytes(slot[fields + 4..fields + 8].try_into().ok()?);
        let mut rec_blake3 = [0u8; 16];
        rec_blake3.copy_from_slice(&slot[fields + 8..fields + 24]);
        let ino = u64::from_le_bytes(slot[fields + 24..fields + 32].try_into().ok()?);
        let size = u64::from_le_bytes(slot[fields + 32..fields + 40].try_into().ok()?);
        let mtime_ns = i128::from_le_bytes(slot[fields + 40..fields + 56].try_into().ok()?);
        let ctime_ns = i128::from_le_bytes(slot[fields + 56..fields + 72].try_into().ok()?);
        Some(Self {
            seg_len,
            seg_buf,
            rec_off,
            rec_len,
            rec_blake3,
            stamp: SidecarFileStamp {
                ino,
                size,
                mtime_ns,
                ctime_ns,
            },
        })
    }
}

/// Demand-decoded binary index holding the verified raw buffer and sorted
/// fixed-stride lookup table. Lookups decode only the requested entry.
#[derive(Debug)]
pub(crate) struct ObjectMetaIndex {
    raw: Vec<u8>,
    entry_count: usize,
    table_offset: usize,
}

impl ObjectMetaIndex {
    fn from_raw(raw: Vec<u8>) -> Option<Self> {
        if raw.len() < OBJECT_META_INDEX_HEADER_LEN {
            return None;
        }
        if &raw[..OBJECT_META_INDEX_MAGIC.len()] != OBJECT_META_INDEX_MAGIC {
            return None;
        }
        let entry_count = u32::from_le_bytes(raw[8..12].try_into().ok()?) as usize;
        if entry_count > MAX_OBJECT_META_INDEX_ENTRIES {
            return None;
        }
        let table_offset = u64::from_le_bytes(raw[16..24].try_into().ok()?) as usize;
        let expected_table_len = entry_count.checked_mul(TABLE_SLOT_BYTES)?;
        let expected_total_len = table_offset.checked_add(expected_table_len)?;
        if table_offset < OBJECT_META_INDEX_HEADER_LEN || expected_total_len != raw.len() {
            return None;
        }
        let expected_digest = &raw[24..56];
        let table_bytes = &raw[table_offset..];
        if blake3::hash(table_bytes).as_bytes() != expected_digest {
            return None;
        }
        Some(Self {
            raw,
            entry_count,
            table_offset,
        })
    }

    #[inline]
    fn slot_slice(&self, idx: usize) -> &[u8] {
        let start = self.table_offset + idx * TABLE_SLOT_BYTES;
        &self.raw[start..start + TABLE_SLOT_BYTES]
    }

    #[inline]
    fn slot_segment_bytes(&self, idx: usize) -> Option<&[u8]> {
        let slot = self.slot_slice(idx);
        let len = usize::from(slot[0]);
        if len == 0 || len > MAX_SEGMENT_BYTES {
            return None;
        }
        Some(&slot[1..1 + len])
    }

    fn find_slot(&self, segment: &str) -> Option<TableSlot> {
        let needle = segment.as_bytes();
        if needle.is_empty() || needle.len() > MAX_SEGMENT_BYTES {
            return None;
        }
        let mut lo = 0usize;
        let mut hi = self.entry_count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let seg = self.slot_segment_bytes(mid)?;
            match seg.cmp(needle) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return TableSlot::read_from(self.slot_slice(mid)),
            }
        }
        None
    }

    /// Looks up `segment`, verifies its authoritative `<segment>.json` sidecar
    /// still matches `live_stamp`, checks the record's 128-bit BLAKE3 digest,
    /// and demand-decodes that single `ObjectRecord`.
    pub(crate) fn get_verified(
        &self,
        segment: &str,
        live_stamp: SidecarFileStamp,
    ) -> Option<ObjectRecord> {
        let slot = self.find_slot(segment)?;
        if slot.stamp != live_stamp {
            return None;
        }
        let start = slot.rec_off as usize;
        let end = start.checked_add(slot.rec_len as usize)?;
        if start < OBJECT_META_INDEX_HEADER_LEN || end > self.table_offset {
            return None;
        }
        let rec_bytes = &self.raw[start..end];
        let actual_hash = blake3::hash(rec_bytes);
        if actual_hash.as_bytes()[..16] != slot.rec_blake3 {
            return None;
        }
        let compact: CompactObjectRecord = rmp_serde::from_slice(rec_bytes).ok()?;
        let record = ObjectRecord::from(compact);
        if !record.is_valid() {
            return None;
        }
        if super::store::sri_to_segment(&record.source_sri)
            .ok()
            .as_deref()
            != Some(segment)
        {
            return None;
        }
        Some(record)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entry_count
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

/// Reads and verifies the `LPMOIDX2` table header without decoding any records.
pub(crate) fn read_object_meta_index(
    meta_dir: &Path,
) -> Option<(SidecarFileStamp, ObjectMetaIndex)> {
    if !is_real_non_symlink_dir(meta_dir) {
        return None;
    }
    let path = object_meta_index_path(meta_dir);
    let mut file = lpm_common::open_nofollow(&path).ok()?;
    let stamp = SidecarFileStamp::from_open_file(&file)?;
    if stamp.size > MAX_OBJECT_META_INDEX_BYTES {
        return None;
    }
    let mut raw = Vec::with_capacity(stamp.size as usize);
    {
        use std::io::Read as _;
        (&mut file)
            .take(MAX_OBJECT_META_INDEX_BYTES.saturating_add(1))
            .read_to_end(&mut raw)
            .ok()?;
    }
    if raw.len() as u64 != stamp.size {
        return None;
    }
    let index = ObjectMetaIndex::from_raw(raw)?;
    Some((stamp, index))
}

struct EncodedEntry<'a> {
    segment: String,
    stamp: SidecarFileStamp,
    rec_blake3: [u8; 16],
    bytes: std::borrow::Cow<'a, [u8]>,
    fresh: bool,
}

fn read_live_sidecar_for_index(
    meta_dir: &Path,
    segment: &str,
) -> Option<(SidecarFileStamp, Vec<u8>, [u8; 16])> {
    if segment.is_empty()
        || segment.len() > MAX_SEGMENT_BYTES
        || segment.contains('/')
        || segment.contains('\\')
        || segment.contains('\0')
    {
        return None;
    }
    let sidecar_path = meta_dir.join(format!("{segment}.json"));
    let mut file = lpm_common::open_nofollow(&sidecar_path).ok()?;
    let stamp = SidecarFileStamp::from_open_file(&file)?;
    if stamp.size > 8 * 1024 {
        return None;
    }
    let mut raw_json = Vec::with_capacity(stamp.size as usize);
    {
        use std::io::Read as _;
        (&mut file)
            .take(8 * 1024 + 1)
            .read_to_end(&mut raw_json)
            .ok()?;
    }
    if raw_json.len() as u64 != stamp.size {
        return None;
    }
    let record: ObjectRecord = serde_json::from_slice(&raw_json).ok()?;
    if !record.is_valid() {
        return None;
    }
    if super::store::sri_to_segment(&record.source_sri)
        .ok()
        .as_deref()
        != Some(segment)
    {
        return None;
    }
    let compact_ref = CompactObjectRecordRef::from(&record);
    let bytes = rmp_serde::to_vec(&compact_ref).ok()?;
    let digest = blake3::hash(&bytes);
    let mut rec_blake3 = [0u8; 16];
    rec_blake3.copy_from_slice(&digest.as_bytes()[..16]);
    Some((stamp, bytes, rec_blake3))
}

const SMALL_DIRTY_REWRITE_INDEX_BYTES: usize = 2 * 1024 * 1024;
const SMALL_DIRTY_REWRITE_MIN_ENTRIES: usize = 16;

fn encode_entries(entries: Vec<EncodedEntry<'_>>) -> Option<Vec<u8>> {
    encode_entries_with_caps(
        entries,
        MAX_OBJECT_META_INDEX_ENTRIES,
        MAX_OBJECT_META_INDEX_BYTES,
    )
}

fn encode_entries_with_caps(
    mut entries: Vec<EncodedEntry<'_>>,
    max_entries: usize,
    max_bytes: u64,
) -> Option<Vec<u8>> {
    // Enforce entry and byte budgets purely in memory without statting every
    // object directory (adopted objects have no `objects/<segment>` dir): keep
    // fresh entries from this flush first, then the most recently modified
    // existing entries that fit within both caps.
    let estimate_bytes = |items: &[EncodedEntry<'_>]| -> usize {
        OBJECT_META_INDEX_HEADER_LEN
            + items
                .iter()
                .map(|e| e.bytes.len() + TABLE_SLOT_BYTES)
                .sum::<usize>()
    };
    if entries.len() > max_entries || (estimate_bytes(&entries) as u64) > max_bytes {
        entries.sort_by(|a, b| {
            b.fresh
                .cmp(&a.fresh)
                .then_with(|| b.stamp.mtime_ns.cmp(&a.stamp.mtime_ns))
                .then_with(|| a.segment.cmp(&b.segment))
        });
        let mut kept = Vec::with_capacity(entries.len().min(max_entries));
        let mut used_bytes = OBJECT_META_INDEX_HEADER_LEN;
        for item in entries {
            if kept.len() >= max_entries {
                break;
            }
            let item_bytes = item.bytes.len() + TABLE_SLOT_BYTES;
            if (used_bytes + item_bytes) as u64 > max_bytes {
                if item.fresh {
                    continue;
                }
                break;
            }
            used_bytes += item_bytes;
            kept.push(item);
        }
        entries = kept;
    }

    if entries.is_empty() {
        return None;
    }

    entries.sort_by(|a, b| a.segment.as_bytes().cmp(b.segment.as_bytes()));

    let records_len: usize = entries.iter().map(|e| e.bytes.len()).sum();
    let table_offset = OBJECT_META_INDEX_HEADER_LEN.checked_add(records_len)?;
    let table_len = entries.len().checked_mul(TABLE_SLOT_BYTES)?;
    let total_len = table_offset.checked_add(table_len)?;
    if (total_len as u64) > max_bytes {
        return None;
    }

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&[0u8; OBJECT_META_INDEX_HEADER_LEN]);

    let mut slots = Vec::with_capacity(entries.len());
    for entry in &entries {
        let seg_bytes = entry.segment.as_bytes();
        if seg_bytes.is_empty() || seg_bytes.len() > MAX_SEGMENT_BYTES {
            continue;
        }
        let rec_off = u32::try_from(out.len()).ok()?;
        let rec_len = u32::try_from(entry.bytes.len()).ok()?;
        out.extend_from_slice(&entry.bytes);
        let mut seg_buf = [0u8; MAX_SEGMENT_BYTES];
        seg_buf[..seg_bytes.len()].copy_from_slice(seg_bytes);
        slots.push(TableSlot {
            seg_len: seg_bytes.len() as u8,
            seg_buf,
            rec_off,
            rec_len,
            rec_blake3: entry.rec_blake3,
            stamp: entry.stamp,
        });
    }

    let actual_table_offset = out.len();
    for slot in &slots {
        slot.write_into(&mut out);
    }
    let table_digest = blake3::hash(&out[actual_table_offset..]);

    out[0..8].copy_from_slice(OBJECT_META_INDEX_MAGIC);
    out[8..12].copy_from_slice(&(slots.len() as u32).to_le_bytes());
    out[12..16].copy_from_slice(&0u32.to_le_bytes());
    out[16..24].copy_from_slice(&(actual_table_offset as u64).to_le_bytes());
    out[24..56].copy_from_slice(table_digest.as_bytes());
    Some(out)
}

/// Best-effort non-blocking merge of `dirty_segments` (`true` = refresh from
/// authoritative `<segment>.json` under lock, `false` = remove) into
/// `objects/.lpm-object-meta/.index`.
///
/// Re-reading only dirty sidecars under `.index.lock` prevents concurrent
/// installs from overwriting newer records with stale snapshots, while copying
/// untouched existing record bytes directly keeps merges O(total bytes) with
/// zero deserialization or cloning of untouched entries.
///
/// Returns `Some(dirty_segments)` when `.index.lock` is busy so the caller can
/// re-queue the taken updates instead of silently discarding them.
pub(crate) fn merge_and_write_object_meta_index(
    meta_dir: &Path,
    dirty_segments: HashMap<String, bool>,
) -> Option<HashMap<String, bool>> {
    if dirty_segments.is_empty() || !is_real_non_symlink_dir(meta_dir) {
        return None;
    }
    let has_removal = dirty_segments.values().any(|&upsert| !upsert);
    if !has_removal
        && dirty_segments.len() < SMALL_DIRTY_REWRITE_MIN_ENTRIES
        && let Some(stamp) = SidecarFileStamp::read_path_nofollow(&object_meta_index_path(meta_dir))
        && stamp.size > SMALL_DIRTY_REWRITE_INDEX_BYTES as u64
    {
        return None;
    }
    let lock_path = meta_dir.join(OBJECT_META_INDEX_LOCK_FILENAME);
    let _guard = match lpm_common::acquire_single_file_exclusive_lock_within(
        &lock_path,
        std::time::Duration::ZERO,
    ) {
        Ok(Some(guard)) => guard,
        Ok(None) => return Some(dirty_segments),
        Err(_) => return None,
    };

    let existing = read_object_meta_index(meta_dir).map(|(_, idx)| idx);
    let mut existing_slots: HashMap<String, TableSlot> = HashMap::new();
    if let Some(ref idx) = existing {
        existing_slots.reserve(idx.entry_count);
        for i in 0..idx.entry_count {
            if let Some(slot) = TableSlot::read_from(idx.slot_slice(i))
                && let Ok(seg) = std::str::from_utf8(slot.segment_bytes())
            {
                existing_slots.insert(seg.to_owned(), slot);
            }
        }
    }

    let mut changed = false;
    let mut merged: Vec<EncodedEntry<'_>> =
        Vec::with_capacity(existing_slots.len() + dirty_segments.len());

    // Process dirty segments first against authoritative disk sidecars under lock.
    for (segment, should_upsert) in &dirty_segments {
        let prev = existing_slots.remove(segment);
        if !*should_upsert {
            if prev.is_some() {
                changed = true;
            }
            continue;
        }
        match read_live_sidecar_for_index(meta_dir, segment) {
            Some((stamp, bytes, rec_blake3)) => {
                let prev_bytes_match = prev.is_some_and(|p| {
                    p.stamp == stamp
                        && p.rec_blake3 == rec_blake3
                        && existing.as_ref().is_some_and(|idx| {
                            let start = p.rec_off as usize;
                            start.checked_add(p.rec_len as usize).is_some_and(|end| {
                                start >= OBJECT_META_INDEX_HEADER_LEN
                                    && end <= idx.table_offset
                                    && idx.raw[start..end] == bytes[..]
                            })
                        })
                });
                if !prev_bytes_match {
                    changed = true;
                }
                merged.push(EncodedEntry {
                    segment: segment.clone(),
                    stamp,
                    rec_blake3,
                    bytes: std::borrow::Cow::Owned(bytes),
                    fresh: true,
                });
            }
            None => {
                if prev.is_some() {
                    changed = true;
                }
            }
        }
    }

    if !changed {
        return None;
    }

    if let Some(ref idx) = existing {
        for (segment, slot) in existing_slots {
            let start = slot.rec_off as usize;
            let Some(end) = start.checked_add(slot.rec_len as usize) else {
                continue;
            };
            if start < OBJECT_META_INDEX_HEADER_LEN || end > idx.table_offset {
                continue;
            }
            merged.push(EncodedEntry {
                segment,
                stamp: slot.stamp,
                rec_blake3: slot.rec_blake3,
                bytes: std::borrow::Cow::Borrowed(&idx.raw[start..end]),
                fresh: false,
            });
        }
    }

    let target = object_meta_index_path(meta_dir);
    let Some(bytes) = encode_entries(merged) else {
        let _ = std::fs::remove_file(&target);
        return None;
    };
    let _ = lpm_common::write_file_atomic_with(
        &target,
        lpm_common::AtomicWriteOptions::new()
            .durability(lpm_common::atomic_write::Durability::Atomic),
        |file| {
            use std::io::Write as _;
            file.write_all(&bytes)
        },
    );
    None
}

/// Best-effort removal of `objects/.lpm-object-meta/.index` (e.g. on prune or eviction).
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

    fn write_sidecar(meta_dir: &Path, sri: &str, rec: &ObjectRecord) -> (String, SidecarFileStamp) {
        let seg = crate::v2::store::sri_to_segment(sri).expect("valid sri");
        let path = meta_dir.join(format!("{seg}.json"));
        let json = serde_json::to_vec(rec).unwrap();
        lpm_common::write_file_atomic(&path, &json).unwrap();
        let stamp = SidecarFileStamp::read_path_nofollow(&path).unwrap();
        (seg, stamp)
    }

    #[test]
    fn object_meta_index_roundtrips_verifies_live_sidecar_stamp_and_removes_entries() {
        let dir = tempfile::tempdir().unwrap();
        let objects_root = dir.path().join("objects");
        let meta_dir = objects_root.join(OBJECT_METADATA_DIR);
        std::fs::create_dir_all(&meta_dir).unwrap();

        let sri_a = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let sri_b = "sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA==";
        let rec_a = sample_record(sri_a);
        let rec_b = sample_record(sri_b);
        let (seg_a, stamp_a) = write_sidecar(&meta_dir, sri_a, &rec_a);
        let (seg_b, stamp_b) = write_sidecar(&meta_dir, sri_b, &rec_b);

        let mut dirty = HashMap::new();
        dirty.insert(seg_a.clone(), true);
        dirty.insert(seg_b.clone(), true);
        assert!(merge_and_write_object_meta_index(&meta_dir, dirty).is_none());

        let (_, loaded) = read_object_meta_index(&meta_dir).expect("index should load cleanly");
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded.get_verified(&seg_a, stamp_a), Some(rec_a.clone()));
        assert_eq!(loaded.get_verified(&seg_b, stamp_b), Some(rec_b.clone()));

        // Replacing `<seg_a>.json` on disk (e.g. appending `verified_for`) invalidates
        // the indexed entry immediately via live file stamp mismatch.
        let mut updated_a = rec_a;
        updated_a.verified_for.push("alias@1.0.0".to_string());
        let (_, new_stamp_a) = write_sidecar(&meta_dir, sri_a, &updated_a);
        assert_ne!(stamp_a, new_stamp_a);
        assert!(
            loaded.get_verified(&seg_a, new_stamp_a).is_none(),
            "modified sidecar must miss advisory index and fall back to disk"
        );

        // Removing `seg_a` updates the index while preserving `seg_b` verbatim.
        let mut rem = HashMap::new();
        rem.insert(seg_a.clone(), false);
        assert!(merge_and_write_object_meta_index(&meta_dir, rem).is_none());

        let (_, loaded2) = read_object_meta_index(&meta_dir).expect("updated index should load");
        assert_eq!(loaded2.len(), 1);
        assert!(loaded2.get_verified(&seg_a, new_stamp_a).is_none());
        assert_eq!(loaded2.get_verified(&seg_b, stamp_b), Some(rec_b));
    }

    #[test]
    fn object_meta_index_rejects_corrupted_table_corrupted_record_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let objects_root = dir.path().join("objects");
        let meta_dir = objects_root.join(OBJECT_METADATA_DIR);
        std::fs::create_dir_all(&meta_dir).unwrap();

        let sri = "sha512-CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA==";
        let rec = sample_record(sri);
        let (seg, stamp) = write_sidecar(&meta_dir, sri, &rec);

        let mut dirty = HashMap::new();
        dirty.insert(seg.clone(), true);
        assert!(merge_and_write_object_meta_index(&meta_dir, dirty).is_none());

        let idx_path = object_meta_index_path(&meta_dir);
        let valid_bytes = std::fs::read(&idx_path).unwrap();

        // Corrupting a byte in the table fails whole-index open fail-closed.
        let mut bad_table = valid_bytes.clone();
        let last = bad_table.len() - 1;
        bad_table[last] ^= 0xff;
        std::fs::write(&idx_path, &bad_table).unwrap();
        assert!(
            read_object_meta_index(&meta_dir).is_none(),
            "corrupted table checksum must be rejected fail-closed"
        );

        // Corrupting a byte in the record payload fails per-record BLAKE3 verification,
        // and flushing that same segment self-heals the corrupt payload bytes.
        #[cfg(unix)]
        let mut bad_rec = valid_bytes.clone();
        #[cfg(not(unix))]
        let mut bad_rec = valid_bytes;
        bad_rec[OBJECT_META_INDEX_HEADER_LEN] ^= 0xff;
        std::fs::write(&idx_path, &bad_rec).unwrap();
        let (_, idx) = read_object_meta_index(&meta_dir).expect("table still intact");
        assert!(
            idx.get_verified(&seg, stamp).is_none(),
            "corrupted record payload must be rejected fail-closed"
        );
        let mut heal = HashMap::new();
        heal.insert(seg.clone(), true);
        assert!(merge_and_write_object_meta_index(&meta_dir, heal).is_none());
        let (_, healed) = read_object_meta_index(&meta_dir).expect("healed index must load");
        assert_eq!(
            healed.get_verified(&seg, stamp),
            Some(rec),
            "flush must self-heal corrupted payload bytes even when stamp and digest match"
        );

        #[cfg(unix)]
        {
            let real_idx = dir.path().join("outside.index");
            std::fs::write(&real_idx, &valid_bytes).unwrap();
            std::fs::remove_file(&idx_path).unwrap();
            std::os::unix::fs::symlink(&real_idx, &idx_path).unwrap();
            assert!(
                read_object_meta_index(&meta_dir).is_none(),
                "symlinked .index must be rejected"
            );
        }
    }

    #[test]
    fn object_meta_index_trims_oldest_entries_and_retains_fresh_instead_of_freezing_at_cap() {
        let mk = |seg: &str, mtime_ns: i128, fresh: bool| {
            let payload = vec![0x42u8; 32];
            let digest = blake3::hash(&payload);
            let mut rec_blake3 = [0u8; 16];
            rec_blake3.copy_from_slice(&digest.as_bytes()[..16]);
            EncodedEntry {
                segment: seg.to_string(),
                stamp: SidecarFileStamp {
                    ino: 1,
                    size: 32,
                    mtime_ns,
                    ctime_ns: mtime_ns,
                },
                rec_blake3,
                bytes: std::borrow::Cow::Owned(payload),
                fresh,
            }
        };

        let entries = vec![
            mk("adopted-newest", 9_000, false),
            mk("alive-oldest", 1_000, false),
            mk("alive-mid", 5_000, false),
            mk("fresh-entry", 2_000, true),
        ];
        let encoded = encode_entries_with_caps(entries, 2, MAX_OBJECT_META_INDEX_BYTES)
            .expect("over-cap encode must trim rather than freeze");
        let parsed = ObjectMetaIndex::from_raw(encoded).expect("trimmed index must parse cleanly");
        assert_eq!(parsed.len(), 2);
        assert!(parsed.find_slot("fresh-entry").is_some());
        assert!(parsed.find_slot("adopted-newest").is_some());
        assert!(parsed.find_slot("alive-mid").is_none());
        assert!(parsed.find_slot("alive-oldest").is_none());
    }

    #[test]
    fn object_meta_index_returns_dirty_set_when_lock_is_busy_and_throttles_small_dirty_rewrite() {
        let dir = tempfile::tempdir().unwrap();
        let objects_root = dir.path().join("objects");
        let meta_dir = objects_root.join(OBJECT_METADATA_DIR);
        std::fs::create_dir_all(&meta_dir).unwrap();

        let sri = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let rec = sample_record(sri);
        let (seg, _) = write_sidecar(&meta_dir, sri, &rec);

        // Hold `.index.lock` externally: merge must return the taken dirty map so
        // the caller can re-queue it without dropping updates.
        let lock_path = meta_dir.join(OBJECT_META_INDEX_LOCK_FILENAME);
        let held = lpm_common::acquire_single_file_exclusive_lock_within(
            &lock_path,
            std::time::Duration::ZERO,
        )
        .unwrap()
        .expect("acquire external index lock");
        let mut dirty = HashMap::new();
        dirty.insert(seg.clone(), true);
        let returned = merge_and_write_object_meta_index(&meta_dir, dirty);
        assert_eq!(
            returned.as_ref().and_then(|m| m.get(&seg).copied()),
            Some(true),
            "busy lock must return dirty set for re-queuing"
        );
        drop(held);

        // A >2 MiB existing `.index` must skip rewriting when fewer than 16 upserts
        // are pending and there are no removals.
        let idx_path = object_meta_index_path(&meta_dir);
        let large_placeholder = vec![0u8; SMALL_DIRTY_REWRITE_INDEX_BYTES + 4096];
        std::fs::write(&idx_path, &large_placeholder).unwrap();
        let stamp_before = SidecarFileStamp::read_path_nofollow(&idx_path).unwrap();
        let mut small_dirty = HashMap::new();
        small_dirty.insert(seg, true);
        assert!(merge_and_write_object_meta_index(&meta_dir, small_dirty).is_none());
        let stamp_after = SidecarFileStamp::read_path_nofollow(&idx_path).unwrap();
        assert_eq!(
            stamp_before, stamp_after,
            "small dirty upsert set must not rewrite a multi-MiB index"
        );
    }
}
