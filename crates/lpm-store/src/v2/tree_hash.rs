use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};

use lpm_common::LpmError;
use lpm_common::is_symlink_or_junction;
use lpm_extractor::{ExtractedDirStamp, ExtractedFileDigest, ExtractedFileStamp, ExtractedTree};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::integrity::{OBJECT_INTEGRITY_FILENAME, TREE_SNAPSHOT_FILENAME};

mod metadata_walk;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TreeMetadataDigests {
    pub(crate) metadata: String,
    pub(crate) metadata_no_ctime: String,
}

/// Digests over what every copy of a tree keeps: file modes, sizes and
/// modification times, directory modes and link targets. They leave out
/// change times and directory times, which a clone (`clonefile`) and an
/// archive round trip both reset, so a link cloned from an object has the
/// object's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ClonePreservedDigests {
    /// File modification times to the nanosecond, as a clone keeps them.
    pub(crate) clone: String,
    /// File modification times to the second, as an archive keeps them.
    pub(crate) restored: String,
}

impl ClonePreservedDigests {
    pub(crate) fn is_valid(&self) -> bool {
        valid_sha256_digest(&self.clone) && valid_sha256_digest(&self.restored)
    }
}

/// What a link's warm check measured of its tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CloneCheck {
    /// Its strict digest, with change times, when asked for.
    pub(crate) strict: Option<String>,
    /// Its strict ctime-free digest, when the strict digest and the
    /// whole-second one are both asked for.
    pub(crate) strict_no_ctime: Option<String>,
    pub(crate) clone: String,
    /// Its whole-second digest, when asked for.
    pub(crate) restored: Option<String>,
    /// The earliest and latest change times of any entry. Changing an
    /// entry moves its change time to the present, and a clone gives every
    /// entry the time it was cloned.
    pub(crate) min_change_time_nanos: i128,
    pub(crate) max_change_time_nanos: i128,
}

fn valid_sha256_digest(value: &str) -> bool {
    value
        .strip_prefix("sha256-")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn finish_sha256(hasher: Sha256) -> String {
    format!("sha256-{}", hex::encode(hasher.finalize()))
}

struct PreservedHasher {
    clone: Sha256,
    restored: Option<Sha256>,
    min_change_time_nanos: i128,
    max_change_time_nanos: i128,
}

impl PreservedHasher {
    fn new(with_restored: bool) -> Self {
        let mut clone = Sha256::new();
        clone.update(b"lpm-tree-clone-preserved-v1\0");
        let restored = with_restored.then(|| {
            let mut restored = Sha256::new();
            restored.update(b"lpm-tree-restored-v1\0");
            restored
        });
        Self {
            clone,
            restored,
            min_change_time_nanos: i128::MAX,
            max_change_time_nanos: i128::MIN,
        }
    }

    #[expect(clippy::too_many_arguments)]
    fn update(
        &mut self,
        kind: &[u8],
        relative: &[u8],
        mode: u32,
        len: u64,
        modified_time_nanos: i128,
        change_time_nanos: i128,
        payload: &[u8],
    ) {
        self.min_change_time_nanos = self.min_change_time_nanos.min(change_time_nanos);
        self.max_change_time_nanos = self.max_change_time_nanos.max(change_time_nanos);
        let (len, modified_time_nanos) = if kind == b"file" {
            (len, modified_time_nanos)
        } else {
            (payload.len() as u64, 0)
        };
        hash_tree_metadata_fields(
            &mut self.clone,
            kind,
            relative,
            mode,
            len,
            modified_time_nanos,
            0,
            payload,
        );
        if let Some(restored) = self.restored.as_mut() {
            hash_tree_metadata_fields(
                restored,
                kind,
                relative,
                mode,
                len,
                modified_time_nanos
                    .div_euclid(1_000_000_000)
                    .saturating_mul(1_000_000_000),
                0,
                payload,
            );
        }
    }
}

pub(crate) struct TreeMetadataHasher {
    with_ctime: Option<Sha256>,
    without_ctime: Option<Sha256>,
    preserved: Option<PreservedHasher>,
}

impl TreeMetadataHasher {
    pub(crate) fn new() -> Self {
        Self {
            with_ctime: Some(Sha256::new()),
            without_ctime: Some(Sha256::new()),
            preserved: None,
        }
    }

    pub(crate) fn strict_only() -> Self {
        Self {
            with_ctime: Some(Sha256::new()),
            without_ctime: None,
            preserved: None,
        }
    }

    /// [`Self::new`] that also measures what [`ClonePreservedDigests`] cover.
    pub(crate) fn with_clone_preserved() -> Self {
        Self {
            preserved: Some(PreservedHasher::new(true)),
            ..Self::new()
        }
    }

    /// Only what a [`CloneCheck`] asks for: the clone digest and change
    /// times always, the rest when wanted.
    fn for_clone_check(with_strict: bool, with_restored: bool) -> Self {
        Self {
            with_ctime: with_strict.then(Sha256::new),
            without_ctime: (with_strict && with_restored).then(Sha256::new),
            preserved: Some(PreservedHasher::new(with_restored)),
        }
    }

    fn update_record(
        &mut self,
        kind: &[u8],
        relative: &[u8],
        metadata: &ObjectTreeEntry,
        payload: &[u8],
    ) {
        self.update_fields(
            kind,
            relative,
            metadata.mode,
            metadata.len,
            metadata.modified_time_nanos,
            metadata.change_time_nanos,
            payload,
        );
    }

    #[expect(clippy::too_many_arguments)]
    pub(crate) fn update_fields(
        &mut self,
        kind: &[u8],
        relative: &[u8],
        mode: u32,
        len: u64,
        modified_time_nanos: i128,
        change_time_nanos: i128,
        payload: &[u8],
    ) {
        if let Some(with_ctime) = self.with_ctime.as_mut() {
            hash_tree_metadata_fields(
                with_ctime,
                kind,
                relative,
                mode,
                len,
                modified_time_nanos,
                change_time_nanos,
                payload,
            );
        }
        if let Some(preserved) = self.preserved.as_mut() {
            preserved.update(
                kind,
                relative,
                mode,
                len,
                modified_time_nanos,
                change_time_nanos,
                payload,
            );
        }
        if let Some(without_ctime) = self.without_ctime.as_mut() {
            // Restored archives (GNU tar, zip CI caches) often truncate mtimes
            // to whole seconds and produce different directory st_size across
            // filesystems, so normalize both along with zeroing ctime.
            let restored_len = if kind == b"dir" { 0 } else { len };
            let restored_mtime_nanos = modified_time_nanos
                .div_euclid(1_000_000_000)
                .saturating_mul(1_000_000_000);
            hash_tree_metadata_fields(
                without_ctime,
                kind,
                relative,
                mode,
                restored_len,
                restored_mtime_nanos,
                0,
                payload,
            );
        }
    }

    fn finish_metadata(&mut self) -> Option<TreeMetadataDigests> {
        Some(TreeMetadataDigests {
            metadata: finish_sha256(self.with_ctime.take()?),
            metadata_no_ctime: finish_sha256(self.without_ctime.take()?),
        })
    }

    pub(crate) fn finish(mut self) -> TreeMetadataDigests {
        self.finish_metadata()
            .expect("TreeMetadataHasher::finish requires dual-digest mode")
    }

    pub(crate) fn finish_strict(self) -> String {
        finish_sha256(
            self.with_ctime
                .expect("TreeMetadataHasher::finish_strict requires a strict digest"),
        )
    }

    pub(crate) fn finish_with_preserved(mut self) -> (TreeMetadataDigests, ClonePreservedDigests) {
        let metadata = self
            .finish_metadata()
            .expect("finish_with_preserved requires TreeMetadataHasher::with_clone_preserved");
        let check = self.finish_clone_check();
        let restored = check
            .restored
            .expect("finish_with_preserved requires TreeMetadataHasher::with_clone_preserved");
        (
            metadata,
            ClonePreservedDigests {
                clone: check.clone,
                restored,
            },
        )
    }

    fn finish_clone_check(&mut self) -> CloneCheck {
        let preserved = self
            .preserved
            .take()
            .expect("a clone check requires clone-preserved hashing");
        CloneCheck {
            strict: self.with_ctime.take().map(finish_sha256),
            strict_no_ctime: self.without_ctime.take().map(finish_sha256),
            clone: finish_sha256(preserved.clone),
            restored: preserved.restored.map(finish_sha256),
            min_change_time_nanos: preserved.min_change_time_nanos,
            max_change_time_nanos: preserved.max_change_time_nanos,
        }
    }
}

#[derive(Debug)]
pub(crate) struct TreeIntegrities {
    pub(crate) content: String,
    pub(crate) metadata: String,
    pub(crate) metadata_no_ctime: String,
    pub(crate) stats: ObjectTreeStats,
    pub(crate) content_schema: TreeContentSchema,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TreeContentSchema {
    SequentialV1,
    EntryDigestV2,
}

impl TreeContentSchema {
    pub(crate) fn from_snapshot_schema(schema: u32) -> Option<Self> {
        match schema {
            1 => Some(Self::SequentialV1),
            2 => Some(Self::EntryDigestV2),
            _ => None,
        }
    }

    pub(crate) fn snapshot_schema(self) -> u32 {
        match self {
            Self::SequentialV1 => 1,
            Self::EntryDigestV2 => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ObjectTreeStats {
    pub(crate) file_count: u64,
    pub(crate) dir_count: u64,
    pub(crate) symlink_count: u64,
    pub(crate) unpacked_bytes: u64,
}

pub(crate) struct StreamedTreeBuilder {
    file_digests: HashMap<PathBuf, [u8; 32]>,
}

#[derive(Clone, Copy)]
pub(crate) enum TreeMetadataKind {
    Directory,
    File,
    Symlink,
}

pub(crate) struct TreeMetadataBuilder {
    records: Vec<TreeMetadataRecord>,
}

struct TreeMetadataRecord {
    kind: TreeMetadataKind,
    relative: Vec<u8>,
    mode: u32,
    len: u64,
    modified_time_nanos: i128,
    change_time_nanos: i128,
    payload: Vec<u8>,
}

impl TreeMetadataBuilder {
    pub(crate) fn new() -> Self {
        Self {
            records: Vec::new(),
        }
    }

    pub(crate) fn reserve(
        &mut self,
        root: &Path,
        path: &Path,
        kind: TreeMetadataKind,
    ) -> Result<usize, LpmError> {
        let relative = relative_path_bytes(root, path)?;
        let index = self.records.len();
        self.records.push(TreeMetadataRecord {
            kind,
            relative,
            mode: 0,
            len: 0,
            modified_time_nanos: 0,
            change_time_nanos: 0,
            payload: Vec::new(),
        });
        Ok(index)
    }

    pub(crate) fn refresh(
        &mut self,
        index: usize,
        path: &Path,
        payload: Vec<u8>,
    ) -> Result<(), LpmError> {
        let metadata = std::fs::symlink_metadata(path).map_err(|error| {
            LpmError::Store(format!(
                "failed to stat materialized tree entry {}: {error}",
                path.display()
            ))
        })?;
        let record = self.records.get_mut(index).ok_or_else(|| {
            LpmError::Store("invalid materialized tree metadata record index".into())
        })?;
        record.mode = object_entry_mode(&metadata);
        record.len = metadata.len();
        record.modified_time_nanos = modified_time_nanos(&metadata);
        record.change_time_nanos = change_time_nanos(&metadata);
        record.payload = payload;
        Ok(())
    }

    pub(crate) fn record(
        &mut self,
        root: &Path,
        path: &Path,
        kind: TreeMetadataKind,
        payload: Vec<u8>,
    ) -> Result<(), LpmError> {
        let index = self.reserve(root, path, kind)?;
        self.refresh(index, path, payload)
    }

    #[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
    pub(crate) fn record_with_metadata(
        &mut self,
        root: &Path,
        path: &Path,
        kind: TreeMetadataKind,
        metadata: &std::fs::Metadata,
        payload: Vec<u8>,
    ) -> Result<(), LpmError> {
        let index = self.reserve(root, path, kind)?;
        let record = self.records.get_mut(index).ok_or_else(|| {
            LpmError::Store("invalid materialized tree metadata record index".into())
        })?;
        record.mode = object_entry_mode(metadata);
        record.len = metadata.len();
        record.modified_time_nanos = modified_time_nanos(metadata);
        record.change_time_nanos = change_time_nanos(metadata);
        record.payload = payload;
        Ok(())
    }

    pub(crate) fn finish(self) -> TreeMetadataDigests {
        let mut hasher = TreeMetadataHasher::new();
        for record in self.records {
            hasher.update_fields(
                record.kind.tag(),
                &record.relative,
                record.mode,
                record.len,
                record.modified_time_nanos,
                record.change_time_nanos,
                &record.payload,
            );
        }
        hasher.finish()
    }
}

impl TreeMetadataKind {
    fn tag(self) -> &'static [u8] {
        match self {
            Self::Directory => b"dir",
            Self::File => b"file",
            Self::Symlink => b"symlink",
        }
    }
}

impl StreamedTreeBuilder {
    pub(crate) fn from_extraction(file_digests: Vec<ExtractedFileDigest>) -> Self {
        let mut digests_by_path = HashMap::with_capacity(file_digests.len());
        for entry in file_digests {
            let relative = entry.relative_path.as_path();
            if is_object_metadata_sidecar_name(
                Path::new(""),
                relative.parent().unwrap_or_else(|| Path::new("")),
                relative.file_name().unwrap_or_else(|| OsStr::new("")),
            ) {
                continue;
            }
            digests_by_path.insert(entry.relative_path, entry.blake3_digest);
        }
        Self {
            file_digests: digests_by_path,
        }
    }

    pub(crate) fn finish(mut self, dir: &Path) -> Result<TreeIntegrities, LpmError> {
        compute_entry_digest_tree_integrities_with_digests(dir, &mut self.file_digests)
    }
}

pub(crate) fn is_root_os_junk_relative_path(path: &Path) -> bool {
    let mut comps = path.components();
    matches!(
        (comps.next(), comps.next()),
        (Some(std::path::Component::Normal(name)), None)
            if name
                .to_str()
                .is_some_and(|n| matches!(n, ".DS_Store" | "Thumbs.db" | "desktop.ini"))
    )
}

pub(crate) struct ExtractedTreeIntegritiesWithBlake3 {
    pub(crate) integrities: TreeIntegrities,
    pub(crate) clone_preserved: Option<ClonePreservedDigests>,
    pub(crate) tree_content_digest: Option<String>,
    pub(crate) non_junk_files: u64,
    pub(crate) non_junk_bytes: u64,
}

/// The integrities [`StreamedTreeBuilder::finish`] computes by walking the
/// extracted tree, computed instead from what extraction recorded as it
/// ended: each file's stamp and BLAKE3 digest, and each directory's stamp.
///
/// Also returns the tree's [`ClonePreservedDigests`] when asked for them.
///
/// `None` when the records can't stand in for the walk: no directory stamps,
/// a file without a stamp, a path that isn't a plain relative path, two
/// records for one path, or a file inside a root directory named like store
/// metadata. Walk the tree then.
#[cfg(test)]
pub(crate) fn extracted_tree_integrities(
    tree: &ExtractedTree,
    with_clone_preserved: bool,
) -> Option<(TreeIntegrities, Option<ClonePreservedDigests>)> {
    extracted_tree_integrities_with_source_content_and_blake3(tree, with_clone_preserved, None)
        .map(|out| (out.integrities, out.clone_preserved))
}

#[cfg(unix)]
fn cmp_unix_relative_path_bytes(a: &Path, b: &Path) -> std::cmp::Ordering {
    use std::os::unix::ffi::OsStrExt as _;
    let ab = a.as_os_str().as_bytes();
    let bb = b.as_os_str().as_bytes();
    ab.split(|&byte| byte == b'/')
        .filter(|seg| !seg.is_empty() && *seg != b".")
        .cmp(
            bb.split(|&byte| byte == b'/')
                .filter(|seg| !seg.is_empty() && *seg != b"."),
        )
}

/// Like [`extracted_tree_integrities`], but when `source_content_override` is
/// `Some(source_object_integrity)` (under `ObjectIntegrityPolicy::Source`),
/// skips the `EntryDigestV2` `content_root` SHA-256 and records the
/// source-derived content identity directly, while also returning the inline
/// `lpm-tree-content-blake3-v1` digest computed in the same sorted pass when
/// per-file extraction digests are available.
pub(crate) fn extracted_tree_integrities_with_source_content_and_blake3(
    tree: &ExtractedTree,
    with_clone_preserved: bool,
    source_content_override: Option<String>,
) -> Option<ExtractedTreeIntegritiesWithBlake3> {
    if source_content_override.is_none() && !tree.digests_computed {
        return None;
    }
    enum Entry<'a> {
        Directory(&'a ExtractedDirStamp),
        File(&'a ExtractedFileDigest, &'a ExtractedFileStamp),
    }

    let directories = tree.directories.as_deref()?;
    let mut entries: Vec<(&Path, Entry<'_>)> =
        Vec::with_capacity(tree.files.len() + directories.len());
    for directory in directories {
        if !starts_with_object_metadata_name(&directory.relative_path) {
            entries.push((&directory.relative_path, Entry::Directory(directory)));
        }
    }
    for file in &tree.files {
        if starts_with_object_metadata_name(&file.relative_path) {
            // A root file with such a name is store metadata to the walk too;
            // a file below a root directory with one fails the walk.
            if file.relative_path.components().nth(1).is_some() {
                return None;
            }
            continue;
        }
        entries.push((
            &file.relative_path,
            Entry::File(file, file.source_stamp.as_ref()?),
        ));
    }
    // The walk visits each directory's entries in name order, depth first:
    // the order of their relative paths compared component by component.
    #[cfg(unix)]
    entries.sort_unstable_by(|(a, _), (b, _)| cmp_unix_relative_path_bytes(a, b));
    #[cfg(not(unix))]
    entries.sort_unstable_by_key(|(path, _)| *path);
    if entries.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return None;
    }

    let mut content_root = source_content_override.is_none().then(|| {
        let mut h = Sha256::new();
        h.update(b"lpm-tree-entry-digest-v2\0");
        h
    });
    let mut blake3_content = tree.digests_computed.then(|| {
        let mut h = blake3::Hasher::new();
        h.update(b"lpm-tree-content-blake3-v1\0");
        h
    });
    let mut metadata_hasher = if with_clone_preserved {
        TreeMetadataHasher::with_clone_preserved()
    } else {
        TreeMetadataHasher::new()
    };
    let mut stats = ObjectTreeStats::default();
    let mut non_junk_files = 0u64;
    let mut non_junk_bytes = 0u64;
    let mut relative = Vec::with_capacity(128);
    for (path, entry) in entries {
        let rel_bytes: &[u8] = {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt as _;
                let raw = path.as_os_str().as_bytes();
                let already_canonical = !raw.is_empty()
                    && raw[0] != b'/'
                    && raw[raw.len() - 1] != b'/'
                    && !raw.windows(2).any(|w| w == b"//")
                    && !raw
                        .split(|&b| b == b'/')
                        .any(|seg| seg == b"." || seg == b"..");
                if already_canonical {
                    raw
                } else {
                    relative.clear();
                    for component in path.components() {
                        let std::path::Component::Normal(name) = component else {
                            return None;
                        };
                        if !relative.is_empty() {
                            relative.push(b'/');
                        }
                        push_os_str_bytes(&mut relative, name);
                    }
                    &relative
                }
            }
            #[cfg(not(unix))]
            {
                relative.clear();
                for component in path.components() {
                    let std::path::Component::Normal(name) = component else {
                        return None;
                    };
                    if !relative.is_empty() {
                        relative.push(b'/');
                    }
                    push_os_str_bytes(&mut relative, name);
                }
                &relative
            }
        };
        match entry {
            Entry::Directory(directory) => {
                stats.dir_count = stats.dir_count.saturating_add(1);
                #[cfg(unix)]
                let (dir_mode, dir_ctime_ns) = (directory.mode, i128::from(directory.ctime_ns));
                #[cfg(not(unix))]
                let (dir_mode, dir_ctime_ns) = (directory.mode, 0i128);
                if let Some(root) = content_root.as_mut() {
                    hash_entry_digest_record(root, b"dir", rel_bytes, dir_mode, 0, None);
                }
                if let Some(b3) = blake3_content.as_mut() {
                    b3.update(b"dir\0");
                    b3.update(&(rel_bytes.len() as u64).to_le_bytes());
                    b3.update(rel_bytes);
                }
                metadata_hasher.update_fields(
                    b"dir",
                    rel_bytes,
                    dir_mode,
                    directory.size,
                    i128::from(directory.mtime_ns),
                    dir_ctime_ns,
                    &[],
                );
            }
            Entry::File(file, stamp) => {
                stats.file_count = stats.file_count.saturating_add(1);
                stats.unpacked_bytes = stats.unpacked_bytes.saturating_add(stamp.size);
                if !is_root_os_junk_relative_path(path) {
                    non_junk_files = non_junk_files.saturating_add(1);
                    non_junk_bytes = non_junk_bytes.saturating_add(stamp.size);
                }
                #[cfg(unix)]
                let (file_mode, file_ctime_ns) = (stamp.mode, i128::from(stamp.ctime_ns));
                #[cfg(not(unix))]
                let (file_mode, file_ctime_ns) = (u32::from(stamp.mode == 0o444), 0i128);
                if let Some(root) = content_root.as_mut() {
                    hash_entry_digest_record(
                        root,
                        b"file",
                        rel_bytes,
                        file_mode,
                        stamp.size,
                        Some(&file.blake3_digest),
                    );
                }
                if let Some(b3) = blake3_content.as_mut() {
                    b3.update(b"file\0");
                    b3.update(&(rel_bytes.len() as u64).to_le_bytes());
                    b3.update(rel_bytes);
                    b3.update(&file.size.to_le_bytes());
                    b3.update(&file.blake3_digest);
                }
                metadata_hasher.update_fields(
                    b"file",
                    rel_bytes,
                    file_mode,
                    stamp.size,
                    i128::from(stamp.mtime_ns),
                    file_ctime_ns,
                    &[],
                );
            }
        }
    }
    let (metadata, preserved) = if with_clone_preserved {
        let (metadata, preserved) = metadata_hasher.finish_with_preserved();
        (metadata, Some(preserved))
    } else {
        (metadata_hasher.finish(), None)
    };
    let (content, content_schema) = match (source_content_override, content_root) {
        (Some(source_content), _) => (source_content, TreeContentSchema::SequentialV1),
        (None, Some(root)) => (
            format!("sha256-{}", hex::encode(root.finalize())),
            TreeContentSchema::EntryDigestV2,
        ),
        (None, None) => unreachable!("content_root is initialized whenever override is None"),
    };
    let tree_content_digest = blake3_content.map(|h| format!("blake3-{}", h.finalize().to_hex()));
    Some(ExtractedTreeIntegritiesWithBlake3 {
        integrities: TreeIntegrities {
            content,
            metadata: metadata.metadata,
            metadata_no_ctime: metadata.metadata_no_ctime,
            stats,
            content_schema,
        },
        clone_preserved: preserved,
        tree_content_digest,
        non_junk_files,
        non_junk_bytes,
    })
}

/// Compute an in-memory structural SHA-256 digest, tree stats, optional
/// inline BLAKE3 content digest, and non-OS-junk `(file_count, total_bytes)`
/// directly from the tar extraction ledger in a single sorted pass without
/// touching any extracted files or directories on disk. Used with
/// [`MetadataBasis::StructuralWindow`] under default
/// `ObjectIntegrityPolicy::Source` private-staging extraction.
pub(crate) fn extracted_tree_structural_digest(
    tree: &ExtractedTree,
    use_read_only_hardlink_objects: bool,
) -> Option<(String, ObjectTreeStats, Option<String>, u64, u64)> {
    enum Entry<'a> {
        Directory,
        File(&'a ExtractedFileDigest),
    }

    let mut entries: Vec<(&Path, Entry<'_>)> =
        Vec::with_capacity(tree.files.len() + tree.directory_paths.len());
    for directory in &tree.directory_paths {
        if !starts_with_object_metadata_name(directory) {
            entries.push((directory.as_path(), Entry::Directory));
        }
    }
    for file in &tree.files {
        if starts_with_object_metadata_name(&file.relative_path) {
            if file.relative_path.components().nth(1).is_some() {
                return None;
            }
            continue;
        }
        entries.push((&file.relative_path, Entry::File(file)));
    }
    #[cfg(unix)]
    entries.sort_unstable_by(|(a, _), (b, _)| cmp_unix_relative_path_bytes(a, b));
    #[cfg(not(unix))]
    entries.sort_unstable_by_key(|(path, _)| *path);
    if entries.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return None;
    }

    let mut hasher = Sha256::new();
    hasher.update(b"lpm-tree-structural-v1\0");
    let mut blake3_content = tree.digests_computed.then(|| {
        let mut h = blake3::Hasher::new();
        h.update(b"lpm-tree-content-blake3-v1\0");
        h
    });
    let mut stats = ObjectTreeStats::default();
    let mut non_junk_files = 0u64;
    let mut non_junk_bytes = 0u64;
    let mut relative = Vec::with_capacity(128);
    #[cfg(unix)]
    let readonly_flag = u8::from(use_read_only_hardlink_objects);
    #[cfg(not(unix))]
    let _ = use_read_only_hardlink_objects;

    for (path, entry) in entries {
        let rel_bytes: &[u8] = {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt as _;
                let raw = path.as_os_str().as_bytes();
                let already_canonical = !raw.is_empty()
                    && raw[0] != b'/'
                    && raw[raw.len() - 1] != b'/'
                    && !raw.windows(2).any(|w| w == b"//")
                    && !raw
                        .split(|&b| b == b'/')
                        .any(|seg| seg == b"." || seg == b"..");
                if already_canonical {
                    raw
                } else {
                    relative.clear();
                    for component in path.components() {
                        let std::path::Component::Normal(name) = component else {
                            return None;
                        };
                        if !relative.is_empty() {
                            relative.push(b'/');
                        }
                        push_os_str_bytes(&mut relative, name);
                    }
                    &relative
                }
            }
            #[cfg(not(unix))]
            {
                relative.clear();
                for component in path.components() {
                    let std::path::Component::Normal(name) = component else {
                        return None;
                    };
                    if !relative.is_empty() {
                        relative.push(b'/');
                    }
                    push_os_str_bytes(&mut relative, name);
                }
                &relative
            }
        };
        match entry {
            Entry::Directory => {
                stats.dir_count = stats.dir_count.saturating_add(1);
                hasher.update(b"dir\0");
                hasher.update((rel_bytes.len() as u64).to_le_bytes());
                hasher.update(rel_bytes);
                if let Some(b3) = blake3_content.as_mut() {
                    b3.update(b"dir\0");
                    b3.update(&(rel_bytes.len() as u64).to_le_bytes());
                    b3.update(rel_bytes);
                }
            }
            Entry::File(file) => {
                stats.file_count = stats.file_count.saturating_add(1);
                stats.unpacked_bytes = stats.unpacked_bytes.saturating_add(file.size);
                if !is_root_os_junk_relative_path(path) {
                    non_junk_files = non_junk_files.saturating_add(1);
                    non_junk_bytes = non_junk_bytes.saturating_add(file.size);
                }
                #[cfg(unix)]
                let flags = [readonly_flag, file.exec_bits & 0o111];
                #[cfg(not(unix))]
                let flags = [0u8, 0u8];
                hasher.update(b"file\0");
                hasher.update((rel_bytes.len() as u64).to_le_bytes());
                hasher.update(rel_bytes);
                hasher.update(file.size.to_le_bytes());
                hasher.update(flags);
                if let Some(b3) = blake3_content.as_mut() {
                    b3.update(b"file\0");
                    b3.update(&(rel_bytes.len() as u64).to_le_bytes());
                    b3.update(rel_bytes);
                    b3.update(&file.size.to_le_bytes());
                    b3.update(&file.blake3_digest);
                }
            }
        }
    }

    let tree_content_digest = blake3_content.map(|h| format!("blake3-{}", h.finalize().to_hex()));
    Some((
        format!("sha256-{}", hex::encode(hasher.finalize())),
        stats,
        tree_content_digest,
        non_junk_files,
        non_junk_bytes,
    ))
}

pub(crate) fn valid_blake3_tree_digest(digest: &str) -> bool {
    let Some(hex_part) = digest.strip_prefix("blake3-") else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Compute a content-only BLAKE3 digest plus `(file_count, total_bytes)`
/// directly from an extracted tree's in-memory per-file BLAKE3 digests,
/// independent of filesystem timestamps and permission bits.
pub(crate) fn extracted_tree_blake3_content_digest(
    tree: &ExtractedTree,
) -> Option<(String, u64, u64)> {
    if !tree.digests_computed {
        return None;
    }
    enum Entry<'a> {
        Directory,
        File(&'a ExtractedFileDigest),
    }

    let dir_count_hint = tree
        .directories
        .as_ref()
        .map_or(tree.directory_paths.len(), Vec::len);
    let mut entries: Vec<(&Path, Entry<'_>)> =
        Vec::with_capacity(tree.files.len() + dir_count_hint);
    if let Some(directories) = tree.directories.as_deref() {
        for directory in directories {
            if !starts_with_object_metadata_name(&directory.relative_path) {
                entries.push((&directory.relative_path, Entry::Directory));
            }
        }
    } else {
        for directory in &tree.directory_paths {
            if !starts_with_object_metadata_name(directory) {
                entries.push((directory.as_path(), Entry::Directory));
            }
        }
    }
    for file in &tree.files {
        if starts_with_object_metadata_name(&file.relative_path) {
            if file.relative_path.components().nth(1).is_some() {
                return None;
            }
            continue;
        }
        entries.push((&file.relative_path, Entry::File(file)));
    }
    #[cfg(unix)]
    entries.sort_unstable_by(|(a, _), (b, _)| cmp_unix_relative_path_bytes(a, b));
    #[cfg(not(unix))]
    entries.sort_unstable_by_key(|(path, _)| *path);
    if entries.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return None;
    }

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"lpm-tree-content-blake3-v1\0");
    let mut file_count = 0u64;
    let mut total_bytes = 0u64;
    let mut relative = Vec::with_capacity(128);

    for (path, entry) in entries {
        let rel_bytes: &[u8] = {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt as _;
                let raw = path.as_os_str().as_bytes();
                let already_canonical = !raw.is_empty()
                    && raw[0] != b'/'
                    && raw[raw.len() - 1] != b'/'
                    && !raw.windows(2).any(|w| w == b"//")
                    && !raw
                        .split(|&b| b == b'/')
                        .any(|seg| seg == b"." || seg == b"..");
                if already_canonical {
                    raw
                } else {
                    relative.clear();
                    for component in path.components() {
                        let std::path::Component::Normal(name) = component else {
                            return None;
                        };
                        if !relative.is_empty() {
                            relative.push(b'/');
                        }
                        push_os_str_bytes(&mut relative, name);
                    }
                    &relative
                }
            }
            #[cfg(not(unix))]
            {
                relative.clear();
                for component in path.components() {
                    let std::path::Component::Normal(name) = component else {
                        return None;
                    };
                    if !relative.is_empty() {
                        relative.push(b'/');
                    }
                    push_os_str_bytes(&mut relative, name);
                }
                &relative
            }
        };
        match entry {
            Entry::Directory => {
                hasher.update(b"dir\0");
                hasher.update(&(rel_bytes.len() as u64).to_le_bytes());
                hasher.update(rel_bytes);
            }
            Entry::File(file) => {
                if !is_root_os_junk_relative_path(path) {
                    file_count = file_count.saturating_add(1);
                    total_bytes = total_bytes.saturating_add(file.size);
                }
                hasher.update(b"file\0");
                hasher.update(&(rel_bytes.len() as u64).to_le_bytes());
                hasher.update(rel_bytes);
                hasher.update(&file.size.to_le_bytes());
                hasher.update(&file.blake3_digest);
            }
        }
    }

    Some((
        format!("blake3-{}", hasher.finalize().to_hex()),
        file_count,
        total_bytes,
    ))
}

pub(crate) const ROOT_OS_JUNK_NAMES: [&str; 3] = [".DS_Store", "Thumbs.db", "desktop.ini"];

/// Walk an extracted object directory on disk and compute its content-only
/// `lpm-tree-content-blake3-v1` digest plus `(file_count, total_bytes)`.
/// Rejects symlinks, special files, world-writable directories/files, and
/// setuid/setgid files while ignoring timestamps and ordinary read/write
/// permission differences (except when `require_readonly_files` is set, in
/// which case hardlink-shared read-only immutability is enforced).
pub(crate) fn compute_object_tree_blake3_content_digest(
    dir: &Path,
    ignore_os_junk: bool,
    require_readonly_files: bool,
) -> Result<(String, u64, u64), LpmError> {
    let excluded: &[&str] = if ignore_os_junk {
        &ROOT_OS_JUNK_NAMES
    } else {
        &[]
    };
    compute_object_tree_blake3_content_digest_excluding_root_junk(
        dir,
        excluded,
        require_readonly_files,
    )
}

pub(crate) fn compute_object_tree_blake3_content_digest_excluding_root_junk(
    dir: &Path,
    excluded_root_junk: &[&str],
    require_readonly_files: bool,
) -> Result<(String, u64, u64), LpmError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"lpm-tree-content-blake3-v1\0");
    let mut file_count = 0u64;
    let mut total_bytes = 0u64;
    let mut relative = Vec::with_capacity(128);
    let mut bulk_buffer = if cfg!(target_os = "macos") {
        vec![0; 64 * 1024]
    } else {
        Vec::new()
    };
    let mut io_buffer = vec![0u8; 64 * 1024];
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let root_fd = has_persistent_root_fd_headroom()
        .then(|| open_root_dir_fd(dir).ok())
        .flatten();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let root_identity =
        dir_identity_before_walk(dir, root_fd.as_ref().map(std::os::fd::AsFd::as_fd));

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn open_regular_file_at(
        dir_fd: std::os::fd::RawFd,
        name: &OsStr,
        display_path: &Path,
    ) -> Result<std::fs::File, LpmError> {
        use std::ffi::CString;
        use std::os::fd::FromRawFd;
        use std::os::unix::ffi::OsStrExt;

        let c_name = CString::new(name.as_bytes()).map_err(|_| {
            LpmError::Store(format!(
                "failed to open store object file {}: filename contains NUL",
                display_path.display()
            ))
        })?;
        // SAFETY: `dir_fd` is a valid confined open directory descriptor and `c_name` is NUL-terminated.
        // `O_NONBLOCK` prevents blocking if a regular file was concurrently replaced with a FIFO.
        let fd = unsafe {
            libc::openat(
                dir_fd,
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            return Err(LpmError::Store(format!(
                "failed to open store object file {}: {error}",
                display_path.display()
            )));
        }
        // SAFETY: `fd` is a newly opened descriptor owned exclusively here.
        Ok(unsafe { std::fs::File::from_raw_fd(fd) })
    }

    #[expect(clippy::too_many_arguments)]
    fn walk_dir(
        root: &Path,
        #[cfg(any(target_os = "linux", target_os = "macos"))] root_fd: Option<
            std::os::fd::BorrowedFd<'_>,
        >,
        dir: &Path,
        relative: &mut Vec<u8>,
        hasher: &mut blake3::Hasher,
        file_count: &mut u64,
        total_bytes: &mut u64,
        excluded_root_junk: &[&str],
        require_readonly_files: bool,
        bulk_buffer: &mut Vec<u8>,
        io_buffer: &mut [u8],
    ) -> Result<(), LpmError> {
        let entries = read_object_tree_entries_for_walk(
            root,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            root_fd,
            dir,
            bulk_buffer,
        )?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let mut dir_fd: Option<std::os::fd::OwnedFd> = None;
        let mut path = dir.to_path_buf();
        for entry in entries {
            let is_root_os_junk = dir == root
                && entry.kind == ObjectTreeEntryKind::File
                && entry
                    .name
                    .to_str()
                    .is_some_and(|name| ROOT_OS_JUNK_NAMES.contains(&name));
            if is_root_os_junk
                && entry
                    .name
                    .to_str()
                    .is_some_and(|name| excluded_root_junk.contains(&name))
            {
                continue;
            }
            let relative_len = relative.len();
            if relative_len != 0 {
                relative.push(b'/');
            }
            push_os_str_bytes(relative, &entry.name);
            match entry.kind {
                ObjectTreeEntryKind::Directory => {
                    #[cfg(unix)]
                    if (entry.mode & 0o002) != 0 {
                        return Err(LpmError::Store(format!(
                            "world-writable directory inside store object: {}",
                            dir.join(&entry.name).display()
                        )));
                    }
                    // Release this directory's fd before descending so deep trees
                    // never accumulate open directory descriptors on the stack.
                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                    {
                        dir_fd = None;
                    }
                    hasher.update(b"dir\0");
                    hasher.update(&(relative.len() as u64).to_le_bytes());
                    hasher.update(relative.as_slice());
                    path.push(&entry.name);
                    walk_dir(
                        root,
                        #[cfg(any(target_os = "linux", target_os = "macos"))]
                        root_fd,
                        &path,
                        relative,
                        hasher,
                        file_count,
                        total_bytes,
                        &[],
                        require_readonly_files,
                        bulk_buffer,
                        io_buffer,
                    )?;
                    path.pop();
                }
                ObjectTreeEntryKind::File => {
                    path.push(&entry.name);
                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                    let mut file = {
                        use std::os::fd::AsRawFd;
                        let fd_ref = match dir_fd.as_ref() {
                            Some(fd) => fd,
                            None => dir_fd.insert(open_dir_confined_fd(root, root_fd, dir)?),
                        };
                        open_regular_file_at(fd_ref.as_raw_fd(), &entry.name, &path)?
                    };
                    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                    let mut file = lpm_common::open_nofollow(&path).map_err(|error| {
                        LpmError::Store(format!(
                            "failed to open store object file {}: {error}",
                            path.display()
                        ))
                    })?;
                    let meta = file.metadata().map_err(|error| {
                        LpmError::Store(format!(
                            "failed to inspect store object file {}: {error}",
                            path.display()
                        ))
                    })?;
                    if !meta.is_file() || is_symlink_or_junction(&meta) {
                        return Err(LpmError::Store(format!(
                            "non-regular file inside store object: {}",
                            path.display()
                        )));
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt as _;
                        let mode = meta.permissions().mode();
                        if (mode & 0o002) != 0 {
                            return Err(LpmError::Store(format!(
                                "world-writable file inside store object: {}",
                                path.display()
                            )));
                        }
                        if (mode & 0o6000) != 0 {
                            return Err(LpmError::Store(format!(
                                "setuid/setgid file inside store object: {}",
                                path.display()
                            )));
                        }
                        if require_readonly_files && (mode & 0o222) != 0 {
                            return Err(LpmError::Store(format!(
                                "read-only store object file became writable (mode {:04o}): {}",
                                mode & 0o7777,
                                path.display()
                            )));
                        }
                    }
                    #[cfg(windows)]
                    if require_readonly_files
                        && lpm_common::windows_file_is_writable_nofollow(&path)
                    {
                        return Err(LpmError::Store(format!(
                            "read-only store object file became writable: {}",
                            path.display()
                        )));
                    }
                    #[cfg(not(any(unix, windows)))]
                    let _ = require_readonly_files;
                    let mut file_hasher = blake3::Hasher::new();
                    let mut read_total = 0u64;
                    loop {
                        let n = std::io::Read::read(&mut file, io_buffer).map_err(|error| {
                            LpmError::Store(format!(
                                "failed to read store object file {}: {error}",
                                path.display()
                            ))
                        })?;
                        if n == 0 {
                            break;
                        }
                        read_total = read_total.saturating_add(n as u64);
                        file_hasher.update(&io_buffer[..n]);
                    }
                    if !is_root_os_junk {
                        *file_count = file_count.saturating_add(1);
                        *total_bytes = total_bytes.saturating_add(read_total);
                    }
                    hasher.update(b"file\0");
                    hasher.update(&(relative.len() as u64).to_le_bytes());
                    hasher.update(relative.as_slice());
                    hasher.update(&read_total.to_le_bytes());
                    hasher.update(file_hasher.finalize().as_bytes());
                    path.pop();
                }
                ObjectTreeEntryKind::Symlink | ObjectTreeEntryKind::Unsupported => {
                    return Err(LpmError::Store(format!(
                        "unsupported or symlink entry inside store object: {}",
                        dir.join(&entry.name).display()
                    )));
                }
            }
            relative.truncate(relative_len);
        }
        Ok(())
    }

    walk_dir(
        dir,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        root_fd.as_ref().map(std::os::fd::AsFd::as_fd),
        dir,
        &mut relative,
        &mut hasher,
        &mut file_count,
        &mut total_bytes,
        excluded_root_junk,
        require_readonly_files,
        &mut bulk_buffer,
        &mut io_buffer,
    )?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    verify_root_identity_after_walk(dir, root_identity)?;
    Ok((
        format!("blake3-{}", hasher.finalize().to_hex()),
        file_count,
        total_bytes,
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StructuralCompleteness {
    Complete,
    Incomplete {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        walked_root_identity: (u64, u64),
    },
    ConcurrentlySwapped,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn root_dir_identity_matches(root: &Path, expected: (u64, u64)) -> bool {
    verify_root_identity_after_walk(root, Some(expected)).is_ok()
}

/// Fast metadata-only completeness check for an extracted object directory:
/// verifies no symlinks/special files exist and that non-OS-junk regular file
/// count and total byte length match the recorded extraction expectations.
/// Returns `Ok(StructuralCompleteness::ConcurrentlySwapped)` if the tree root
/// is missing before the walk or concurrently replaced/removed during the walk
/// so callers never abort parallel installs or evict a freshly published
/// valid object.
pub(crate) fn verify_object_structural_completeness(
    dir: &Path,
    expected_file_count: u64,
    expected_total_bytes: u64,
) -> Result<StructuralCompleteness, LpmError> {
    verify_object_structural_completeness_with_hook(
        dir,
        expected_file_count,
        expected_total_bytes,
        false,
        || {},
    )
    .map(|(status, _)| status)
}

pub(crate) fn verify_object_structural_completeness_checking_readonly(
    dir: &Path,
    expected_file_count: u64,
    expected_total_bytes: u64,
) -> Result<(StructuralCompleteness, bool), LpmError> {
    verify_object_structural_completeness_with_hook(
        dir,
        expected_file_count,
        expected_total_bytes,
        true,
        || {},
    )
}

fn verify_object_structural_completeness_with_hook(
    dir: &Path,
    expected_file_count: u64,
    expected_total_bytes: u64,
    check_readonly: bool,
    after_root_captured: impl FnOnce(),
) -> Result<(StructuralCompleteness, bool), LpmError> {
    let mut bulk_buffer = if cfg!(target_os = "macos") {
        vec![0; 64 * 1024]
    } else {
        Vec::new()
    };
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let root_fd = has_persistent_root_fd_headroom()
        .then(|| open_root_dir_fd(dir).ok())
        .flatten();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let Some(root_identity) =
        dir_identity_before_walk(dir, root_fd.as_ref().map(std::os::fd::AsFd::as_fd))
    else {
        return Ok((StructuralCompleteness::ConcurrentlySwapped, false));
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    match std::fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() && !lpm_common::is_symlink_or_junction(&meta) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok((StructuralCompleteness::ConcurrentlySwapped, false));
        }
        Ok(_) => return Ok((StructuralCompleteness::Incomplete {}, false)),
        Err(error) => {
            return Err(LpmError::Store(format!(
                "failed to inspect virtual-store object directory at {}: {error}",
                dir.display()
            )));
        }
    }
    after_root_captured();

    struct Counts {
        non_junk_files: u64,
        non_junk_bytes: u64,
        check_readonly: bool,
        all_files_readonly: bool,
    }

    fn walk(
        root: &Path,
        #[cfg(any(target_os = "linux", target_os = "macos"))] root_fd: Option<
            std::os::fd::BorrowedFd<'_>,
        >,
        dir: &Path,
        counts: &mut Counts,
        bulk_buffer: &mut Vec<u8>,
    ) -> Result<bool, LpmError> {
        let entries = read_object_tree_entries_for_walk(
            root,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            root_fd,
            dir,
            bulk_buffer,
        )?;
        let mut path = dir.to_path_buf();
        for entry in entries {
            if dir == root
                && entry.kind == ObjectTreeEntryKind::File
                && entry
                    .name
                    .to_str()
                    .is_some_and(|name| matches!(name, ".DS_Store" | "Thumbs.db" | "desktop.ini"))
            {
                if counts.check_readonly && counts.all_files_readonly {
                    #[cfg(target_os = "linux")]
                    {
                        if (entry.mode & 0o222) != 0 {
                            counts.all_files_readonly = false;
                        }
                    }
                    #[cfg(windows)]
                    {
                        path.push(&entry.name);
                        let immutable = std::fs::symlink_metadata(&path)
                            .is_ok_and(|m| m.file_type().is_file() && !m.permissions().readonly())
                            && !lpm_common::windows_file_is_writable_nofollow(&path);
                        path.pop();
                        if !immutable {
                            counts.all_files_readonly = false;
                        }
                    }
                }
                continue;
            }
            match entry.kind {
                ObjectTreeEntryKind::Directory => {
                    path.push(&entry.name);
                    let ok = walk(
                        root,
                        #[cfg(any(target_os = "linux", target_os = "macos"))]
                        root_fd,
                        &path,
                        counts,
                        bulk_buffer,
                    )?;
                    path.pop();
                    if !ok {
                        return Ok(false);
                    }
                }
                ObjectTreeEntryKind::File => {
                    counts.non_junk_files = counts.non_junk_files.saturating_add(1);
                    counts.non_junk_bytes = counts.non_junk_bytes.saturating_add(entry.len);
                    if counts.check_readonly && counts.all_files_readonly {
                        #[cfg(target_os = "linux")]
                        {
                            if (entry.mode & 0o222) != 0 {
                                counts.all_files_readonly = false;
                            }
                        }
                        #[cfg(windows)]
                        {
                            path.push(&entry.name);
                            let immutable =
                                std::fs::symlink_metadata(&path).is_ok_and(|m| {
                                    m.file_type().is_file() && !m.permissions().readonly()
                                }) && !lpm_common::windows_file_is_writable_nofollow(&path);
                            path.pop();
                            if !immutable {
                                counts.all_files_readonly = false;
                            }
                        }
                    }
                }
                ObjectTreeEntryKind::Symlink | ObjectTreeEntryKind::Unsupported => {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    let mut counts = Counts {
        non_junk_files: 0,
        non_junk_bytes: 0,
        check_readonly,
        all_files_readonly: check_readonly && cfg!(any(target_os = "linux", windows)),
    };
    let walk_res = walk(
        dir,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        root_fd.as_ref().map(std::os::fd::AsFd::as_fd),
        dir,
        &mut counts,
        &mut bulk_buffer,
    );
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if verify_root_identity_after_walk(dir, Some(root_identity)).is_err() {
        return Ok((StructuralCompleteness::ConcurrentlySwapped, false));
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    if walk_res.is_err()
        && std::fs::symlink_metadata(dir)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok((StructuralCompleteness::ConcurrentlySwapped, false));
    }
    let clean = walk_res?;
    if clean
        && counts.non_junk_files == expected_file_count
        && counts.non_junk_bytes == expected_total_bytes
    {
        Ok((StructuralCompleteness::Complete, counts.all_files_readonly))
    } else {
        Ok((
            StructuralCompleteness::Incomplete {
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                walked_root_identity: root_identity,
            },
            false,
        ))
    }
}

/// Walk an extracted object tree on disk and verify that:
/// 1. Every entry is a regular file or directory (no symlinks/specials).
/// 2. Every entry's timestamps lie inside `[window_start, window_end]` (with
///    whole-second mtime floor under `allow_restored_ctime` and ctime exemption
///    for verified read-only Linux hardlink files).
/// 3. Read-only immutability bits (Unix `(mode & 0o222) == 0`) or NTFS
///    No-Write-Data DACLs (Windows) remain intact when `record_readonly_files`.
/// 4. The resulting `lpm-tree-structural-v1` SHA-256 matches `expected_digest`.
#[expect(clippy::too_many_arguments)]
pub(crate) fn verify_tree_structural_window(
    dir: &Path,
    expected_digest: &str,
    record_readonly_files: bool,
    window_start: i128,
    window_end: i128,
    allow_restored_ctime: bool,
    linux_readonly_hardlink_ctime_ok: bool,
    ignore_os_junk: bool,
) -> Result<bool, LpmError> {
    if window_start > window_end {
        return Ok(false);
    }
    let min_mtime = if allow_restored_ctime {
        window_start
            .div_euclid(1_000_000_000)
            .saturating_mul(1_000_000_000)
    } else {
        window_start
    };
    let mut hasher = Sha256::new();
    hasher.update(b"lpm-tree-structural-v1\0");
    let mut relative = Vec::with_capacity(128);
    let mut bulk_buffer = if cfg!(target_os = "macos") {
        vec![0; 64 * 1024]
    } else {
        Vec::new()
    };
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let root_fd = has_persistent_root_fd_headroom()
        .then(|| open_root_dir_fd(dir).ok())
        .flatten();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let root_identity =
        dir_identity_before_walk(dir, root_fd.as_ref().map(std::os::fd::AsFd::as_fd));

    #[expect(clippy::too_many_arguments)]
    fn walk_dir(
        root: &Path,
        #[cfg(any(target_os = "linux", target_os = "macos"))] root_fd: Option<
            std::os::fd::BorrowedFd<'_>,
        >,
        dir: &Path,
        relative: &mut Vec<u8>,
        hasher: &mut Sha256,
        record_readonly_files: bool,
        min_mtime: i128,
        window_start: i128,
        window_end: i128,
        allow_restored_ctime: bool,
        linux_readonly_hardlink_ctime_ok: bool,
        ignore_os_junk: bool,
        bulk_buffer: &mut Vec<u8>,
    ) -> Result<bool, LpmError> {
        let entries = read_object_tree_entries_for_walk(
            root,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            root_fd,
            dir,
            bulk_buffer,
        )?;
        let mut path = dir.to_path_buf();
        for entry in entries {
            if ignore_os_junk
                && dir == root
                && entry.kind == ObjectTreeEntryKind::File
                && entry
                    .name
                    .to_str()
                    .is_some_and(|name| matches!(name, ".DS_Store" | "Thumbs.db" | "desktop.ini"))
            {
                continue;
            }
            let relative_len = relative.len();
            if relative_len != 0 {
                relative.push(b'/');
            }
            push_os_str_bytes(relative, &entry.name);
            let ok = match entry.kind {
                ObjectTreeEntryKind::Directory => {
                    #[cfg(unix)]
                    let mode_ok = (entry.mode & 0o5022) == 0 && (entry.mode & 0o500) == 0o500;
                    #[cfg(not(unix))]
                    let mode_ok = true;
                    let mtime_ok = entry.modified_time_nanos >= min_mtime
                        && entry.modified_time_nanos <= window_end;
                    #[cfg(unix)]
                    let ctime_ok = allow_restored_ctime
                        || (entry.change_time_nanos >= window_start
                            && entry.change_time_nanos <= window_end);
                    #[cfg(not(unix))]
                    let ctime_ok = true;
                    if !mode_ok || !mtime_ok || !ctime_ok {
                        false
                    } else {
                        hasher.update(b"dir\0");
                        hasher.update((relative.len() as u64).to_le_bytes());
                        hasher.update(relative.as_slice());
                        path.push(&entry.name);
                        let child_ok = walk_dir(
                            root,
                            #[cfg(any(target_os = "linux", target_os = "macos"))]
                            root_fd,
                            &path,
                            relative,
                            hasher,
                            record_readonly_files,
                            min_mtime,
                            window_start,
                            window_end,
                            allow_restored_ctime,
                            linux_readonly_hardlink_ctime_ok,
                            false,
                            bulk_buffer,
                        )?;
                        path.pop();
                        child_ok
                    }
                }
                ObjectTreeEntryKind::File => {
                    #[cfg(unix)]
                    let mode_ok = if record_readonly_files {
                        (entry.mode & 0o7777) == (0o444 | (entry.mode & 0o111))
                    } else {
                        (entry.mode & 0o7022) == 0 && (entry.mode & 0o400) != 0
                    };
                    #[cfg(windows)]
                    let mode_ok = if record_readonly_files {
                        if entry.mode != 0 {
                            false
                        } else {
                            path.push(&entry.name);
                            let writable = lpm_common::windows_file_is_writable_nofollow(&path);
                            path.pop();
                            !writable
                        }
                    } else {
                        true
                    };
                    #[cfg(not(any(unix, windows)))]
                    let mode_ok = true;

                    let mtime_ok = entry.modified_time_nanos >= min_mtime
                        && entry.modified_time_nanos <= window_end;
                    #[cfg(unix)]
                    let ctime_ok = allow_restored_ctime
                        || linux_readonly_hardlink_ctime_ok
                        || (entry.change_time_nanos >= window_start
                            && entry.change_time_nanos <= window_end);
                    #[cfg(not(unix))]
                    let ctime_ok = {
                        let _ = (
                            allow_restored_ctime,
                            linux_readonly_hardlink_ctime_ok,
                            window_start,
                        );
                        true
                    };
                    if !mode_ok || !mtime_ok || !ctime_ok {
                        false
                    } else {
                        #[cfg(unix)]
                        let flags = [
                            if record_readonly_files {
                                u8::from((entry.mode & 0o222) == 0)
                            } else {
                                0u8
                            },
                            (entry.mode & 0o111) as u8,
                        ];
                        #[cfg(not(unix))]
                        let flags = [0u8, 0u8];
                        hasher.update(b"file\0");
                        hasher.update((relative.len() as u64).to_le_bytes());
                        hasher.update(relative.as_slice());
                        hasher.update(entry.len.to_le_bytes());
                        hasher.update(flags);
                        true
                    }
                }
                ObjectTreeEntryKind::Symlink | ObjectTreeEntryKind::Unsupported => false,
            };
            relative.truncate(relative_len);
            if !ok {
                return Ok(false);
            }
        }
        Ok(true)
    }

    let walked_ok = walk_dir(
        dir,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        root_fd.as_ref().map(std::os::fd::AsFd::as_fd),
        dir,
        &mut relative,
        &mut hasher,
        record_readonly_files,
        min_mtime,
        window_start,
        window_end,
        allow_restored_ctime,
        linux_readonly_hardlink_ctime_ok,
        ignore_os_junk,
        &mut bulk_buffer,
    )?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    verify_root_identity_after_walk(dir, root_identity)?;
    if !walked_ok {
        return Ok(false);
    }
    let actual_digest = format!("sha256-{}", hex::encode(hasher.finalize()));
    Ok(actual_digest == expected_digest)
}

/// Whether `relative` is, or is inside, an object-root entry named like
/// store metadata, which the walk leaves out with everything beneath it.
fn starts_with_object_metadata_name(relative: &Path) -> bool {
    matches!(
        relative.components().next(),
        Some(std::path::Component::Normal(first)) if is_object_metadata_sidecar_file_name(first)
    )
}

pub(crate) fn compute_object_tree_integrities(dir: &Path) -> Result<TreeIntegrities, LpmError> {
    compute_object_tree_integrities_for_schema(dir, TreeContentSchema::SequentialV1)
}

pub(crate) fn compute_object_tree_integrities_for_schema(
    dir: &Path,
    schema: TreeContentSchema,
) -> Result<TreeIntegrities, LpmError> {
    let mut content_hasher = match schema {
        TreeContentSchema::SequentialV1 => TreeContentHasher::sequential(),
        TreeContentSchema::EntryDigestV2 => TreeContentHasher::entry_digest_from_filesystem(),
    };
    compute_object_tree_integrities_with_hasher(dir, &mut content_hasher, schema)
}

fn compute_entry_digest_tree_integrities_with_digests(
    dir: &Path,
    file_digests: &mut HashMap<PathBuf, [u8; 32]>,
) -> Result<TreeIntegrities, LpmError> {
    let mut content_hasher = TreeContentHasher::entry_digest_from_extraction(file_digests);
    compute_object_tree_integrities_with_hasher(
        dir,
        &mut content_hasher,
        TreeContentSchema::EntryDigestV2,
    )
}

fn compute_object_tree_integrities_with_hasher(
    dir: &Path,
    content_hasher: &mut TreeContentHasher<'_>,
    content_schema: TreeContentSchema,
) -> Result<TreeIntegrities, LpmError> {
    let mut metadata_hasher = TreeMetadataHasher::new();
    let mut stats = ObjectTreeStats::default();
    hash_object_tree_dir(
        dir,
        dir,
        Some(content_hasher),
        &mut metadata_hasher,
        Some(&mut stats),
    )?;
    let metadata = metadata_hasher.finish();
    Ok(TreeIntegrities {
        content: content_hasher.finish()?,
        metadata: metadata.metadata,
        metadata_no_ctime: metadata.metadata_no_ctime,
        stats,
        content_schema,
    })
}

pub(crate) fn compute_tree_metadata_integrities(
    dir: &Path,
) -> Result<TreeMetadataDigests, LpmError> {
    #[cfg(target_os = "macos")]
    match compute_tree_metadata_integrities_bulk(dir) {
        Ok(digests) => return Ok(digests),
        Err(error) => tracing::trace!(
            target = %dir.display(),
            "virtual store: bulk metadata walk unavailable, using portable walker: {error}"
        ),
    }
    compute_tree_metadata_integrities_portable(dir)
}

/// Like [`compute_tree_metadata_integrities`], while also collecting
/// `ObjectTreeStats` (`file_count`, `dir_count`, `unpacked_bytes`) in the same
/// directory walk. Used on fallback paths (such as Windows, where
/// `ExtractedTree::directories` is `None`) under lazy `EntryDigestV2` so
/// extraction telemetry and tests receive accurate tree counts.
pub(crate) fn compute_tree_metadata_integrities_with_stats(
    dir: &Path,
) -> Result<(TreeMetadataDigests, ObjectTreeStats), LpmError> {
    let mut metadata_hasher = TreeMetadataHasher::new();
    let mut stats = ObjectTreeStats::default();
    hash_object_tree_dir(dir, dir, None, &mut metadata_hasher, Some(&mut stats))?;
    Ok((metadata_hasher.finish(), stats))
}

/// Walk `dir` for a link's warm check: its clone digest and latest change
/// time, plus its strict digests and whole-second digest when wanted.
pub(crate) fn compute_tree_clone_check(
    dir: &Path,
    with_strict: bool,
    with_restored: bool,
) -> Result<CloneCheck, LpmError> {
    #[cfg(target_os = "macos")]
    match metadata_walk::tree_clone_check(
        dir,
        metadata_walk::MetadataReader::Bulk,
        with_strict,
        with_restored,
    ) {
        Ok(check) => return Ok(check),
        Err(error) => tracing::trace!(
            target = %dir.display(),
            "virtual store: bulk metadata walk unavailable, using portable walker: {error}"
        ),
    }
    metadata_walk::tree_clone_check(
        dir,
        metadata_walk::MetadataReader::Portable,
        with_strict,
        with_restored,
    )
}

pub(crate) fn compute_tree_metadata_integrity(dir: &Path) -> Result<String, LpmError> {
    #[cfg(target_os = "macos")]
    match compute_tree_metadata_integrity_bulk(dir) {
        Ok(digest) => return Ok(digest),
        Err(error) => tracing::trace!(
            target = %dir.display(),
            "virtual store: bulk metadata walk unavailable, using portable walker: {error}"
        ),
    }
    metadata_walk::tree_metadata_integrity(dir, metadata_walk::MetadataReader::Portable)
}

/// Slow-path fallback used by `store verify --deep` on self-adopted link
/// entries: recomputes the strict metadata digest while skipping root-level
/// OS file-manager metadata files (`.DS_Store`, `Thumbs.db`, `desktop.ini`)
/// so dropping one beside a package's own files does not falsely flag the
/// package's files as altered.
pub(crate) fn compute_tree_metadata_integrity_ignoring_os_junk(
    dir: &Path,
) -> Result<String, LpmError> {
    let mut metadata_hasher = TreeMetadataHasher::strict_only();
    let mut relative = Vec::new();
    let mut bulk_buffer = Vec::new();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let root_fd = has_persistent_root_fd_headroom()
        .then(|| open_root_dir_fd(dir).ok())
        .flatten();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let root_identity =
        dir_identity_before_walk(dir, root_fd.as_ref().map(std::os::fd::AsFd::as_fd));
    let entries = read_object_tree_entries_for_walk(
        dir,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        root_fd.as_ref().map(std::os::fd::AsFd::as_fd),
        dir,
        &mut bulk_buffer,
    )?;
    let mut path = dir.to_path_buf();
    for entry in entries {
        if entry.kind == ObjectTreeEntryKind::File
            && entry
                .name
                .to_str()
                .is_some_and(|name| matches!(name, ".DS_Store" | "Thumbs.db" | "desktop.ini"))
        {
            continue;
        }
        let entry_name = &entry.name;
        let relative_len = relative.len();
        push_os_str_bytes(&mut relative, entry_name);
        let mut path_pushed = false;
        let result = if entry.kind == ObjectTreeEntryKind::Symlink {
            path.push(entry_name);
            path_pushed = true;
            let target = std::fs::read_link(&path).map_err(|e| {
                LpmError::Store(format!(
                    "failed to read virtual-store object symlink {}: {e}",
                    path.display()
                ))
            })?;
            let mut target_bytes = Vec::new();
            push_os_str_bytes(&mut target_bytes, target.as_os_str());
            metadata_hasher.update_record(b"symlink", relative.as_slice(), &entry, &target_bytes);
            Ok(())
        } else if entry.kind == ObjectTreeEntryKind::Directory {
            path.push(entry_name);
            path_pushed = true;
            metadata_hasher.update_record(b"dir", relative.as_slice(), &entry, &[]);
            hash_object_tree_dir_inner(
                dir,
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                root_fd.as_ref().map(std::os::fd::AsFd::as_fd),
                &path,
                &mut relative,
                None,
                &mut metadata_hasher,
                None,
                &mut bulk_buffer,
            )
        } else if entry.kind == ObjectTreeEntryKind::File {
            metadata_hasher.update_record(b"file", relative.as_slice(), &entry, &[]);
            Ok(())
        } else {
            path.push(entry_name);
            path_pushed = true;
            Err(LpmError::Store(format!(
                "unsupported virtual-store object entry type at {}",
                path.display()
            )))
        };
        relative.truncate(relative_len);
        if path_pushed {
            path.pop();
        }
        result?;
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    verify_root_identity_after_walk(dir, root_identity)?;
    Ok(metadata_hasher.finish_strict())
}

#[cfg(target_os = "macos")]
fn compute_tree_metadata_integrity_bulk(dir: &Path) -> Result<String, LpmError> {
    metadata_walk::tree_metadata_integrity(dir, metadata_walk::MetadataReader::Bulk)
}

fn compute_tree_metadata_integrities_portable(dir: &Path) -> Result<TreeMetadataDigests, LpmError> {
    metadata_walk::tree_metadata_integrities(dir, metadata_walk::MetadataReader::Portable)
}

#[cfg(all(test, target_os = "macos"))]
pub(crate) fn metadata_hash_implementations_match_for_test(dir: &Path) -> Result<bool, LpmError> {
    Ok(compute_tree_metadata_integrities_bulk(dir)?
        == compute_tree_metadata_integrities_portable(dir)?)
}

fn hash_object_tree_dir(
    root: &Path,
    dir: &Path,
    content_hasher: Option<&mut TreeContentHasher<'_>>,
    metadata_hasher: &mut TreeMetadataHasher,
    stats: Option<&mut ObjectTreeStats>,
) -> Result<(), LpmError> {
    let mut relative = Vec::new();
    let mut bulk_buffer = if cfg!(target_os = "macos")
        && matches!(
            content_hasher.as_deref(),
            Some(TreeContentHasher::EntryDigest {
                source: EntryDigestSource::Extraction(_),
                ..
            })
        ) {
        vec![0; 64 * 1024]
    } else {
        Vec::new()
    };
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let root_fd = has_persistent_root_fd_headroom()
        .then(|| open_root_dir_fd(root).ok())
        .flatten();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let root_identity =
        dir_identity_before_walk(root, root_fd.as_ref().map(std::os::fd::AsFd::as_fd));
    hash_object_tree_dir_inner(
        root,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        root_fd.as_ref().map(std::os::fd::AsFd::as_fd),
        dir,
        &mut relative,
        content_hasher,
        metadata_hasher,
        stats,
        &mut bulk_buffer,
    )?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    verify_root_identity_after_walk(root, root_identity)?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn has_persistent_root_fd_headroom() -> bool {
    static HEADROOM: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *HEADROOM.get_or_init(|| {
        let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
        // SAFETY: `limit` is valid writable storage for `getrlimit`.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 {
            return false;
        }
        // SAFETY: `getrlimit` succeeded and initialized `limit`.
        unsafe { limit.assume_init() }.rlim_cur >= 256
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn dir_identity_before_walk(
    root: &Path,
    root_fd: Option<std::os::fd::BorrowedFd<'_>>,
) -> Option<(u64, u64)> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::MetadataExt as _;

    if let Some(fd) = root_fd {
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `fd` is a valid open directory descriptor and `st` is writable.
        if unsafe { libc::fstat(fd.as_raw_fd(), st.as_mut_ptr()) } == 0 {
            // SAFETY: `fstat` succeeded and initialized `st`.
            let st = unsafe { st.assume_init() };
            let dev = u64::try_from(i128::from(st.st_dev)).ok()?;
            let ino = u64::try_from(i128::from(st.st_ino)).ok()?;
            return Some((dev, ino));
        }
    }
    let meta = std::fs::symlink_metadata(root).ok()?;
    meta.file_type().is_dir().then(|| (meta.dev(), meta.ino()))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn verify_root_identity_after_walk(
    root: &Path,
    expected: Option<(u64, u64)>,
) -> Result<(), LpmError> {
    use std::os::unix::fs::MetadataExt as _;

    let Some(expected) = expected else {
        return Ok(());
    };
    let meta = std::fs::symlink_metadata(root).map_err(|error| {
        LpmError::Store(format!(
            "virtual-store object tree root disappeared during walk at {}: {error}",
            root.display()
        ))
    })?;
    if !meta.file_type().is_dir() || (meta.dev(), meta.ino()) != expected {
        return Err(LpmError::Store(format!(
            "virtual-store object tree root changed during walk at {}",
            root.display()
        )));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_root_dir_fd(root: &Path) -> Result<std::os::fd::OwnedFd, LpmError> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;

    let open_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let c_root = CString::new(root.as_os_str().as_bytes()).map_err(|_| {
        LpmError::Store(format!(
            "failed to read virtual-store object tree at {}: path contains NUL",
            root.display()
        ))
    })?;
    // SAFETY: `c_root` is NUL-terminated.
    let fd = unsafe { libc::open(c_root.as_ptr(), open_flags) };
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        return Err(LpmError::Store(format!(
            "failed to read virtual-store object tree at {}: {error}",
            root.display()
        )));
    }
    // SAFETY: `fd` is a valid newly opened file descriptor owned exclusively here.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct LinuxOpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[cfg(target_os = "linux")]
fn try_openat2_confined_dir(
    base_fd: std::os::fd::RawFd,
    rel: &Path,
) -> Option<Result<std::os::fd::OwnedFd, std::io::Error>> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;
    static OPENAT2_UNAVAILABLE: AtomicBool = AtomicBool::new(false);

    if OPENAT2_UNAVAILABLE.load(Ordering::Relaxed) {
        return None;
    }
    let Ok(c_rel) = CString::new(rel.as_os_str().as_bytes()) else {
        return Some(Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path contains NUL",
        )));
    };
    let how = LinuxOpenHow {
        flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    };
    // SAFETY: `base_fd` is an open directory descriptor, `c_rel` is NUL-terminated,
    // and `how` matches the Linux UAPI `struct open_how` layout.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            base_fd,
            c_rel.as_ptr(),
            &raw const how,
            std::mem::size_of::<LinuxOpenHow>(),
        )
    };
    if fd >= 0 {
        // SAFETY: `openat2` returned a valid newly opened file descriptor.
        return Some(Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) }));
    }
    let error = std::io::Error::last_os_error();
    if matches!(
        error.raw_os_error(),
        Some(libc::ENOSYS | libc::EPERM | libc::EINVAL | libc::EOPNOTSUPP)
    ) {
        OPENAT2_UNAVAILABLE.store(true, Ordering::Relaxed);
        return None;
    }
    Some(Err(error))
}

#[cfg(target_os = "macos")]
fn try_macos_openat_nofollow_any(
    base_fd: libc::c_int,
    rel: &Path,
) -> Option<std::io::Result<std::os::fd::OwnedFd>> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    static NOFOLLOW_ANY_UNAVAILABLE: AtomicBool = AtomicBool::new(false);
    if NOFOLLOW_ANY_UNAVAILABLE.load(Ordering::Relaxed) {
        return None;
    }
    for component in rel.components() {
        if !matches!(component, std::path::Component::Normal(_)) {
            return Some(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid relative path component",
            )));
        }
    }
    let Ok(c_rel) = CString::new(rel.as_os_str().as_bytes()) else {
        return Some(Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path contains NUL",
        )));
    };
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW_ANY;
    // SAFETY: `base_fd` is an open directory fd and `c_rel` is NUL-terminated.
    let fd = unsafe { libc::openat(base_fd, c_rel.as_ptr(), flags) };
    if fd >= 0 {
        // SAFETY: `openat` returned a valid newly opened file descriptor.
        return Some(Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) }));
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::EINVAL) {
        NOFOLLOW_ANY_UNAVAILABLE.store(true, Ordering::Relaxed);
        return None;
    }
    Some(Err(error))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_dir_confined_fd(
    root: &Path,
    root_fd: Option<std::os::fd::BorrowedFd<'_>>,
    dir: &Path,
) -> Result<std::os::fd::OwnedFd, LpmError> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;

    let open_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    if let Ok(rel) = dir.strip_prefix(root) {
        if rel.as_os_str().is_empty() {
            if let Some(base) = root_fd {
                // SAFETY: `base` is an open directory fd and "." is NUL-terminated.
                let fd = unsafe { libc::openat(base.as_raw_fd(), c".".as_ptr(), open_flags) };
                if fd < 0 {
                    let error = std::io::Error::last_os_error();
                    return Err(LpmError::Store(format!(
                        "failed to read virtual-store object tree at {}: {error}",
                        dir.display()
                    )));
                }
                // SAFETY: `fd` is a valid newly opened file descriptor.
                return Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) });
            }
            return open_root_dir_fd(root);
        }

        let owned_root = if root_fd.is_none() {
            Some(open_root_dir_fd(root)?)
        } else {
            None
        };
        let base_fd = root_fd.map_or_else(
            || owned_root.as_ref().expect("opened root fd").as_raw_fd(),
            |fd| fd.as_raw_fd(),
        );

        #[cfg(target_os = "linux")]
        if let Some(result) = try_openat2_confined_dir(base_fd, rel) {
            return result.map_err(|error| {
                LpmError::Store(format!(
                    "failed to read virtual-store object tree at {}: {error}",
                    dir.display()
                ))
            });
        }
        #[cfg(target_os = "macos")]
        if let Some(result) = try_macos_openat_nofollow_any(base_fd, rel) {
            return result.map_err(|error| {
                LpmError::Store(format!(
                    "failed to read virtual-store object tree at {}: {error}",
                    dir.display()
                ))
            });
        }

        let mut cur_owned: Option<std::os::fd::OwnedFd> = owned_root;
        let mut use_borrowed_base = cur_owned.is_none();
        for component in rel.components() {
            let std::path::Component::Normal(name) = component else {
                return Err(LpmError::Store(format!(
                    "failed to read virtual-store object tree at {}: invalid relative path component",
                    dir.display()
                )));
            };
            let c_name = CString::new(name.as_bytes()).map_err(|_| {
                LpmError::Store(format!(
                    "failed to read virtual-store object tree at {}: path contains NUL",
                    dir.display()
                ))
            })?;
            let parent_fd = if use_borrowed_base {
                base_fd
            } else {
                cur_owned.as_ref().expect("current dir fd").as_raw_fd()
            };
            // SAFETY: `parent_fd` is an open directory fd and `c_name` is NUL-terminated.
            let next_fd = unsafe { libc::openat(parent_fd, c_name.as_ptr(), open_flags) };
            if next_fd < 0 {
                let error = std::io::Error::last_os_error();
                return Err(LpmError::Store(format!(
                    "failed to read virtual-store object tree at {}: {error}",
                    dir.display()
                )));
            }
            // SAFETY: `next_fd` is a valid newly opened file descriptor.
            cur_owned = Some(unsafe { std::os::fd::OwnedFd::from_raw_fd(next_fd) });
            use_borrowed_base = false;
        }
        return cur_owned.ok_or_else(|| {
            LpmError::Store(format!(
                "failed to read virtual-store object tree at {}: empty relative path",
                dir.display()
            ))
        });
    }

    open_root_dir_fd(dir)
}

#[cfg(all(test, unix))]
fn read_object_tree_entries(root: &Path, dir: &Path) -> Result<Vec<ObjectTreeEntry>, LpmError> {
    read_object_tree_entries_with_root(
        root,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        None,
        dir,
    )
}

fn read_object_tree_entries_with_root(
    root: &Path,
    #[cfg(any(target_os = "linux", target_os = "macos"))] root_fd: Option<
        std::os::fd::BorrowedFd<'_>,
    >,
    dir: &Path,
) -> Result<Vec<ObjectTreeEntry>, LpmError> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        read_object_tree_entries_fstatat_with_root(root, root_fd, dir)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        read_object_tree_entries_portable(root, dir)
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
fn read_object_tree_entries_fstatat(
    root: &Path,
    dir: &Path,
) -> Result<Vec<ObjectTreeEntry>, LpmError> {
    read_object_tree_entries_fstatat_with_root(root, None, dir)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_object_tree_entries_fstatat_with_root(
    root: &Path,
    root_fd: Option<std::os::fd::BorrowedFd<'_>>,
    dir: &Path,
) -> Result<Vec<ObjectTreeEntry>, LpmError> {
    use std::ffi::CStr;
    use std::os::fd::IntoRawFd;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was returned by `fdopendir` and is closed once on drop.
                unsafe {
                    libc::closedir(self.0);
                }
            }
        }
    }

    let fd = open_dir_confined_fd(root, root_fd, dir)?.into_raw_fd();
    // SAFETY: `fd` is an owned open directory descriptor; `fdopendir` takes ownership on success.
    let dir_ptr = unsafe { libc::fdopendir(fd) };
    if dir_ptr.is_null() {
        let error = std::io::Error::last_os_error();
        // SAFETY: `fdopendir` failed, so we still own `fd`.
        unsafe {
            libc::close(fd);
        }
        return Err(LpmError::Store(format!(
            "failed to read virtual-store object tree at {}: {error}",
            dir.display()
        )));
    }
    let _guard = DirGuard(dir_ptr);
    // SAFETY: `dir_ptr` is live while `_guard` is in scope.
    let dir_fd = unsafe { libc::dirfd(dir_ptr) };

    let mut entries = Vec::new();
    loop {
        clear_unix_errno();
        // SAFETY: `dir_ptr` is a live DIR* exclusively accessed on this thread.
        let entry = unsafe { libc::readdir(dir_ptr) };
        if entry.is_null() {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error().unwrap_or(0) != 0 {
                return Err(LpmError::Store(format!(
                    "failed to enumerate virtual-store object tree entry: {error}"
                )));
            }
            break;
        }
        // SAFETY: `entry` is non-null and `d_name` is NUL-terminated per POSIX.
        let c_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        let name_bytes = c_name.to_bytes();
        if name_bytes == b"." || name_bytes == b".." {
            continue;
        }
        let name_os = OsStr::from_bytes(name_bytes);
        if is_object_metadata_sidecar_name(root, dir, name_os) {
            continue;
        }
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `dir_fd` is live, `c_name` is NUL-terminated, and `st` is writable.
        if unsafe {
            libc::fstatat(
                dir_fd,
                c_name.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let error = std::io::Error::last_os_error();
            return Err(LpmError::Store(format!(
                "failed to stat virtual-store object tree entry {}: {error}",
                dir.join(name_os).display()
            )));
        }
        // SAFETY: `fstatat` succeeded and initialized `st`.
        let st = unsafe { st.assume_init() };
        #[cfg_attr(
            target_os = "linux",
            expect(
                clippy::unnecessary_cast,
                reason = "libc::mode_t is u32 on Linux and u16 on macOS"
            )
        )]
        let (mode_bits, kind) = {
            let mode_bits = st.st_mode as u32;
            let file_type = mode_bits & (libc::S_IFMT as u32);
            let kind = if file_type == (libc::S_IFLNK as u32) {
                ObjectTreeEntryKind::Symlink
            } else if file_type == (libc::S_IFDIR as u32) {
                ObjectTreeEntryKind::Directory
            } else if file_type == (libc::S_IFREG as u32) {
                ObjectTreeEntryKind::File
            } else {
                ObjectTreeEntryKind::Unsupported
            };
            (mode_bits, kind)
        };
        entries.push(ObjectTreeEntry {
            name: OsString::from_vec(name_bytes.to_vec()),
            kind,
            mode: mode_bits & 0o7777,
            len: u64::try_from(st.st_size).unwrap_or(0),
            modified_time_nanos: i128::from(st.st_mtime) * 1_000_000_000
                + i128::from(st.st_mtime_nsec),
            change_time_nanos: i128::from(st.st_ctime) * 1_000_000_000
                + i128::from(st.st_ctime_nsec),
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

#[cfg(target_os = "linux")]
fn clear_unix_errno() {
    // SAFETY: `__errno_location` returns this thread's valid errno pointer.
    unsafe {
        *libc::__errno_location() = 0;
    }
}

#[cfg(target_os = "macos")]
fn clear_unix_errno() {
    // SAFETY: `__error` returns this thread's valid errno pointer.
    unsafe {
        *libc::__error() = 0;
    }
}

#[cfg(any(not(any(target_os = "linux", target_os = "macos")), test))]
fn read_object_tree_entries_portable(
    root: &Path,
    dir: &Path,
) -> Result<Vec<ObjectTreeEntry>, LpmError> {
    let mut entries = Vec::new();
    // Unix DirEntry values keep the directory handle alive; store owned names
    // before recursing so deep warm-cache validation stays below RLIMIT_NOFILE.
    for entry in std::fs::read_dir(dir).map_err(|e| {
        LpmError::Store(format!(
            "failed to read virtual-store object tree at {}: {e}",
            dir.display()
        ))
    })? {
        let entry = entry.map_err(|e| {
            LpmError::Store(format!(
                "failed to enumerate virtual-store object tree entry: {e}"
            ))
        })?;
        let file_name = entry.file_name();
        if is_object_metadata_sidecar_name(root, dir, &file_name) {
            continue;
        }
        let metadata = entry.metadata().map_err(|e| {
            LpmError::Store(format!(
                "failed to stat virtual-store object tree entry {}: {e}",
                dir.join(&file_name).display()
            ))
        })?;
        entries.push(ObjectTreeEntry::from_metadata(file_name, &metadata));
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));

    Ok(entries)
}

#[cfg(all(test, target_os = "macos"))]
thread_local! {
    static BULK_FINALIZATION_DIRECTORIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn read_object_tree_entries_for_walk(
    root: &Path,
    #[cfg(any(target_os = "linux", target_os = "macos"))] root_fd: Option<
        std::os::fd::BorrowedFd<'_>,
    >,
    dir: &Path,
    bulk_buffer: &mut Vec<u8>,
) -> Result<Vec<ObjectTreeEntry>, LpmError> {
    #[cfg(target_os = "macos")]
    if !bulk_buffer.is_empty() {
        match read_bulk_metadata_entries_confined(root, root_fd, dir, bulk_buffer) {
            Ok(mut entries) => {
                entries.retain(|entry| !is_object_metadata_sidecar_name(root, dir, &entry.name));
                for entry in &mut entries {
                    if entry.kind == ObjectTreeEntryKind::Symlink {
                        refresh_bulk_symlink_metadata(dir, entry)?;
                    }
                }
                #[cfg(test)]
                BULK_FINALIZATION_DIRECTORIES.with(|count| count.set(count.get() + 1));
                return Ok(entries);
            }
            Err(error) => {
                bulk_buffer.clear();
                tracing::trace!(target = %dir.display(), "bulk metadata unavailable for object finalization: {error}");
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = bulk_buffer;
    read_object_tree_entries_with_root(
        root,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        root_fd,
        dir,
    )
}

#[cfg(target_os = "macos")]
fn refresh_bulk_symlink_metadata(dir: &Path, entry: &mut ObjectTreeEntry) -> Result<(), LpmError> {
    let path = dir.join(&entry.name);
    let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
        LpmError::Store(format!(
            "failed to stat virtual-store object tree entry {}: {error}",
            path.display()
        ))
    })?;
    *entry = ObjectTreeEntry::from_metadata(std::mem::take(&mut entry.name), &metadata);
    Ok(())
}

#[cfg_attr(
    any(target_os = "linux", target_os = "macos"),
    expect(clippy::too_many_arguments)
)]
fn hash_object_tree_dir_inner(
    root: &Path,
    #[cfg(any(target_os = "linux", target_os = "macos"))] root_fd: Option<
        std::os::fd::BorrowedFd<'_>,
    >,
    dir: &Path,
    relative: &mut Vec<u8>,
    mut content_hasher: Option<&mut TreeContentHasher<'_>>,
    metadata_hasher: &mut TreeMetadataHasher,
    mut stats: Option<&mut ObjectTreeStats>,
    bulk_buffer: &mut Vec<u8>,
) -> Result<(), LpmError> {
    let entries = read_object_tree_entries_for_walk(
        root,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        root_fd,
        dir,
        bulk_buffer,
    )?;

    let mut path = dir.to_path_buf();
    for entry in entries {
        let entry_name = &entry.name;
        let relative_len = relative.len();
        if relative_len != 0 {
            relative.push(b'/');
        }
        push_os_str_bytes(relative, entry_name);
        let metadata = &entry;
        let mut path_pushed = false;
        let result = if metadata.kind == ObjectTreeEntryKind::Symlink {
            if let Some(stats) = stats.as_deref_mut() {
                stats.symlink_count = stats.symlink_count.saturating_add(1);
            }
            path.push(entry_name);
            path_pushed = true;
            let target = std::fs::read_link(&path).map_err(|e| {
                LpmError::Store(format!(
                    "failed to read virtual-store object symlink {}: {e}",
                    path.display()
                ))
            })?;
            let mut target_bytes = Vec::new();
            push_os_str_bytes(&mut target_bytes, target.as_os_str());
            if let Some(hasher) = content_hasher.as_deref_mut() {
                hasher.hash_symlink(relative.as_slice(), metadata, &target_bytes);
            }
            metadata_hasher.update_record(b"symlink", relative.as_slice(), metadata, &target_bytes);
            Ok(())
        } else if metadata.kind == ObjectTreeEntryKind::Directory {
            if let Some(stats) = stats.as_deref_mut() {
                stats.dir_count = stats.dir_count.saturating_add(1);
            }
            path.push(entry_name);
            path_pushed = true;
            if let Some(hasher) = content_hasher.as_deref_mut() {
                hasher.hash_directory(relative.as_slice(), metadata);
            }
            metadata_hasher.update_record(b"dir", relative.as_slice(), metadata, &[]);
            hash_object_tree_dir_inner(
                root,
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                root_fd,
                &path,
                relative,
                content_hasher.as_deref_mut(),
                metadata_hasher,
                stats.as_deref_mut(),
                bulk_buffer,
            )
        } else if metadata.kind == ObjectTreeEntryKind::File {
            if let Some(stats) = stats.as_deref_mut() {
                stats.file_count = stats.file_count.saturating_add(1);
                stats.unpacked_bytes = stats.unpacked_bytes.saturating_add(metadata.len);
            }
            metadata_hasher.update_record(b"file", relative.as_slice(), metadata, &[]);
            if let Some(hasher) = content_hasher.as_deref_mut() {
                path.push(entry_name);
                path_pushed = true;
                let materialized_relative = path.strip_prefix(root).map_err(|error| {
                    LpmError::Store(format!(
                        "failed to derive relative virtual-store object path {}: {error}",
                        path.display()
                    ))
                })?;
                hasher.hash_file(relative.as_slice(), materialized_relative, &path, metadata)?;
            }
            Ok(())
        } else {
            path.push(entry_name);
            path_pushed = true;
            Err(LpmError::Store(format!(
                "unsupported virtual-store object entry type at {}",
                path.display()
            )))
        };
        relative.truncate(relative_len);
        if path_pushed {
            path.pop();
        }
        result?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn compute_tree_metadata_integrities_bulk(dir: &Path) -> Result<TreeMetadataDigests, LpmError> {
    metadata_walk::tree_metadata_integrities(dir, metadata_walk::MetadataReader::Bulk)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ObjectTreeEntryKind {
    File,
    Directory,
    Symlink,
    Unsupported,
}

#[cfg(all(target_os = "macos", test))]
fn read_bulk_metadata_entries(
    dir: &Path,
    buffer: &mut [u8],
) -> Result<Vec<ObjectTreeEntry>, LpmError> {
    read_bulk_metadata_entries_confined(dir, None, dir, buffer)
}

#[cfg(target_os = "macos")]
fn read_bulk_metadata_entries_confined(
    root: &Path,
    root_fd: Option<std::os::fd::BorrowedFd<'_>>,
    dir: &Path,
    buffer: &mut [u8],
) -> Result<Vec<ObjectTreeEntry>, LpmError> {
    use std::os::fd::AsRawFd;

    let directory = open_dir_confined_fd(root, root_fd, dir)?;
    let mut attributes = libc::attrlist {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: libc::ATTR_CMN_RETURNED_ATTRS
            | libc::ATTR_CMN_NAME
            | libc::ATTR_CMN_OBJTYPE
            | libc::ATTR_CMN_MODTIME
            | libc::ATTR_CMN_CHGTIME
            | libc::ATTR_CMN_ACCESSMASK,
        volattr: 0,
        dirattr: libc::ATTR_DIR_DATALENGTH,
        fileattr: libc::ATTR_FILE_DATALENGTH,
        forkattr: 0,
    };
    let mut entries = Vec::new();
    loop {
        // SAFETY: `directory` remains open for the call; `attributes` is fully
        // initialized; and `buffer` exposes a valid writable region of the
        // supplied length. The kernel reports record counts and each record is
        // bounds-checked before any returned bytes are interpreted.
        let count = unsafe {
            libc::getattrlistbulk(
                directory.as_raw_fd(),
                std::ptr::addr_of_mut!(attributes).cast(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                0,
            )
        };
        if count < 0 {
            return Err(LpmError::Store(format!(
                "failed to enumerate virtual-store object metadata at {}: {}",
                dir.display(),
                std::io::Error::last_os_error()
            )));
        }
        if count == 0 {
            break;
        }
        entries.reserve(count as usize);

        let mut offset = 0_usize;
        for _ in 0..count {
            let group_start = offset;
            let group_len = read_bulk_u32(buffer, &mut offset, buffer.len())
                .and_then(|len| usize::try_from(len).ok())
                .filter(|len| *len >= std::mem::size_of::<u32>())
                .ok_or_else(|| malformed_bulk_record(dir))?;
            let group_end = group_start
                .checked_add(group_len)
                .filter(|end| *end <= buffer.len())
                .ok_or_else(|| malformed_bulk_record(dir))?;
            entries.push(parse_bulk_metadata_entry(
                dir,
                buffer,
                &mut offset,
                group_end,
            )?);
            offset = group_end;
        }
    }
    entries.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    Ok(entries)
}

#[cfg(target_os = "macos")]
fn parse_bulk_metadata_entry(
    dir: &Path,
    buffer: &[u8],
    offset: &mut usize,
    group_end: usize,
) -> Result<ObjectTreeEntry, LpmError> {
    const REQUIRED_COMMON_ATTRIBUTES: u32 = libc::ATTR_CMN_NAME
        | libc::ATTR_CMN_OBJTYPE
        | libc::ATTR_CMN_MODTIME
        | libc::ATTR_CMN_CHGTIME
        | libc::ATTR_CMN_ACCESSMASK;

    let returned_common =
        read_bulk_u32(buffer, offset, group_end).ok_or_else(|| malformed_bulk_record(dir))?;
    let _returned_volume =
        read_bulk_u32(buffer, offset, group_end).ok_or_else(|| malformed_bulk_record(dir))?;
    let returned_directory =
        read_bulk_u32(buffer, offset, group_end).ok_or_else(|| malformed_bulk_record(dir))?;
    let returned_file =
        read_bulk_u32(buffer, offset, group_end).ok_or_else(|| malformed_bulk_record(dir))?;
    let _returned_fork =
        read_bulk_u32(buffer, offset, group_end).ok_or_else(|| malformed_bulk_record(dir))?;
    if returned_common & REQUIRED_COMMON_ATTRIBUTES != REQUIRED_COMMON_ATTRIBUTES {
        return Err(LpmError::Store(format!(
            "bulk metadata attributes unavailable at {}",
            dir.display()
        )));
    }

    let name_reference_offset = *offset;
    let name_data_offset =
        read_bulk_i32(buffer, offset, group_end).ok_or_else(|| malformed_bulk_record(dir))?;
    let name_len = read_bulk_u32(buffer, offset, group_end)
        .and_then(|len| usize::try_from(len).ok())
        .ok_or_else(|| malformed_bulk_record(dir))?;
    let name_start = i64::try_from(name_reference_offset)
        .ok()
        .and_then(|base| base.checked_add(i64::from(name_data_offset)))
        .and_then(|start| usize::try_from(start).ok())
        .ok_or_else(|| malformed_bulk_record(dir))?;
    let name_end = name_start
        .checked_add(name_len)
        .filter(|end| *end <= group_end)
        .ok_or_else(|| malformed_bulk_record(dir))?;
    let name_bytes = buffer
        .get(name_start..name_end)
        .ok_or_else(|| malformed_bulk_record(dir))?;
    let name_bytes = name_bytes
        .strip_suffix(&[0])
        .ok_or_else(|| malformed_bulk_record(dir))?;
    use std::os::unix::ffi::OsStringExt;
    let name = OsString::from_vec(name_bytes.to_vec());

    let object_type =
        read_bulk_u32(buffer, offset, group_end).ok_or_else(|| malformed_bulk_record(dir))?;
    let modified_time_nanos = read_bulk_timespec_nanos(buffer, offset, group_end)
        .ok_or_else(|| malformed_bulk_record(dir))?;
    let change_time_nanos = read_bulk_timespec_nanos(buffer, offset, group_end)
        .ok_or_else(|| malformed_bulk_record(dir))?;
    let mode = read_bulk_u32(buffer, offset, group_end)
        .ok_or_else(|| malformed_bulk_record(dir))?
        & 0o7777;

    let kind = match object_type {
        1 => ObjectTreeEntryKind::File,
        2 => ObjectTreeEntryKind::Directory,
        5 => ObjectTreeEntryKind::Symlink,
        _ => ObjectTreeEntryKind::Unsupported,
    };
    let directory_len = if returned_directory & libc::ATTR_DIR_DATALENGTH != 0 {
        Some(
            read_bulk_i64(buffer, offset, group_end)
                .and_then(|len| u64::try_from(len).ok())
                .ok_or_else(|| malformed_bulk_record(dir))?,
        )
    } else {
        None
    };
    let file_len = if returned_file & libc::ATTR_FILE_DATALENGTH != 0 {
        Some(
            read_bulk_i64(buffer, offset, group_end)
                .and_then(|len| u64::try_from(len).ok())
                .ok_or_else(|| malformed_bulk_record(dir))?,
        )
    } else {
        None
    };
    let len = match kind {
        ObjectTreeEntryKind::Directory => directory_len,
        ObjectTreeEntryKind::File => file_len,
        ObjectTreeEntryKind::Symlink => Some(0),
        ObjectTreeEntryKind::Unsupported => Some(file_len.or(directory_len).unwrap_or_default()),
    }
    .ok_or_else(|| {
        LpmError::Store(format!(
            "bulk metadata length unavailable at {}",
            dir.join(&name).display()
        ))
    })?;

    Ok(ObjectTreeEntry {
        name,
        kind,
        mode,
        len,
        modified_time_nanos,
        change_time_nanos,
    })
}

#[cfg(target_os = "macos")]
fn malformed_bulk_record(dir: &Path) -> LpmError {
    LpmError::Store(format!(
        "malformed bulk metadata record while reading {}",
        dir.display()
    ))
}

#[cfg(target_os = "macos")]
fn read_bulk_u32(buffer: &[u8], offset: &mut usize, end: usize) -> Option<u32> {
    let field_end = offset.checked_add(std::mem::size_of::<u32>())?;
    if field_end > end {
        return None;
    }
    let bytes: [u8; 4] = buffer.get(*offset..field_end)?.try_into().ok()?;
    *offset = field_end;
    Some(u32::from_ne_bytes(bytes))
}

#[cfg(target_os = "macos")]
fn read_bulk_i32(buffer: &[u8], offset: &mut usize, end: usize) -> Option<i32> {
    read_bulk_u32(buffer, offset, end).map(|value| i32::from_ne_bytes(value.to_ne_bytes()))
}

#[cfg(target_os = "macos")]
fn read_bulk_i64(buffer: &[u8], offset: &mut usize, end: usize) -> Option<i64> {
    let field_end = offset.checked_add(std::mem::size_of::<i64>())?;
    if field_end > end {
        return None;
    }
    let bytes: [u8; 8] = buffer.get(*offset..field_end)?.try_into().ok()?;
    *offset = field_end;
    Some(i64::from_ne_bytes(bytes))
}

#[cfg(target_os = "macos")]
fn read_bulk_timespec_nanos(buffer: &[u8], offset: &mut usize, end: usize) -> Option<i128> {
    let seconds = i128::from(read_bulk_i64(buffer, offset, end)?);
    let nanoseconds = i128::from(read_bulk_i64(buffer, offset, end)?);
    seconds.checked_mul(1_000_000_000)?.checked_add(nanoseconds)
}

struct ObjectTreeEntry {
    name: OsString,
    kind: ObjectTreeEntryKind,
    mode: u32,
    len: u64,
    modified_time_nanos: i128,
    change_time_nanos: i128,
}

#[cfg(any(not(target_os = "linux"), test))]
impl ObjectTreeEntry {
    fn from_metadata(name: OsString, metadata: &std::fs::Metadata) -> Self {
        let kind = if is_symlink_or_junction(metadata) {
            ObjectTreeEntryKind::Symlink
        } else if metadata.is_dir() {
            ObjectTreeEntryKind::Directory
        } else if metadata.is_file() {
            ObjectTreeEntryKind::File
        } else {
            ObjectTreeEntryKind::Unsupported
        };
        Self {
            name,
            kind,
            mode: object_entry_mode(metadata),
            len: metadata.len(),
            modified_time_nanos: modified_time_nanos(metadata),
            change_time_nanos: change_time_nanos(metadata),
        }
    }
}

enum EntryDigestSource<'a> {
    Filesystem,
    Extraction(&'a mut HashMap<PathBuf, [u8; 32]>),
}

enum TreeContentHasher<'a> {
    Sequential(Sha256),
    EntryDigest {
        root: Sha256,
        source: EntryDigestSource<'a>,
    },
}

impl<'a> TreeContentHasher<'a> {
    fn sequential() -> Self {
        Self::Sequential(Sha256::new())
    }

    fn entry_digest_from_filesystem() -> Self {
        Self::entry_digest(EntryDigestSource::Filesystem)
    }

    fn entry_digest_from_extraction(file_digests: &'a mut HashMap<PathBuf, [u8; 32]>) -> Self {
        Self::entry_digest(EntryDigestSource::Extraction(file_digests))
    }

    fn entry_digest(source: EntryDigestSource<'a>) -> Self {
        let mut root = Sha256::new();
        root.update(b"lpm-tree-entry-digest-v2\0");
        Self::EntryDigest { root, source }
    }

    fn hash_symlink(&mut self, relative: &[u8], metadata: &ObjectTreeEntry, target: &[u8]) {
        match self {
            Self::Sequential(hasher) => {
                hash_object_tree_record(hasher, b"symlink", relative, target);
            }
            Self::EntryDigest { root, .. } => {
                let digest = *blake3::hash(target).as_bytes();
                hash_entry_digest_record(
                    root,
                    b"symlink",
                    relative,
                    metadata.mode,
                    target.len() as u64,
                    Some(&digest),
                );
            }
        }
    }

    fn hash_directory(&mut self, relative: &[u8], metadata: &ObjectTreeEntry) {
        match self {
            Self::Sequential(hasher) => {
                let mode = metadata.mode.to_le_bytes();
                hash_object_tree_record(hasher, b"dir", relative, &mode);
            }
            Self::EntryDigest { root, .. } => {
                hash_entry_digest_record(root, b"dir", relative, metadata.mode, 0, None)
            }
        }
    }

    fn hash_file(
        &mut self,
        relative: &[u8],
        materialized_relative: &Path,
        path: &Path,
        metadata: &ObjectTreeEntry,
    ) -> Result<(), LpmError> {
        match self {
            Self::Sequential(hasher) => hash_object_file(hasher, relative, path, metadata),
            Self::EntryDigest { root, source } => {
                let digest = match source {
                    EntryDigestSource::Filesystem => hash_object_file_blake3(path)?,
                    EntryDigestSource::Extraction(file_digests) => {
                        file_digests.remove(materialized_relative).ok_or_else(|| {
                            LpmError::Store(format!(
                                "streamed extraction omitted a file digest for {}",
                                path.display()
                            ))
                        })?
                    }
                };
                hash_entry_digest_record(
                    root,
                    b"file",
                    relative,
                    metadata.mode,
                    metadata.len,
                    Some(&digest),
                );
                Ok(())
            }
        }
    }

    fn finish(&mut self) -> Result<String, LpmError> {
        match self {
            Self::Sequential(hasher) => Ok(format!(
                "sha256-{}",
                hex::encode(std::mem::take(hasher).finalize())
            )),
            Self::EntryDigest { root, source } => {
                if let EntryDigestSource::Extraction(file_digests) = source {
                    let unmatched = file_digests.len();
                    if unmatched != 0 {
                        return Err(LpmError::Store(format!(
                            "streamed extraction retained {} digest(s) without materialized files",
                            unmatched
                        )));
                    }
                }
                Ok(format!(
                    "sha256-{}",
                    hex::encode(std::mem::take(root).finalize())
                ))
            }
        }
    }
}

fn hash_entry_digest_record(
    root: &mut Sha256,
    kind: &[u8],
    relative: &[u8],
    mode: u32,
    len: u64,
    payload_digest: Option<&[u8; 32]>,
) {
    let mut leaf = Sha256::new();
    leaf.update(b"lpm-tree-entry-v2\0");
    leaf.update((kind.len() as u64).to_le_bytes());
    leaf.update(kind);
    leaf.update((relative.len() as u64).to_le_bytes());
    leaf.update(relative);
    leaf.update(mode.to_le_bytes());
    leaf.update(len.to_le_bytes());
    match payload_digest {
        Some(digest) => {
            leaf.update([1]);
            leaf.update(digest);
        }
        None => leaf.update([0]),
    }
    root.update(leaf.finalize());
}

#[expect(clippy::too_many_arguments)]
fn hash_tree_metadata_fields(
    hasher: &mut Sha256,
    kind: &[u8],
    relative: &[u8],
    mode: u32,
    len: u64,
    modified_time_nanos: i128,
    change_time_nanos: i128,
    payload: &[u8],
) {
    hasher.update(kind);
    hasher.update(b"\0");
    hasher.update(relative);
    hasher.update(b"\0");
    hasher.update(mode.to_le_bytes());
    hasher.update(len.to_le_bytes());
    hasher.update(modified_time_nanos.to_le_bytes());
    hasher.update(change_time_nanos.to_le_bytes());
    hasher.update((payload.len() as u64).to_le_bytes());
    hasher.update(payload);
}

fn modified_time_nanos(metadata: &std::fs::Metadata) -> i128 {
    let Ok(modified) = metadata.modified() else {
        return 0;
    };
    match modified.duration_since(std::time::UNIX_EPOCH) {
        Ok(duration) => duration.as_nanos() as i128,
        Err(error) => -(error.duration().as_nanos() as i128),
    }
}

#[cfg(unix)]
fn change_time_nanos(metadata: &std::fs::Metadata) -> i128 {
    use std::os::unix::fs::MetadataExt;
    i128::from(metadata.ctime()) * 1_000_000_000 + i128::from(metadata.ctime_nsec())
}

#[cfg(not(unix))]
fn change_time_nanos(_metadata: &std::fs::Metadata) -> i128 {
    0
}

fn hash_object_file(
    hasher: &mut Sha256,
    relative: &[u8],
    path: &Path,
    metadata: &ObjectTreeEntry,
) -> Result<(), LpmError> {
    hasher.update(b"file\0");
    hasher.update(relative);
    hasher.update(b"\0");
    hasher.update(metadata.mode.to_le_bytes());
    hasher.update(metadata.len.to_le_bytes());
    let file = std::fs::File::open(path).map_err(|e| {
        LpmError::Store(format!(
            "failed to open virtual-store object file {} for integrity hashing: {e}",
            path.display()
        ))
    })?;
    let mut reader = file;
    let mut buf = [0_u8; 64 * 1024];
    loop {
        let read = reader.read(&mut buf).map_err(|e| {
            LpmError::Store(format!(
                "failed to read virtual-store object file {} for integrity hashing: {e}",
                path.display()
            ))
        })?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(())
}

fn hash_object_file_blake3(path: &Path) -> Result<[u8; 32], LpmError> {
    let file = std::fs::File::open(path).map_err(|e| {
        LpmError::Store(format!(
            "failed to open virtual-store object file {} for integrity hashing: {e}",
            path.display()
        ))
    })?;
    let mut reader = file;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0_u8; 64 * 1024];
    loop {
        let read = reader.read(&mut buf).map_err(|e| {
            LpmError::Store(format!(
                "failed to read virtual-store object file {} for integrity hashing: {e}",
                path.display()
            ))
        })?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(*hasher.finalize().as_bytes())
}
fn hash_object_tree_record(hasher: &mut Sha256, kind: &[u8], relative: &[u8], payload: &[u8]) {
    hasher.update(kind);
    hasher.update(b"\0");
    hasher.update(relative);
    hasher.update(b"\0");
    hasher.update((payload.len() as u64).to_le_bytes());
    hasher.update(payload);
}

fn relative_path_bytes(root: &Path, path: &Path) -> Result<Vec<u8>, LpmError> {
    let relative = path.strip_prefix(root).map_err(|_| {
        LpmError::Store(format!(
            "materialized tree entry escapes destination root: {}",
            path.display()
        ))
    })?;
    let mut bytes = Vec::with_capacity(relative.as_os_str().len());
    for component in relative.components() {
        if !bytes.is_empty() {
            push_path_separator(&mut bytes);
        }
        push_os_str_bytes(&mut bytes, component.as_os_str());
    }
    if bytes.is_empty() {
        return Err(LpmError::Store(
            "materialized tree metadata cannot record its root".into(),
        ));
    }
    Ok(bytes)
}

#[cfg(unix)]
fn push_os_str_bytes(out: &mut Vec<u8>, value: &std::ffi::OsStr) {
    use std::os::unix::ffi::OsStrExt;
    out.extend_from_slice(value.as_bytes());
}

fn push_path_separator(out: &mut Vec<u8>) {
    out.push(b'/');
}

#[cfg(windows)]
fn push_os_str_bytes(out: &mut Vec<u8>, value: &std::ffi::OsStr) {
    use std::os::windows::ffi::OsStrExt;
    for unit in value.encode_wide() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
}

#[cfg(not(any(unix, windows)))]
fn push_os_str_bytes(out: &mut Vec<u8>, value: &std::ffi::OsStr) {
    out.extend_from_slice(value.to_string_lossy().as_bytes());
}

#[cfg(unix)]
fn object_entry_mode(metadata: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn object_entry_mode(metadata: &std::fs::Metadata) -> u32 {
    u32::from(metadata.permissions().readonly())
}

pub(crate) fn is_object_metadata_sidecar(root: &Path, path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let Some(name) = path.file_name() else {
        return false;
    };
    is_object_metadata_sidecar_name(root, parent, name)
}

pub(crate) fn is_object_metadata_sidecar_name(root: &Path, dir: &Path, name: &OsStr) -> bool {
    dir == root && is_object_metadata_sidecar_file_name(name)
}

/// Whether `name`, in an object's root directory, is metadata the store
/// keeps there rather than one of the package's files.
pub(crate) fn is_object_metadata_sidecar_file_name(name: &OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    matches!(
        name,
        ".integrity" | ".lpm-security.json" | OBJECT_INTEGRITY_FILENAME | TREE_SNAPSHOT_FILENAME
    ) || name.starts_with(".lpm-tree-snapshot.json.tmp.")
        || name.starts_with("..lpm-tree-snapshot.json.tmp.")
        || name.starts_with(".lpm-object-integrity.tmp.")
        || name.starts_with("..lpm-object-integrity.tmp.")
        // In-flight `write_file_atomic` rewrites of the sidecars above
        // stage `.lpm-<random>` temporaries in the object root; a
        // concurrent tree hash must not observe them.
        || lpm_common::atomic_write::is_atomic_temp_name(name)
}

/// [`is_object_metadata_sidecar_file_name`] compared without case: on a
/// volume that ignores case (macOS and Windows by default) `.Integrity` in a
/// package is the object's `.integrity`.
pub(crate) fn is_object_metadata_name_ignoring_case(name: &OsStr) -> bool {
    name.as_encoded_bytes().first() == Some(&b'.')
        && name.to_str().is_some_and(|name| {
            is_object_metadata_sidecar_file_name(OsStr::new(&name.to_ascii_lowercase()))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A gzipped npm-style tarball: each entry is a path under `package/`,
    /// its contents (`None` for a directory entry) and its mode.
    fn npm_tarball(entries: &[(&str, Option<&[u8]>, u32)]) -> Vec<u8> {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        for (path, contents, mode) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_mode(*mode);
            match contents {
                Some(bytes) => {
                    header.set_entry_type(tar::EntryType::Regular);
                    header.set_size(bytes.len() as u64);
                    header.set_cksum();
                    builder
                        .append_data(&mut header, format!("package/{path}"), *bytes)
                        .unwrap();
                }
                None => {
                    header.set_entry_type(tar::EntryType::Directory);
                    header.set_size(0);
                    header.set_cksum();
                    builder
                        .append_data(&mut header, format!("package/{path}/"), std::io::empty())
                        .unwrap();
                }
            }
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn integrities_from_extraction_records_match_the_walk_of_the_extracted_tree() {
        let tarball = npm_tarball(&[
            ("package.json", Some(b"{\"name\":\"fixture\"}"), 0o644),
            ("a", None, 0o755),
            ("a/b.js", Some(b"b"), 0o644),
            ("a-b.js", Some(b"a-b"), 0o644),
            ("a.b/c.js", Some(b"c"), 0o644),
            ("z/y/x.js", Some(b"x"), 0o644),
            ("bin/run", Some(b"#!/bin/sh\n"), 0o755),
            ("empty", None, 0o755),
            (
                ".integrity",
                Some(b"a package file named like store metadata"),
                0o644,
            ),
            ("nested/.integrity", Some(b"nested"), 0o644),
            ("\u{fc}n\u{ef}code/\u{f1}.js", Some(b"utf8"), 0o644),
            ("deep/a/b/c/d/e.txt", Some(b"deep"), 0o644),
        ]);
        let root = tempfile::tempdir().unwrap();
        let object = root.path().join("object");
        let tree = lpm_extractor::extract_tarball_digests(&tarball, &object).unwrap();

        let (recorded, recorded_preserved) =
            extracted_tree_integrities(&tree, true).expect("the records stand in for the walk");
        let walked = StreamedTreeBuilder::from_extraction(tree.files)
            .finish(&object)
            .unwrap();
        #[cfg(unix)]
        {
            let walked_check = compute_tree_clone_check(&object, true, true).unwrap();
            let recorded_preserved = recorded_preserved.unwrap();
            assert_eq!(recorded_preserved.clone, walked_check.clone);
            assert_eq!(
                Some(&recorded_preserved.restored),
                walked_check.restored.as_ref()
            );
            assert_eq!(Some(&recorded.metadata), walked_check.strict.as_ref());
        }
        #[cfg(not(unix))]
        let _ = recorded_preserved;
        assert_eq!(recorded.content, walked.content);
        assert_eq!(recorded.metadata, walked.metadata);
        assert_eq!(recorded.metadata_no_ctime, walked.metadata_no_ctime);
        assert_eq!(recorded.content_schema, walked.content_schema);
        assert_eq!(recorded.stats.file_count, walked.stats.file_count);
        assert_eq!(recorded.stats.dir_count, walked.stats.dir_count);
        assert_eq!(recorded.stats.symlink_count, walked.stats.symlink_count);
        assert_eq!(recorded.stats.unpacked_bytes, walked.stats.unpacked_bytes);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_clone_of_an_object_keeps_the_clone_preserved_digests_extraction_recorded() {
        use std::os::unix::ffi::OsStrExt as _;

        let tarball = npm_tarball(&[
            ("package.json", Some(b"{}"), 0o644),
            ("lib/index.js", Some(b"index"), 0o644),
            ("lib/deep/inner.js", Some(b"inner"), 0o644),
            ("bin/run", Some(b"#!/bin/sh\n"), 0o755),
            ("empty", None, 0o755),
        ]);
        let root = tempfile::tempdir().unwrap();
        let object = root.path().join("object");
        let tree = lpm_extractor::extract_tarball_digests(&tarball, &object).unwrap();
        let (_, recorded) = extracted_tree_integrities(&tree, true).unwrap();
        let recorded = recorded.unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let clone = root.path().join("clone");
        let source = std::ffi::CString::new(object.as_os_str().as_bytes()).unwrap();
        let destination = std::ffi::CString::new(clone.as_os_str().as_bytes()).unwrap();
        // SAFETY: both arguments are NUL-terminated paths that outlive the call.
        assert_eq!(
            unsafe { libc::clonefile(source.as_ptr(), destination.as_ptr(), 0) },
            0
        );

        let clone_check = compute_tree_clone_check(&clone, true, true).unwrap();

        assert_eq!(clone_check.clone, recorded.clone);
        assert_eq!(clone_check.restored, Some(recorded.restored));
        assert_ne!(
            clone_check.strict.unwrap(),
            compute_tree_metadata_integrity(&object).unwrap(),
            "a clone has its own change times"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_restored_copy_keeps_only_the_restored_digest() {
        let tarball = npm_tarball(&[
            ("package.json", Some(b"{}"), 0o644),
            ("lib/index.js", Some(b"index"), 0o644),
        ]);
        let root = tempfile::tempdir().unwrap();
        let object = root.path().join("object");
        let tree = lpm_extractor::extract_tarball_digests(&tarball, &object).unwrap();
        let (_, recorded) = extracted_tree_integrities(&tree, true).unwrap();
        let recorded = recorded.unwrap();
        let restored = root.path().join("restored");
        for relative in ["package.json", "lib/index.js"] {
            let destination = restored.join(relative);
            std::fs::create_dir_all(destination.parent().unwrap()).unwrap();
            std::fs::copy(object.join(relative), &destination).unwrap();
            let modified = std::fs::metadata(object.join(relative))
                .unwrap()
                .modified()
                .unwrap();
            let whole_seconds = std::time::UNIX_EPOCH
                + std::time::Duration::from_secs(
                    modified
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs(),
                );
            std::fs::File::options()
                .write(true)
                .open(&destination)
                .unwrap()
                .set_modified(whole_seconds)
                .unwrap();
        }

        let measured = compute_tree_clone_check(&restored, false, true).unwrap();

        assert_eq!(measured.restored, Some(recorded.restored));
        assert_ne!(
            measured.clone, recorded.clone,
            "the clone digest keeps the sub-second times the copy lost"
        );
    }

    #[test]
    fn a_clone_check_hashes_only_what_it_is_asked_for() {
        let tree = tempfile::tempdir().unwrap();
        std::fs::write(tree.path().join("package.json"), b"{}").unwrap();

        let lean = compute_tree_clone_check(tree.path(), false, false).unwrap();
        let full = compute_tree_clone_check(tree.path(), true, true).unwrap();

        assert_eq!(lean.strict, None);
        assert_eq!(lean.restored, None);
        assert_eq!(lean.clone, full.clone);
        assert_eq!(lean.max_change_time_nanos, full.max_change_time_nanos);
        assert_eq!(
            full.strict,
            Some(compute_tree_metadata_integrity(tree.path()).unwrap())
        );
    }

    #[cfg(unix)]
    #[test]
    fn extraction_records_leave_the_tree_to_the_walk_without_every_stamp() {
        let tarball = npm_tarball(&[("a/b.js", Some(b"b"), 0o644), ("c.js", Some(b"c"), 0o644)]);
        let root = tempfile::tempdir().unwrap();
        let mut tree =
            lpm_extractor::extract_tarball_digests(&tarball, &root.path().join("object")).unwrap();
        assert!(extracted_tree_integrities(&tree, true).is_some());

        let directories = tree.directories.take();
        assert!(extracted_tree_integrities(&tree, true).is_none());
        tree.directories = directories;
        tree.files[0].source_stamp = None;
        assert!(extracted_tree_integrities(&tree, true).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_file_inside_a_root_directory_named_like_store_metadata_goes_to_the_walk() {
        let tarball = npm_tarball(&[
            ("package.json", Some(b"{}"), 0o644),
            (".lpm-security.json/inner.js", Some(b"inner"), 0o644),
        ]);
        let root = tempfile::tempdir().unwrap();
        let tree =
            lpm_extractor::extract_tarball_digests(&tarball, &root.path().join("object")).unwrap();

        assert!(extracted_tree_integrities(&tree, true).is_none());
    }

    fn fixture_file(path: &str, content: &[u8]) -> ExtractedFileDigest {
        ExtractedFileDigest {
            relative_path: path.into(),
            size: content.len() as u64,
            exec_bits: 0,
            blake3_digest: *blake3::hash(content).as_bytes(),
            source_stamp: None,
        }
    }

    #[test]
    fn relative_path_bytes_use_the_tree_hash_canonical_separator() {
        let root = Path::new("root");
        let path = root.join("parent").join("child");
        let mut expected = Vec::new();
        push_os_str_bytes(&mut expected, OsStr::new("parent"));
        expected.push(b'/');
        push_os_str_bytes(&mut expected, OsStr::new("child"));

        assert_eq!(relative_path_bytes(root, &path).unwrap(), expected);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn read_object_tree_entries_rejects_symlinked_subdirectory() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("object");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), b"outside").unwrap();
        let symlink_sub = root.join("sub");
        std::os::unix::fs::symlink(&outside, &symlink_sub).unwrap();

        let err = match read_object_tree_entries(&root, &symlink_sub) {
            Ok(_) => panic!("descending through a symlinked subdirectory must be refused"),
            Err(err) => err,
        };
        assert!(
            err.to_string()
                .contains("failed to read virtual-store object tree"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn streamed_content_digest_ignores_extraction_order_and_directory_timestamps() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("lib")).unwrap();
        std::fs::write(dir.path().join("package.json"), b"{\"name\":\"fixture\"}").unwrap();
        std::fs::write(dir.path().join("lib/index.js"), b"module.exports = 1;\n").unwrap();

        let forward = StreamedTreeBuilder::from_extraction(vec![
            fixture_file("package.json", b"{\"name\":\"fixture\"}"),
            fixture_file("lib/index.js", b"module.exports = 1;\n"),
        ]);
        let forward = forward.finish(dir.path()).unwrap();

        std::fs::set_times(
            dir.path().join("lib"),
            std::fs::FileTimes::new()
                .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1)),
        )
        .unwrap();

        let reverse = StreamedTreeBuilder::from_extraction(vec![
            fixture_file("lib/index.js", b"module.exports = 1;\n"),
            fixture_file("package.json", b"{\"name\":\"fixture\"}"),
        ]);
        let reverse = reverse.finish(dir.path()).unwrap();

        assert_eq!(forward.content, reverse.content);
        assert_ne!(forward.metadata, reverse.metadata);
        assert_eq!(forward.content_schema, TreeContentSchema::EntryDigestV2);
    }

    #[test]
    fn streamed_tree_digest_matches_a_full_entry_digest_recomputation() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), b"{\"name\":\"fixture\"}").unwrap();
        std::fs::write(dir.path().join("index.js"), b"module.exports = 1;\n").unwrap();
        let streamed = StreamedTreeBuilder::from_extraction(vec![
            fixture_file("package.json", b"{\"name\":\"fixture\"}"),
            fixture_file("index.js", b"module.exports = 1;\n"),
        ]);

        let streamed = streamed.finish(dir.path()).unwrap();
        let recomputed = compute_object_tree_integrities_for_schema(
            dir.path(),
            TreeContentSchema::EntryDigestV2,
        )
        .unwrap();

        assert_eq!(streamed.content, recomputed.content);
        assert_eq!(streamed.metadata, recomputed.metadata);
    }

    #[test]
    fn streamed_tree_digest_uses_the_last_duplicate_file_entry() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), b"{\"name\":\"fixture\"}").unwrap();
        std::fs::write(dir.path().join("index.js"), b"module.exports = 2;\n").unwrap();
        let streamed = StreamedTreeBuilder::from_extraction(vec![
            fixture_file("package.json", b"{\"name\":\"fixture\"}"),
            fixture_file("index.js", b"module.exports = 1;\n"),
            fixture_file("index.js", b"module.exports = 2;\n"),
        ]);

        let streamed = streamed.finish(dir.path()).unwrap();
        let recomputed = compute_object_tree_integrities_for_schema(
            dir.path(),
            TreeContentSchema::EntryDigestV2,
        )
        .unwrap();

        assert_eq!(streamed.content, recomputed.content);
    }

    #[test]
    fn streamed_tree_digest_rejects_a_missing_file_digest() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), b"{\"name\":\"fixture\"}").unwrap();
        std::fs::write(dir.path().join("index.js"), b"module.exports = 1;\n").unwrap();
        let streamed = StreamedTreeBuilder::from_extraction(vec![fixture_file(
            "package.json",
            b"{\"name\":\"fixture\"}",
        )]);

        let error = streamed.finish(dir.path()).unwrap_err();

        assert!(error.to_string().contains("omitted a file digest"));
    }

    #[test]
    fn streamed_tree_digest_rejects_a_digest_without_a_materialized_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), b"{\"name\":\"fixture\"}").unwrap();
        let streamed = StreamedTreeBuilder::from_extraction(vec![
            fixture_file("package.json", b"{\"name\":\"fixture\"}"),
            fixture_file("ghost.js", b"not materialized\n"),
        ]);

        let error = streamed.finish(dir.path()).unwrap_err();

        assert!(error.to_string().contains("without materialized files"));
    }

    #[test]
    fn streamed_tree_digest_excludes_only_root_store_sidecars() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("nested")).unwrap();
        std::fs::write(dir.path().join(".integrity"), b"package-owned root sidecar").unwrap();
        std::fs::write(
            dir.path().join("nested/.integrity"),
            b"ordinary nested file",
        )
        .unwrap();
        let streamed = StreamedTreeBuilder::from_extraction(vec![
            fixture_file(".integrity", b"package-owned root sidecar"),
            fixture_file("nested/.integrity", b"ordinary nested file"),
        ]);

        let streamed = streamed.finish(dir.path()).unwrap();
        let recomputed = compute_object_tree_integrities_for_schema(
            dir.path(),
            TreeContentSchema::EntryDigestV2,
        )
        .unwrap();

        assert_eq!(streamed.content, recomputed.content);
    }

    #[cfg(target_os = "macos")]
    fn finish_with_bulk_walk(
        root: &Path,
        files: Vec<ExtractedFileDigest>,
        directories: usize,
    ) -> Result<TreeIntegrities, LpmError> {
        let before = BULK_FINALIZATION_DIRECTORIES.with(std::cell::Cell::get);
        let result = StreamedTreeBuilder::from_extraction(files).finish(root);
        let after = BULK_FINALIZATION_DIRECTORIES.with(std::cell::Cell::get);
        assert_eq!(
            after - before,
            directories,
            "finalization must use bulk metadata for every expected directory"
        );
        result
    }
    #[cfg(target_os = "macos")]
    fn assert_integrities_match(actual: &TreeIntegrities, expected: &TreeIntegrities) {
        assert_eq!(actual.content, expected.content);
        assert_eq!(actual.metadata, expected.metadata);
        assert_eq!(actual.content_schema, expected.content_schema);
        assert_eq!(actual.stats.file_count, expected.stats.file_count);
        assert_eq!(actual.stats.dir_count, expected.stats.dir_count);
        assert_eq!(actual.stats.symlink_count, expected.stats.symlink_count);
        assert_eq!(actual.stats.unpacked_bytes, expected.stats.unpacked_bytes);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bulk_finalization_preserves_digests_and_statistics_for_mixed_tree_entries() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("nested/empty")).unwrap();
        let unicode_path = PathBuf::from("nested/file-π");
        std::fs::write(root.join(&unicode_path), b"unicode").unwrap();
        std::fs::write(root.join("run"), b"executable").unwrap();
        std::fs::set_permissions(root.join("run"), std::fs::Permissions::from_mode(0o751)).unwrap();
        std::fs::hard_link(root.join("run"), root.join("nested/hardlinked")).unwrap();
        std::fs::write(root.join(OBJECT_INTEGRITY_FILENAME), b"excluded").unwrap();
        std::fs::write(
            root.join("nested").join(OBJECT_INTEGRITY_FILENAME),
            b"included",
        )
        .unwrap();
        std::os::unix::fs::symlink("run", root.join("link")).unwrap();
        std::os::unix::fs::symlink("missing", root.join("dangling")).unwrap();
        let mut files = vec![
            fixture_file("run", b"old bytes"),
            fixture_file("run", b"executable"),
            fixture_file("nested/hardlinked", b"executable"),
            fixture_file(OBJECT_INTEGRITY_FILENAME, b"excluded"),
            fixture_file("nested/.lpm-object-integrity", b"included"),
        ];
        files.push(ExtractedFileDigest {
            relative_path: unicode_path,
            size: b"unicode".len() as u64,
            exec_bits: 0,
            blake3_digest: *blake3::hash(b"unicode").as_bytes(),
            source_stamp: None,
        });
        let actual = finish_with_bulk_walk(root, files, 3).unwrap();
        let expected =
            compute_object_tree_integrities_for_schema(root, TreeContentSchema::EntryDigestV2)
                .unwrap();
        assert_integrities_match(&actual, &expected);
        assert_eq!(actual.stats.file_count, 4);
        assert_eq!(actual.stats.dir_count, 2);
        assert_eq!(actual.stats.symlink_count, 2);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn failed_bulk_collection_disables_retries_without_replaying_consumed_digests() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut files = Vec::new();
        for name in ["a", "b", "c"] {
            std::fs::create_dir(root.join(name)).unwrap();
            let relative = format!("{name}/file");
            std::fs::write(root.join(&relative), name.as_bytes()).unwrap();
            files.push(fixture_file(&relative, name.as_bytes()));
        }
        let expected =
            compute_object_tree_integrities_for_schema(root, TreeContentSchema::EntryDigestV2)
                .unwrap();
        let mut digests = StreamedTreeBuilder::from_extraction(files).file_digests;
        let mut content = TreeContentHasher::entry_digest_from_extraction(&mut digests);
        let mut metadata = TreeMetadataHasher::new();
        let mut stats = ObjectTreeStats::default();
        let mut bulk_buffer = vec![0; 64 * 1024];
        for entry in read_object_tree_entries(root, root).unwrap() {
            let path = root.join(&entry.name);
            let mut relative = relative_path_bytes(root, &path).unwrap();
            content.hash_directory(&relative, &entry);
            metadata.update_record(b"dir", &relative, &entry, &[]);
            stats.dir_count += 1;
            if entry.name == "b" {
                bulk_buffer.truncate(1);
            }
            hash_object_tree_dir_inner(
                root,
                None,
                &path,
                &mut relative,
                Some(&mut content),
                &mut metadata,
                Some(&mut stats),
                &mut bulk_buffer,
            )
            .unwrap();
            if entry.name == "a" {
                assert!(!bulk_buffer.is_empty());
                if let TreeContentHasher::EntryDigest {
                    source: EntryDigestSource::Extraction(remaining),
                    ..
                } = &content
                {
                    assert!(!remaining.contains_key(Path::new("a/file")));
                    assert_eq!(remaining.len(), 2);
                } else {
                    panic!("expected extraction digests");
                }
            } else {
                assert!(bulk_buffer.is_empty());
            }
        }
        let metadata = metadata.finish();
        let actual = TreeIntegrities {
            content: content.finish().unwrap(),
            metadata: metadata.metadata,
            metadata_no_ctime: metadata.metadata_no_ctime,
            stats,
            content_schema: TreeContentSchema::EntryDigestV2,
        };
        assert_integrities_match(&actual, &expected);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bulk_fallback_rejects_missing_and_unmatched_extraction_digests() {
        for extra in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("file"), b"bytes").unwrap();
            let files = if extra {
                vec![
                    fixture_file("file", b"bytes"),
                    fixture_file("absent", b"extra"),
                ]
            } else {
                vec![]
            };
            let mut digests = StreamedTreeBuilder::from_extraction(files).file_digests;
            let mut content = TreeContentHasher::entry_digest_from_extraction(&mut digests);
            let mut metadata = TreeMetadataHasher::new();
            let mut stats = ObjectTreeStats::default();
            let mut buffer = vec![0];
            let walked = hash_object_tree_dir_inner(
                dir.path(),
                None,
                dir.path(),
                &mut Vec::new(),
                Some(&mut content),
                &mut metadata,
                Some(&mut stats),
                &mut buffer,
            );
            assert!(buffer.is_empty());
            let error = if extra {
                walked.unwrap();
                content.finish().unwrap_err()
            } else {
                walked.unwrap_err()
            };
            assert!(error.to_string().contains(if extra {
                "without materialized files"
            } else {
                "omitted a file digest"
            }));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bulk_symlink_refresh_errors_identify_the_affected_path() {
        let dir = tempfile::tempdir().unwrap();
        let mut entry = ObjectTreeEntry {
            name: "missing-link".into(),
            kind: ObjectTreeEntryKind::Symlink,
            mode: 0,
            len: 0,
            modified_time_nanos: 0,
            change_time_nanos: 0,
        };
        let error = refresh_bulk_symlink_metadata(dir.path(), &mut entry)
            .unwrap_err()
            .to_string();
        assert!(error.contains("failed to stat virtual-store object tree entry"));
        assert!(error.contains(&dir.path().join("missing-link").display().to_string()));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bulk_finalization_rejects_unsupported_filesystem_entries() {
        let dir = tempfile::tempdir().unwrap();
        let _listener = std::os::unix::net::UnixListener::bind(dir.path().join("socket")).unwrap();
        let error = finish_with_bulk_walk(dir.path(), vec![], 1)
            .unwrap_err()
            .to_string();
        assert!(error.contains("unsupported virtual-store object entry type"));
        assert!(error.contains("socket"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bulk_finalization_hashes_symlink_bytes_without_observing_target_mutations() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let external = tempfile::tempdir().unwrap();
        let target = external.path().join("target");
        std::fs::write(&target, b"before").unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let before = finish_with_bulk_walk(root.path(), vec![], 1).unwrap();
        std::fs::write(&target, b"after with different length").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o751)).unwrap();
        let after = finish_with_bulk_walk(root.path(), vec![], 1).unwrap();
        assert_integrities_match(&after, &before);
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(external.path().join("different-target"), &link).unwrap();
        let replaced = finish_with_bulk_walk(root.path(), vec![], 1).unwrap();
        assert_ne!(replaced.content, before.content);
        assert_ne!(replaced.metadata, before.metadata);
    }

    #[cfg(unix)]
    #[test]
    fn normalized_object_entry_preserves_non_utf8_name_bytes() {
        use std::os::unix::ffi::OsStringExt;
        let dir = tempfile::tempdir().unwrap();
        let metadata = std::fs::symlink_metadata(dir.path()).unwrap();
        let name = OsString::from_vec(b"file-\xff".to_vec());
        let entry = ObjectTreeEntry::from_metadata(name, &metadata);
        let mut encoded = Vec::new();
        push_os_str_bytes(&mut encoded, &entry.name);
        assert_eq!(encoded, b"file-\xff");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn unix_fstatat_tree_entries_match_portable_read_dir() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("subdir")).unwrap();
        std::fs::write(dir.path().join("index.js"), b"export default 42;\n").unwrap();
        let bin = dir.path().join("cli.sh");
        std::fs::write(&bin, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("index.js", dir.path().join("alias.js")).unwrap();
        std::fs::write(dir.path().join(".integrity"), b"sha512-ignored").unwrap();

        let fast = read_object_tree_entries_fstatat(dir.path(), dir.path()).unwrap();
        let portable = read_object_tree_entries_portable(dir.path(), dir.path()).unwrap();
        assert_eq!(fast.len(), portable.len());
        assert_eq!(fast.len(), 4);
        for (a, b) in fast.iter().zip(&portable) {
            assert_eq!(a.name, b.name);
            assert_eq!(a.kind, b.kind);
            assert_eq!(a.mode, b.mode);
            assert_eq!(a.len, b.len);
            assert_eq!(a.modified_time_nanos, b.modified_time_nanos);
            assert_eq!(a.change_time_nanos, b.change_time_nanos);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bulk_metadata_reader_rejects_symlinked_subdirectories() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.js"), b"outside").unwrap();
        let link = root.path().join("sub");
        std::os::unix::fs::symlink(outside.path(), &link).unwrap();

        let mut buf = vec![0_u8; 64 * 1024];
        let result = read_bulk_metadata_entries(&link, &mut buf);
        assert!(
            result.is_err(),
            "macOS bulk metadata reader must open directories with O_NOFOLLOW and reject symlinks"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn confined_tree_reader_rejects_symlinked_intermediate_directory() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(outside.path().join("inner")).unwrap();
        std::fs::write(outside.path().join("inner/secret.js"), b"outside").unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("sub")).unwrap();

        let root_fd = open_root_dir_fd(root.path()).unwrap();
        let result = read_object_tree_entries_fstatat_with_root(
            root.path(),
            Some(std::os::fd::AsFd::as_fd(&root_fd)),
            &root.path().join("sub/inner"),
        );
        assert!(
            result.is_err(),
            "confined tree reader must reject symlinked intermediate directories"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_byte_slice_component_sort_matches_path_cmp() {
        let mut paths: Vec<PathBuf> = [
            "a-b/c.js",
            "a/b.js",
            "a/./c.js",
            "a.b/c.js",
            "a_b/c.js",
            "a/b/c.js",
            "a/b-c/d.js",
            "package.json",
            "dist/index.mjs",
            "dist-esm/index.js",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect();
        let mut by_path = paths.clone();
        by_path.sort_unstable();
        paths.sort_unstable_by(|a, b| cmp_unix_relative_path_bytes(a, b));
        assert_eq!(paths, by_path);
        assert_eq!(
            cmp_unix_relative_path_bytes(Path::new("a/./b.js"), Path::new("a/b.js")),
            std::cmp::Ordering::Equal
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn verify_object_structural_completeness_returns_concurrently_swapped_on_root_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let obj = dir.path().join("obj");
        let replacement = dir.path().join("replacement");
        std::fs::create_dir_all(&obj).unwrap();
        std::fs::write(obj.join("package.json"), b"{}").unwrap();
        std::fs::create_dir_all(&replacement).unwrap();
        std::fs::write(replacement.join("package.json"), b"{}").unwrap();
        std::fs::write(replacement.join("index.js"), b"module.exports = 1;\n").unwrap();

        let (status, _) =
            verify_object_structural_completeness_with_hook(&obj, 2, 22, false, || {
                let aside = dir.path().join("aside");
                std::fs::rename(&obj, &aside).unwrap();
                std::fs::rename(&replacement, &obj).unwrap();
            })
            .expect("concurrent root replacement must not return an error");
        assert_eq!(status, StructuralCompleteness::ConcurrentlySwapped);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn verify_object_structural_completeness_returns_concurrently_swapped_when_root_vanishes_mid_walk()
     {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("already-gone");
        let missing_status = verify_object_structural_completeness(&missing, 1, 2)
            .expect("missing root before walk must return ConcurrentlySwapped");
        assert_eq!(missing_status, StructuralCompleteness::ConcurrentlySwapped);

        let obj = dir.path().join("vanishing-obj");
        std::fs::create_dir_all(obj.join("lib")).unwrap();
        std::fs::write(obj.join("package.json"), b"{}").unwrap();
        std::fs::write(obj.join("lib/main.js"), b"export const x = 1;\n").unwrap();

        let (vanished_status, _) =
            verify_object_structural_completeness_with_hook(&obj, 2, 22, false, || {
                std::fs::remove_dir_all(&obj).unwrap();
            })
            .expect(
                "mid-walk root removal causing ENOENT must return ConcurrentlySwapped, not Err",
            );
        assert_eq!(vanished_status, StructuralCompleteness::ConcurrentlySwapped);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verify_object_structural_completeness_clears_all_files_readonly_for_writable_root_ds_store()
    {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let obj = dir.path().join("obj");
        std::fs::create_dir_all(&obj).unwrap();
        let pkg_json = obj.join("package.json");
        let index_js = obj.join("index.js");
        let ds_store = obj.join(".DS_Store");
        std::fs::write(&pkg_json, b"{}").unwrap();
        std::fs::write(&index_js, b"module.exports = 1;\n").unwrap();
        std::fs::write(&ds_store, b"finder-metadata").unwrap();

        std::fs::set_permissions(&pkg_json, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&index_js, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&ds_store, std::fs::Permissions::from_mode(0o644)).unwrap();

        let (status, all_readonly) =
            verify_object_structural_completeness_checking_readonly(&obj, 2, 22).unwrap();
        assert_eq!(
            status,
            StructuralCompleteness::Complete,
            ".DS_Store must remain excluded from completeness file/byte totals"
        );
        assert!(
            !all_readonly,
            "writable root .DS_Store must clear all_files_readonly"
        );

        std::fs::set_permissions(&ds_store, std::fs::Permissions::from_mode(0o444)).unwrap();
        let (status_ro, all_readonly_ro) =
            verify_object_structural_completeness_checking_readonly(&obj, 2, 22).unwrap();
        assert_eq!(status_ro, StructuralCompleteness::Complete);
        assert!(
            all_readonly_ro,
            "readonly root .DS_Store must allow all_files_readonly to stay true"
        );
    }
}
