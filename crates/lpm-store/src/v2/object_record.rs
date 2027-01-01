//! A registry tarball object's identity, kept beside its tree.
//!
//! The source tarball SRI, the object's policy identity and its tree
//! snapshot live in one file, `objects/.lpm-object-meta/<name>.json`, rather
//! than in three files inside the object, so publishing an object writes
//! one file and every link cloned from it carries only the package's own
//! files. Objects that hold `.lpm-object-integrity` in their tree (local
//! folder objects, v1 translations, v3 objects and every object an earlier
//! release wrote) are still read from their tree.

use std::ffi::{OsStr, OsString};
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};

use lpm_common::{BoundedReadError, LpmError, write_file_atomic};
use lpm_extractor::ExtractedTree;
use serde::{Deserialize, Serialize};

use super::fs_util::ensure_store_tier_dir_locked_once;
use super::integrity::{
    OBJECT_INTEGRITY_FILENAME, OBJECT_METADATA_DIR, TREE_SNAPSHOT_FILENAME, TreeSnapshot,
    parent_is_real_dir, valid_sha256_integrity,
};
use super::tree_hash::is_object_metadata_name_ignoring_case;

const OBJECT_RECORD_SCHEMA: u32 = 1;
const OBJECT_RECORD_EXTENSION: &str = ".json";
const OBJECT_RECORD_MAX_BYTES: u64 = 8 * 1024;
const SOURCE_SRI_MAX_BYTES: usize = 512;
pub(crate) const MAX_RECORDED_MANIFEST_NAME_BYTES: usize = 256;
pub(crate) const MAX_RECORDED_MANIFEST_VERSION_BYTES: usize = 256;
pub(crate) const MAX_VERIFIED_FOR_ENTRIES: usize = 8;
pub(crate) const MAX_VERIFIED_FOR_ENTRY_BYTES: usize =
    MAX_RECORDED_MANIFEST_NAME_BYTES + 1 + MAX_RECORDED_MANIFEST_VERSION_BYTES;
pub(crate) const MAX_RECORDED_OPTIONAL_PEER_ENTRIES: usize = 64;
pub(crate) const MAX_RECORDED_OPTIONAL_PEER_NAME_BYTES: usize = 256;
pub(crate) const MAX_RECORDED_OPTIONAL_PEER_TOTAL_BYTES: usize = 2048;

pub(crate) fn clamp_manifest_field(mut value: String, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value.truncate(end);
    value
}

pub(crate) fn clamp_manifest_name(name: String) -> String {
    clamp_manifest_field(name, MAX_RECORDED_MANIFEST_NAME_BYTES)
}

pub(crate) fn clamp_manifest_version(version: String) -> String {
    clamp_manifest_field(version, MAX_RECORDED_MANIFEST_VERSION_BYTES)
}

pub(crate) fn valid_verified_for_entry(entry: &str) -> bool {
    if entry.is_empty()
        || entry.len() > MAX_VERIFIED_FOR_ENTRY_BYTES
        || entry.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
    {
        return false;
    }
    let Some(at) = entry.rfind('@') else {
        return false;
    };
    at > 0 && at + 1 < entry.len()
}

pub(crate) fn format_verified_for_entry(name: &str, version: &str) -> Option<String> {
    if name.is_empty() || version.is_empty() {
        return None;
    }
    let entry = format!("{name}@{version}");
    valid_verified_for_entry(&entry).then_some(entry)
}

pub(crate) fn identity_matches_requested(
    manifest_name: Option<&str>,
    manifest_version: Option<&str>,
    verified_for: &[String],
    name: &str,
    version: &str,
) -> bool {
    if !verified_for.is_empty() {
        return verified_for.iter().any(|entry| {
            entry
                .strip_prefix(name)
                .and_then(|rest| rest.strip_prefix('@'))
                == Some(version)
        });
    }
    manifest_name == Some(name) && manifest_version == Some(version)
}

/// Cached manifest identity fields carried from an `ObjectRecord` (or read from
/// `package.json` for legacy in-tree objects) so warm reuse can verify that an
/// object answers for the requested `(name, version)` without extra disk I/O.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WarmManifestIdentity {
    pub manifest_name: Option<String>,
    pub manifest_version: Option<String>,
    pub verified_for: Vec<String>,
}

/// Advisory per-object manifest flags extracted from `ObjectRecord` alongside
/// [`WarmManifestIdentity`] so warm-hit link targets can skip redundant
/// `package.json` reads during finalization and script-blocking once live
/// `package.json` mtime matches.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WarmLinkMetaHints {
    pub readonly_files: bool,
    pub no_lifecycle_scripts: bool,
    pub no_optional_peers: bool,
    pub optional_peer_names: Option<Vec<String>>,
    pub has_bin: Option<bool>,
    pub package_json_ino: Option<u64>,
    pub package_json_mtime_nanos: Option<i128>,
}

impl WarmManifestIdentity {
    pub fn matches_requested_identity(&self, name: &str, version: &str) -> bool {
        identity_matches_requested(
            self.manifest_name.as_deref(),
            self.manifest_version.as_deref(),
            &self.verified_for,
            name,
            version,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ObjectRecord {
    pub(crate) schema: u32,
    pub(crate) source_sri: String,
    pub(crate) object_integrity: String,
    pub(crate) tree_snapshot: TreeSnapshot,
    /// Relative path under the v2 store root (`links/<graph-key>/node_modules/<pkg>`)
    /// when a non-reflink Linux volume (`ext4`) moved this scriptless object
    /// directly into its first link entry to avoid 2x disk-write amplification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) adopted_link_pkg_dir: Option<String>,
    /// Full 64-char lower-hex `GraphKey` digest of the adopted link entry so
    /// concurrent processes can synchronize on its `build-entry-locks/<digest>`
    /// during the two-phase rename window before `links/<graph-key>` is visible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) adopted_link_graph_key_digest: Option<String>,
    /// True when every regular file in this object was extracted immutable
    /// (`0o444`/`0o555` on Linux non-CoW, or No-Write-Data DACL on Windows NTFS)
    /// so project-local linking can hardlink without per-file mode stats.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) readonly_files: bool,
    /// True when the object directory holds only package files (no internal
    /// `.lpm-*`/`.integrity` markers inside the tree) and, on macOS, already
    /// carries `0o755` root permissions so `clonefile(2)` needs zero follow-up
    /// `chmod` or marker `lstat`s.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) clean_package_root: bool,
    /// True on all platforms when the object directory has no in-tree
    /// `.lpm-*`/`.integrity` markers (independent of macOS `0o755` root mode).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) no_in_tree_markers: bool,
    /// True when the package's root `package.json` contains neither
    /// `peerDependenciesMeta` nor `\u` escapes, so hidden-fallback
    /// reconciliation can skip opening `package.json` on disk.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) no_optional_peers: bool,
    /// Unshadowed optional `peerDependencies` names parsed from `package.json`
    /// during cold extraction so hidden-fallback reconciliation can skip
    /// re-reading `package.json` even when `peerDependenciesMeta` is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) optional_peer_names: Option<Vec<String>>,
    /// Whether `package.json` declares any `bin` or `directories.bin` entry,
    /// letting bin-shim finalization skip reading `package.json` when `Some(false)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) has_bin: Option<bool>,
    /// True when the package's root `package.json` passes
    /// `manifest_text_is_scriptless` with zero executed install phases and no
    /// root `binding.gyp`, so `compute_blocked_packages` can skip reading
    /// `package.json` and `stat`ing `binding.gyp` on unpatched CAS objects.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) no_lifecycle_scripts: bool,
    /// `name` field parsed from the tarball's root `package.json` during cold
    /// extraction, cached here so warm hits can verify requested-vs-manifest
    /// identity without re-opening `package.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) manifest_name: Option<String>,
    /// `version` field parsed from the tarball's root `package.json` during
    /// cold extraction, cached alongside `manifest_name` so warm hits can
    /// verify both name and version without re-opening `package.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) manifest_version: Option<String>,
    /// Bounded list of `name@version` coordinates whose downloaded bytes were
    /// verified against this object's integrity hash when `package.json` name
    /// or version differed from the requested coordinate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) verified_for: Vec<String>,
    /// Whether the extracted package tarball contained a top-level
    /// `node_modules` directory (bundled dependencies), letting flat hoisting
    /// skip `stat`ing `<source_dir>/node_modules` on warm hits when `Some(false)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) has_bundled_node_modules: Option<bool>,
    /// Content-only BLAKE3 digest of all extracted directories and regular
    /// files (relative paths, byte sizes, and file contents — independent of
    /// timestamps and permission bits). Computed inline during extraction while
    /// bytes are in memory so `lpm store verify --deep` can verify actual file
    /// contents without false corruption on metadata-only changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tree_content_digest: Option<String>,
    /// Total regular package file count recorded at extraction (excluding
    /// internal store metadata sidecars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) expected_file_count: Option<u64>,
    /// Total unpacked byte length of regular package files recorded at
    /// extraction (excluding internal store metadata sidecars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) expected_total_bytes: Option<u64>,
    /// Root `object_dir` mtime (Unix nanos) captured right before publish, used
    /// as an O(1) drift signal for restored or externally modified objects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) object_dir_mtime_nanos: Option<i128>,
    /// Root `object_dir` ctime (Unix nanos). Left unset on initial pre-rename
    /// cold publication (since `rename(2)` bumps directory `st_ctime`, and cold
    /// publication avoids a second record write by anchoring `object_dir_ino`,
    /// `object_dir_nlink`, `object_dir_mtime_nanos`, `package_json_ino`, and
    /// `package_json_mtime_nanos`). Populated on post-rename verification and
    /// self-heal (`force_reverify`, `PendingTimestampRefresh`, and
    /// `.lpm-security.json` backfill). Unlike `package.json` `st_ctime`,
    /// `object_dir` `st_ctime` is untouched by hardlinking/unlinking child
    /// package files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) object_dir_ctime_nanos: Option<i128>,
    /// Root `object_dir` inode number (Unix). Preserved across same-filesystem
    /// publish `rename(2)` and untouched by child hardlinks, while changing
    /// when a cache archive is restored into a new directory (note: bind mounts
    /// across host/container namespaces may also report distinct inodes, which
    /// triggers a one-time completeness check and self-heal on writable stores).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) object_dir_ino: Option<u64>,
    /// Root `object_dir` link count (Unix). Preserved across publish `rename(2)`
    /// and untouched by child hardlinks, while changing when subdirectories
    /// (and on APFS, root entries) are removed even if `mtime` is forged back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) object_dir_nlink: Option<u64>,
    /// Root `package.json` inode number (Unix). Preserved across publish
    /// `rename(2)` and child hardlink/unlink, while changing on archive restore
    /// or replacement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) package_json_ino: Option<u64>,
    /// Root `package.json` mtime (Unix nanos). Preserved across publish
    /// `rename(2)` and child hardlink/unlink, while changing on overwrite.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) package_json_mtime_nanos: Option<i128>,
}

const ADOPTED_LINK_PATH_MAX_BYTES: usize = 1024;

struct ParsedAdoptedLinkRelpath<'a> {
    graph_key: &'a str,
    scope: Option<&'a str>,
    pkg_segment: &'a str,
}

impl<'a> ParsedAdoptedLinkRelpath<'a> {
    fn package_name(&self) -> String {
        match self.scope {
            Some(scope) => format!("{scope}/{}", self.pkg_segment),
            None => self.pkg_segment.to_owned(),
        }
    }
}

fn parse_adopted_link_relpath(rel: &str) -> Option<ParsedAdoptedLinkRelpath<'_>> {
    if rel.is_empty()
        || rel.len() > ADOPTED_LINK_PATH_MAX_BYTES
        || rel.contains('\0')
        || rel.contains('\\')
    {
        return None;
    }
    let parts: Vec<&str> = rel.split('/').collect();
    let is_safe_segment = |seg: &str| {
        !seg.is_empty() && seg != "." && seg != ".." && !seg.contains('\0') && !seg.contains('\\')
    };
    match parts.as_slice() {
        ["links", graph_key, "node_modules", pkg] => {
            if !is_safe_segment(graph_key)
                || graph_key.starts_with('.')
                || graph_key.contains(".tmp.")
                || !is_safe_segment(pkg)
                || pkg.starts_with('@')
            {
                return None;
            }
            Some(ParsedAdoptedLinkRelpath {
                graph_key,
                scope: None,
                pkg_segment: pkg,
            })
        }
        ["links", graph_key, "node_modules", scope, pkg] => {
            if !is_safe_segment(graph_key)
                || graph_key.starts_with('.')
                || graph_key.contains(".tmp.")
                || !is_safe_segment(scope)
                || !scope.starts_with('@')
                || scope.len() <= 1
                || !is_safe_segment(pkg)
                || pkg.starts_with('@')
            {
                return None;
            }
            Some(ParsedAdoptedLinkRelpath {
                graph_key,
                scope: Some(scope),
                pkg_segment: pkg,
            })
        }
        _ => None,
    }
}

/// Resolves and strictly validates the adopted `links/<key>/node_modules/<pkg>`
/// path recorded in `record`:
/// - enforces exact 4/5-component shape (`links/<key>/node_modules/[<@scope>/]<pkg>`)
/// - verifies EVERY intermediate directory component is a real non-symlink dir
/// - verifies `links/<key>/.lpm-link-meta.json` matches `record.source_sri`,
///   `graph_key`, package name, and `!linked_directory`
/// - returns `(pkg_dir, link_dir, graph_key_digest_hex, embedded_snapshot)` so
///   callers can acquire `build_entry_read_lock(graph_key_digest_hex)` and
///   reuse the embedded snapshot without a second file read.
pub(crate) fn resolve_adopted_link_details(
    store_root: &Path,
    record: &ObjectRecord,
) -> Option<(PathBuf, PathBuf, String, Option<TreeSnapshot>)> {
    let rel = record.adopted_link_pkg_dir.as_deref()?;
    let parsed = parse_adopted_link_relpath(rel)?;

    let links_dir = store_root.join("links");
    if !super::integrity::is_real_directory(&links_dir) {
        return None;
    }
    let link_dir = links_dir.join(parsed.graph_key);
    if !super::integrity::is_real_directory(&link_dir) {
        return None;
    }
    let nm_dir = link_dir.join("node_modules");
    if !super::integrity::is_real_directory(&nm_dir) {
        return None;
    }
    let pkg_dir = if let Some(scope) = parsed.scope {
        let scope_dir = nm_dir.join(scope);
        if !super::integrity::is_real_directory(&scope_dir) {
            return None;
        }
        scope_dir.join(parsed.pkg_segment)
    } else {
        nm_dir.join(parsed.pkg_segment)
    };
    if !super::integrity::is_real_directory(&pkg_dir)
        || !super::integrity::is_regular_file_no_symlink(&pkg_dir.join("package.json"))
    {
        return None;
    }
    let meta = super::link_meta::LinkMetaHeader::read_from(&link_dir).ok()?;
    if meta.linked_directory
        || meta.source_sri != record.source_sri
        || meta.graph_key != parsed.graph_key
        || meta.name != parsed.package_name()
        || record
            .adopted_link_graph_key_digest
            .as_deref()
            .is_some_and(|expected| expected != meta.graph_key_digest_hex)
    {
        return None;
    }
    Some((
        pkg_dir,
        link_dir,
        meta.graph_key_digest_hex,
        meta.tree_snapshot,
    ))
}

pub(crate) fn resolve_adopted_link_pkg_dir(
    store_root: &Path,
    record: &ObjectRecord,
) -> Option<PathBuf> {
    resolve_adopted_link_details(store_root, record).map(|(pkg_dir, _, _, _)| pkg_dir)
}

impl ObjectRecord {
    pub(crate) fn new(
        source_sri: &str,
        object_integrity: String,
        tree_snapshot: TreeSnapshot,
    ) -> Self {
        Self {
            schema: OBJECT_RECORD_SCHEMA,
            source_sri: source_sri.to_owned(),
            object_integrity,
            tree_snapshot,
            adopted_link_pkg_dir: None,
            adopted_link_graph_key_digest: None,
            readonly_files: false,
            clean_package_root: false,
            no_in_tree_markers: false,
            no_optional_peers: false,
            optional_peer_names: None,
            has_bin: None,
            no_lifecycle_scripts: false,
            manifest_name: None,
            manifest_version: None,
            verified_for: Vec::new(),
            has_bundled_node_modules: None,
            tree_content_digest: None,
            expected_file_count: None,
            expected_total_bytes: None,
            object_dir_mtime_nanos: None,
            object_dir_ctime_nanos: None,
            object_dir_ino: None,
            object_dir_nlink: None,
            package_json_ino: None,
            package_json_mtime_nanos: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_content_expectations(
        mut self,
        tree_content_digest: Option<String>,
        expected_file_count: Option<u64>,
        expected_total_bytes: Option<u64>,
        object_dir_mtime_nanos: Option<i128>,
        object_dir_ctime_nanos: Option<i128>,
        object_dir_ino: Option<u64>,
        object_dir_nlink: Option<u64>,
        package_json_ino: Option<u64>,
        package_json_mtime_nanos: Option<i128>,
    ) -> Self {
        self.tree_content_digest = tree_content_digest;
        self.expected_file_count = expected_file_count;
        self.expected_total_bytes = expected_total_bytes;
        self.object_dir_mtime_nanos = object_dir_mtime_nanos;
        self.object_dir_ctime_nanos = object_dir_ctime_nanos;
        self.object_dir_ino = object_dir_ino;
        self.object_dir_nlink = object_dir_nlink;
        self.package_json_ino = package_json_ino;
        self.package_json_mtime_nanos = package_json_mtime_nanos;
        self
    }

    pub(crate) fn with_materialization_flags(
        mut self,
        readonly_files: bool,
        clean_package_root: bool,
        no_optional_peers: bool,
    ) -> Self {
        self.readonly_files = readonly_files;
        self.clean_package_root = clean_package_root;
        self.no_optional_peers = no_optional_peers;
        self
    }

    pub(crate) fn with_no_in_tree_markers(mut self, no_in_tree_markers: bool) -> Self {
        self.no_in_tree_markers = no_in_tree_markers;
        self
    }

    pub(crate) fn with_optional_peer_names(
        mut self,
        optional_peer_names: Option<Vec<String>>,
    ) -> Self {
        self.optional_peer_names = optional_peer_names.filter(|names| {
            names.len() <= MAX_RECORDED_OPTIONAL_PEER_ENTRIES
                && names.iter().map(String::len).sum::<usize>()
                    <= MAX_RECORDED_OPTIONAL_PEER_TOTAL_BYTES
                && names.iter().all(|name| {
                    !name.is_empty()
                        && name.len() <= MAX_RECORDED_OPTIONAL_PEER_NAME_BYTES
                        && !name.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
                })
        });
        self
    }

    pub(crate) fn with_has_bin(mut self, has_bin: Option<bool>) -> Self {
        self.has_bin = has_bin;
        self
    }

    pub(crate) fn with_no_lifecycle_scripts(mut self, no_lifecycle_scripts: bool) -> Self {
        self.no_lifecycle_scripts = no_lifecycle_scripts;
        self
    }

    pub(crate) fn with_has_bundled_node_modules(
        mut self,
        has_bundled_node_modules: Option<bool>,
    ) -> Self {
        self.has_bundled_node_modules = has_bundled_node_modules;
        self
    }

    pub(crate) fn with_manifest_name(mut self, manifest_name: Option<String>) -> Self {
        self.manifest_name = manifest_name
            .map(clamp_manifest_name)
            .filter(|name| !name.is_empty());
        self
    }

    pub(crate) fn with_manifest_version(mut self, manifest_version: Option<String>) -> Self {
        self.manifest_version = manifest_version
            .map(clamp_manifest_version)
            .filter(|version| !version.is_empty());
        self
    }

    pub(crate) fn matches_requested_identity(&self, name: &str, version: &str) -> bool {
        identity_matches_requested(
            self.manifest_name.as_deref(),
            self.manifest_version.as_deref(),
            &self.verified_for,
            name,
            version,
        )
    }

    pub(crate) fn add_verified_for(&mut self, name: &str, version: &str) -> bool {
        if self.verified_for.len() >= MAX_VERIFIED_FOR_ENTRIES {
            return false;
        }
        let Some(entry) = format_verified_for_entry(name, version) else {
            return false;
        };
        if self.verified_for.iter().any(|existing| existing == &entry) {
            return false;
        }
        self.verified_for.push(entry);
        true
    }

    pub(crate) fn is_valid(&self) -> bool {
        self.schema == OBJECT_RECORD_SCHEMA
            && !self.source_sri.is_empty()
            && self.source_sri.len() <= SOURCE_SRI_MAX_BYTES
            && self.source_sri.trim() == self.source_sri
            && valid_sha256_integrity(&self.object_integrity)
            && self.tree_snapshot.is_valid()
            && self.manifest_name.as_deref().is_none_or(|name| {
                !name.is_empty() && name.len() <= MAX_RECORDED_MANIFEST_NAME_BYTES
            })
            && self.manifest_version.as_deref().is_none_or(|version| {
                !version.is_empty() && version.len() <= MAX_RECORDED_MANIFEST_VERSION_BYTES
            })
            && self.verified_for.len() <= MAX_VERIFIED_FOR_ENTRIES
            && self
                .verified_for
                .iter()
                .all(|entry| valid_verified_for_entry(entry))
            && self
                .adopted_link_pkg_dir
                .as_deref()
                .is_none_or(|rel| parse_adopted_link_relpath(rel).is_some())
            && self
                .adopted_link_graph_key_digest
                .as_deref()
                .is_none_or(|digest| {
                    digest.len() == 64
                        && digest
                            .bytes()
                            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                })
            && self
                .tree_content_digest
                .as_deref()
                .is_none_or(super::tree_hash::valid_blake3_tree_digest)
            && self.optional_peer_names.as_ref().is_none_or(|names| {
                names.len() <= MAX_RECORDED_OPTIONAL_PEER_ENTRIES
                    && names.iter().map(String::len).sum::<usize>()
                        <= MAX_RECORDED_OPTIONAL_PEER_TOTAL_BYTES
                    && names.iter().all(|name| {
                        !name.is_empty()
                            && name.len() <= MAX_RECORDED_OPTIONAL_PEER_NAME_BYTES
                            && !name.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
                    })
            })
    }

    /// Whether both records name the same source, policy identity and tree
    /// content, without claiming stronger immutability/cleanliness hints than
    /// `other`.
    fn describes_same_object(&self, other: &Self) -> bool {
        self.source_sri == other.source_sri
            && self.object_integrity == other.object_integrity
            && self.tree_snapshot.content_integrity == other.tree_snapshot.content_integrity
            && self.readonly_files == other.readonly_files
            && (!self.clean_package_root || other.clean_package_root)
            && (!self.no_in_tree_markers || other.no_in_tree_markers)
            && (!self.no_lifecycle_scripts || other.no_lifecycle_scripts)
            && (!self.no_optional_peers || other.no_optional_peers)
    }

    fn to_bytes(&self) -> Result<Vec<u8>, LpmError> {
        let bytes = serde_json::to_vec(self).map_err(|error| {
            LpmError::Store(format!(
                "failed to serialize virtual-store object record: {error}"
            ))
        })?;
        if (bytes.len() as u64) <= OBJECT_RECORD_MAX_BYTES {
            return Ok(bytes);
        }
        let mut trimmed = self.clone();
        trimmed.optional_peer_names = None;
        trimmed.has_bin = None;
        let trimmed_bytes = serde_json::to_vec(&trimmed).map_err(|error| {
            LpmError::Store(format!(
                "failed to serialize trimmed virtual-store object record: {error}"
            ))
        })?;
        if (trimmed_bytes.len() as u64) > OBJECT_RECORD_MAX_BYTES {
            return Err(LpmError::Store(format!(
                "virtual-store object record exceeds {OBJECT_RECORD_MAX_BYTES}-byte cap even after dropping optional hints ({} bytes)",
                trimmed_bytes.len()
            )));
        }
        Ok(trimmed_bytes)
    }
}

/// `objects/.lpm-object-meta/<name>.json` for the object at `object_dir`.
pub(crate) fn object_record_path(object_dir: &Path) -> Result<PathBuf, LpmError> {
    let (Some(parent), Some(name)) = (object_dir.parent(), object_dir.file_name()) else {
        return Err(LpmError::Store(format!(
            "virtual-store object dir has no parent or name for its record: {}",
            object_dir.display()
        )));
    };
    let mut file_name = OsString::with_capacity(name.len() + OBJECT_RECORD_EXTENSION.len());
    file_name.push(name);
    file_name.push(OBJECT_RECORD_EXTENSION);
    let mut path = PathBuf::with_capacity(
        parent.as_os_str().len() + OBJECT_METADATA_DIR.len() + file_name.len() + 2,
    );
    path.push(parent);
    path.push(OBJECT_METADATA_DIR);
    path.push(file_name);
    Ok(path)
}

/// Whether a record file exists for `object_dir`, without reading it.
pub(crate) fn has_object_record(object_dir: &Path) -> bool {
    object_record_path(object_dir).is_ok_and(|path| {
        parent_is_real_dir(&path)
            && std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_file())
    })
}

/// The record for `object_dir`, or `None` when there is none or it can't be
/// trusted: unreadable, oversized, malformed, from another schema, or
/// holding values no store writer produces.
pub(crate) fn read_object_record(object_dir: &Path) -> Option<ObjectRecord> {
    read_object_record_with_parent_check(object_dir, true)
}

/// Like [`read_object_record`], allowing a validation batch that has already
/// verified `objects/.lpm-object-meta` is a real non-symlink directory to skip
/// repeating that parent `lstat` on every object.
pub(crate) fn read_object_record_with_parent_check(
    object_dir: &Path,
    verify_parent: bool,
) -> Option<ObjectRecord> {
    let path = object_record_path(object_dir).ok()?;
    if verify_parent && !parent_is_real_dir(&path) {
        return None;
    }
    let text = match lpm_common::read_text_file_capped_nofollow(&path, OBJECT_RECORD_MAX_BYTES) {
        Ok(text) => text,
        Err(BoundedReadError::NotFound { .. }) => return None,
        Err(error) => {
            tracing::debug!(
                target = %path.display(),
                "virtual store: ignoring unreadable object record: {error}"
            );
            return None;
        }
    };
    parse_valid_object_record(&text)
}

#[cfg(unix)]
pub(crate) fn open_meta_dir_fd(object_dir: &Path) -> Option<std::os::fd::OwnedFd> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd as _;
    use std::os::unix::ffi::OsStrExt as _;

    let record_path = object_record_path(object_dir).ok()?;
    let meta_dir = record_path.parent()?;
    if !parent_is_real_dir(&record_path) {
        return None;
    }
    let c_path = CString::new(meta_dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: `c_path` is NUL-terminated.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    // SAFETY: `fd` is a freshly opened directory descriptor exclusively owned here.
    (fd >= 0).then(|| unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

#[cfg(unix)]
pub(crate) fn read_object_record_from_meta_dir_fd(
    meta_dir_fd: std::os::fd::RawFd,
    object_dir: &Path,
) -> Option<ObjectRecord> {
    use std::ffi::CString;
    use std::io::Read as _;
    use std::os::fd::FromRawFd as _;
    use std::os::unix::ffi::OsStrExt as _;

    let name = object_dir.file_name()?;
    let mut name_bytes = Vec::with_capacity(name.as_bytes().len() + OBJECT_RECORD_EXTENSION.len());
    name_bytes.extend_from_slice(name.as_bytes());
    name_bytes.extend_from_slice(OBJECT_RECORD_EXTENSION.as_bytes());
    let c_name = CString::new(name_bytes).ok()?;
    // SAFETY: `meta_dir_fd` is a verified directory fd and `c_name` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            meta_dir_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: `fd` is exclusively owned by `file`.
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    let meta = file.metadata().ok()?;
    let expected_len = meta.len();
    if !meta.file_type().is_file() || expected_len == 0 || expected_len > OBJECT_RECORD_MAX_BYTES {
        return None;
    }
    let mut buf = [0u8; OBJECT_RECORD_MAX_BYTES as usize + 1];
    let mut total = 0usize;
    loop {
        let n = match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        total += n;
        if (total as u64) > OBJECT_RECORD_MAX_BYTES {
            return None;
        }
    }
    let text = std::str::from_utf8(&buf[..total]).ok()?;
    parse_valid_object_record(text)
}

fn parse_valid_object_record(text: &str) -> Option<ObjectRecord> {
    match serde_json::from_str::<ObjectRecord>(text) {
        Ok(record) if record.is_valid() => Some(record),
        Ok(_) => {
            tracing::debug!("virtual store: ignoring object record with invalid values");
            None
        }
        Err(error) => {
            tracing::debug!("virtual store: ignoring malformed object record: {error}");
            None
        }
    }
}

/// Captured directory identity for an exclusively owned staging directory
/// (`tmp_dir`), taken before same-parent `rename(tmp_dir, object_dir)` so
/// [`RecordFileIdentity`] can never accidentally bind a concurrent `--force`
/// winner's replacement directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CapturedObjectDirIdentity {
    #[cfg(unix)]
    dev_ino: (u64, u64),
    #[cfg(windows)]
    identity: lpm_common::FileIdentity,
}

impl CapturedObjectDirIdentity {
    pub(crate) fn capture(dir: &Path) -> Option<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let meta = std::fs::symlink_metadata(dir).ok()?;
            if !meta.is_dir() || lpm_common::is_symlink_or_junction(&meta) {
                return None;
            }
            Some(Self {
                dev_ino: (meta.dev(), meta.ino()),
            })
        }
        #[cfg(windows)]
        {
            let stamp = lpm_common::windows_dir_stamp_from_path(dir)?;
            Some(Self {
                identity: stamp.identity,
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = dir;
            None
        }
    }
}

/// On-disk file identity for an object record (and optionally its published
/// object directory), used to verify via `lstat` that an exclusively created or
/// recently replaced record file and its object directory have not been removed
/// or replaced (even across inode reuse on ext4 or concurrent `--force` swaps).
/// Intentionally excludes `ctime` because hard-linking/unlinking updates it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordFileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    size: u64,
    #[cfg(unix)]
    mtime_secs: i64,
    #[cfg(unix)]
    mtime_nanos: i64,
    #[cfg(unix)]
    dir_dev_ino: Option<(u64, u64)>,
    #[cfg(windows)]
    identity: lpm_common::FileIdentity,
    #[cfg(windows)]
    size: u64,
    #[cfg(windows)]
    mtime_ns: u64,
    #[cfg(windows)]
    dir_identity: Option<lpm_common::FileIdentity>,
}

impl RecordFileIdentity {
    #[cfg(unix)]
    fn from_std_metadata(meta: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
            mtime_secs: meta.mtime(),
            mtime_nanos: meta.mtime_nsec(),
            dir_dev_ino: None,
        }
    }

    #[cfg(unix)]
    fn from_cap_metadata(meta: &cap_std::fs::Metadata) -> Self {
        use cap_std::fs::MetadataExt as _;
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
            mtime_secs: meta.mtime(),
            mtime_nanos: meta.mtime_nsec(),
            dir_dev_ino: None,
        }
    }

    #[cfg(windows)]
    fn from_windows_stamp(stamp: lpm_common::WindowsFileStamp) -> Self {
        Self {
            identity: stamp.identity,
            size: stamp.len,
            mtime_ns: stamp.mtime_ns,
            dir_identity: None,
        }
    }

    /// Preserve the directory binding from an earlier identity after an atomic
    /// sidecar replacement (the object directory itself did not move).
    pub(crate) fn preserve_dir_binding_from(&mut self, previous: Self) {
        #[cfg(unix)]
        if self.dir_dev_ino.is_none() {
            self.dir_dev_ino = previous.dir_dev_ino;
        }
        #[cfg(windows)]
        if self.dir_identity.is_none() {
            self.dir_identity = previous.dir_identity;
        }
        #[cfg(not(any(unix, windows)))]
        let _ = previous;
    }

    /// Bind this record identity to the pre-rename directory identity captured
    /// from the exclusively owned staging directory (`tmp_dir`) before
    /// `rename(tmp_dir, object_dir)`.
    pub(crate) fn with_captured_dir(
        mut self,
        captured: Option<CapturedObjectDirIdentity>,
    ) -> Option<Self> {
        let captured = captured?;
        #[cfg(unix)]
        {
            self.dir_dev_ino = Some(captured.dev_ino);
            Some(self)
        }
        #[cfg(windows)]
        {
            self.dir_identity = Some(captured.identity);
            Some(self)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = captured;
            None
        }
    }

    /// Re-inspect `path` after the write handle has closed so Windows NTFS's
    /// `IRP_MJ_CLEANUP` `LastWriteTime` settlement is captured without losing
    /// identity verification against concurrent replacement.
    #[cfg(windows)]
    fn settle_after_close(self, path: &Path) -> Option<Self> {
        if !parent_is_real_dir(path) {
            return None;
        }
        let mut post =
            Self::from_windows_stamp(lpm_common::windows_regular_file_stamp_from_path(path)?);
        post.dir_identity = self.dir_identity;
        (post.identity == self.identity && post.size == self.size && post.mtime_ns >= self.mtime_ns)
            .then_some(post)
    }

    pub fn matches_object_dir(&self, object_dir: &Path) -> bool {
        #[cfg(unix)]
        if let Some((expected_dev, expected_ino)) = self.dir_dev_ino {
            use std::os::unix::fs::MetadataExt as _;
            let dir_ok = std::fs::symlink_metadata(object_dir).is_ok_and(|meta| {
                meta.is_dir()
                    && !lpm_common::is_symlink_or_junction(&meta)
                    && meta.dev() == expected_dev
                    && meta.ino() == expected_ino
            });
            if !dir_ok {
                return false;
            }
        }
        #[cfg(windows)]
        if let Some(expected_dir_id) = self.dir_identity {
            let dir_ok = lpm_common::windows_dir_stamp_from_path(object_dir)
                .is_some_and(|stamp| stamp.identity == expected_dir_id);
            if !dir_ok {
                return false;
            }
        }
        object_record_path(object_dir).is_ok_and(|path| self.matches_path(&path))
    }

    pub(crate) fn matches_path(&self, path: &Path) -> bool {
        #[cfg(unix)]
        {
            parent_is_real_dir(path)
                && std::fs::symlink_metadata(path).is_ok_and(|meta| {
                    if !meta.file_type().is_file() {
                        return false;
                    }
                    let current = Self::from_std_metadata(&meta);
                    current.dev == self.dev
                        && current.ino == self.ino
                        && current.size == self.size
                        && current.mtime_secs == self.mtime_secs
                        && current.mtime_nanos == self.mtime_nanos
                })
        }
        #[cfg(windows)]
        {
            parent_is_real_dir(path)
                && lpm_common::windows_regular_file_stamp_from_path(path).is_some_and(|stamp| {
                    stamp.identity == self.identity
                        && stamp.len == self.size
                        && stamp.mtime_ns == self.mtime_ns
                })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = path;
            false
        }
    }
}

/// Pre-serialized object record created before publish so settlement avoids re-encoding JSON.
pub(crate) struct PreparedObjectRecord {
    path: PathBuf,
    bytes: Vec<u8>,
    created: bool,
    created_identity: Option<RecordFileIdentity>,
}

impl PreparedObjectRecord {
    /// Returns the file identity when this publish exclusively created the
    /// record file before renaming `tmp_dir` into `object_dir`.
    pub(crate) fn created_identity(&self) -> Option<RecordFileIdentity> {
        self.created_identity
    }

    /// Returns `true` when this publish created or replaced the record file on
    /// disk (works on both Unix and Windows, unlike `has_exclusive_identity`).
    pub(crate) fn was_created(&self) -> bool {
        self.created
    }

    /// Returns `true` when this publish exclusively created the record file
    /// before renaming `tmp_dir` into `object_dir`, so settlement can verify
    /// the exact file identity with a single `lstat` instead of holding the
    /// adopt lock and re-reading the JSON payload.
    pub(crate) fn has_exclusive_identity(&self) -> bool {
        self.created_identity.is_some()
    }

    /// Fast `lstat`-only check that our exclusively created record is still
    /// the exact same file at `self.path` inside a real parent directory.
    pub(crate) fn exclusively_created_record_intact(&self) -> bool {
        self.created_identity
            .is_some_and(|identity| identity.matches_path(&self.path))
    }

    /// Cross-platform check that the record we created/replaced is still intact
    /// at `self.path` (uses `lstat` identity on Unix; exact bytes comparison on
    /// non-Unix).
    pub(crate) fn created_record_intact(&self) -> bool {
        if !self.created {
            return false;
        }
        if let Some(identity) = self.created_identity {
            return identity.matches_path(&self.path);
        }
        parent_is_real_dir(&self.path)
            && lpm_common::read_text_file_capped_nofollow(&self.path, OBJECT_RECORD_MAX_BYTES)
                .is_ok_and(|current| current.as_bytes() == self.bytes.as_slice())
    }
}

/// Write the record for an object about to be renamed into `object_dir`,
/// so the object is never visible without one.
///
/// A record already there belongs to another publish, in flight or
/// interrupted, or to another release, and is left alone: only the publish
/// that wins the rename decides which record stays, with
/// [`settle_object_record_after_publish`]. One that is empty or not JSON is
/// what a torn write leaves, and is replaced so the object never appears
/// beside it.
pub(crate) fn write_object_record_before_publish(
    object_dir: &Path,
    record: &ObjectRecord,
) -> Result<PreparedObjectRecord, LpmError> {
    let path = object_record_path(object_dir)?;
    let bytes = record.to_bytes()?;
    ensure_record_dir(&path)?;
    match create_record(&path, &bytes) {
        Ok(created_identity) => Ok(PreparedObjectRecord {
            path,
            bytes,
            created: true,
            created_identity,
        }),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let replaced_torn = record_is_torn(&path);
            if replaced_torn {
                replace_record_bytes(&path, &bytes)?;
            }
            Ok(PreparedObjectRecord {
                path,
                bytes,
                created: replaced_torn,
                created_identity: None,
            })
        }
        Err(error) => Err(LpmError::Store(format!(
            "failed to write virtual-store object record at {}: {error}",
            path.display()
        ))),
    }
}

/// Make `record` the record of the object this process just renamed into
/// `object_dir`. Before the rename another publish may have left its own
/// record there, or a removal may have taken this one.
pub(crate) fn settle_object_record_after_publish(
    object_dir: &Path,
    record: &ObjectRecord,
) -> Result<(), LpmError> {
    let path = object_record_path(object_dir)?;
    let bytes = record.to_bytes()?;
    let prepared = PreparedObjectRecord {
        path,
        bytes,
        created: false,
        created_identity: None,
    };
    settle_object_record_after_publish_prepared(object_dir, record, &prepared)
}

pub(crate) fn settle_object_record_after_publish_prepared(
    object_dir: &Path,
    record: &ObjectRecord,
    prepared: &PreparedObjectRecord,
) -> Result<(), LpmError> {
    let path = &prepared.path;
    let bytes = &prepared.bytes;
    if parent_is_real_dir(path)
        && lpm_common::read_text_file_capped_nofollow(path, OBJECT_RECORD_MAX_BYTES)
            .is_ok_and(|current| current.as_bytes() == bytes.as_slice())
    {
        return Ok(());
    }
    ensure_record_dir(path)?;
    match replace_record_bytes(path, bytes) {
        Ok(()) => Ok(()),
        // The object is already in place. A record that names the same
        // source, identity and tree still describes it, so only a missing or
        // different record fails the publish.
        Err(error)
            if read_object_record(object_dir)
                .is_some_and(|kept| kept.describes_same_object(record)) =>
        {
            tracing::warn!(
                target = %path.display(),
                "virtual store: keeping the object record already there: {error}"
            );
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// Replace the record for `object_dir` atomically.
pub(crate) fn replace_object_record(
    object_dir: &Path,
    record: &ObjectRecord,
) -> Result<(), LpmError> {
    let path = object_record_path(object_dir)?;
    let bytes = record.to_bytes()?;
    ensure_record_dir(&path)?;
    replace_record_bytes(&path, &bytes)
}

#[derive(Debug, Clone)]
pub(crate) struct PendingManifestIdentityBackfill {
    pub(crate) expected_record: ObjectRecord,
    pub(crate) manifest_name: Option<String>,
    pub(crate) manifest_version: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct PendingTimestampRefresh {
    pub(crate) expected_record: ObjectRecord,
    pub(crate) object_dir_mtime_nanos: Option<i128>,
    pub(crate) object_dir_ctime_nanos: Option<i128>,
    pub(crate) object_dir_ino: Option<u64>,
    pub(crate) object_dir_nlink: Option<u64>,
    pub(crate) package_json_ino: Option<u64>,
    pub(crate) package_json_mtime_nanos: Option<i128>,
    pub(crate) clear_readonly_files: bool,
}

/// Caller must hold both `object_move_lock(sri)` exclusively and the
/// cross-process `adopt-<sri>.lock` exclusively. Re-reads the sidecar under
/// those locks, skips read-only record directories without `chmod`ing them,
/// and replaces only when `object_dir` is still a real directory and the
/// on-disk record matches `expected_record` verbatim.
pub(crate) fn refresh_timestamps_if_unchanged(
    object_dir: &Path,
    pending: &PendingTimestampRefresh,
) -> bool {
    if pending.expected_record.adopted_link_pkg_dir.is_some()
        || !super::integrity::is_real_directory(object_dir)
    {
        return false;
    }
    #[cfg(unix)]
    if let Ok(record_path) = object_record_path(object_dir)
        && let Some(meta_dir) = record_path.parent()
        && let Ok(meta) = std::fs::symlink_metadata(meta_dir)
    {
        use std::os::unix::fs::PermissionsExt as _;
        if (meta.permissions().mode() & 0o200) == 0 {
            return false;
        }
    }
    let Some(mut current) = read_object_record(object_dir) else {
        return false;
    };
    if current != pending.expected_record || current.adopted_link_pkg_dir.is_some() {
        return false;
    }
    if let Some(m) = pending.object_dir_mtime_nanos {
        current.object_dir_mtime_nanos = Some(m);
    }
    if let Some(c) = pending.object_dir_ctime_nanos {
        current.object_dir_ctime_nanos = Some(c);
    }
    if let Some(i) = pending.object_dir_ino {
        current.object_dir_ino = Some(i);
    }
    if let Some(n) = pending.object_dir_nlink {
        current.object_dir_nlink = Some(n);
    }
    if let Some(i) = pending.package_json_ino {
        current.package_json_ino = Some(i);
    }
    if let Some(m) = pending.package_json_mtime_nanos {
        current.package_json_mtime_nanos = Some(m);
    }
    if pending.clear_readonly_files {
        current.readonly_files = false;
    }
    if current == pending.expected_record || !current.is_valid() {
        return false;
    }
    replace_object_record(object_dir, &current).is_ok()
}

/// Caller must hold both `object_move_lock(sri)` exclusively and the
/// cross-process `adopt-<sri>.lock` exclusively. Re-reads the sidecar under
/// those locks and writes only when the canonical `object_dir` is still a real
/// directory and the record on disk matches `expected_record` verbatim.
/// Returns `true` iff the updated record was persisted.
pub(crate) fn backfill_manifest_identity_if_unchanged(
    object_dir: &Path,
    expected_record: &ObjectRecord,
    manifest_name: Option<&str>,
    manifest_version: Option<&str>,
) -> bool {
    if expected_record.adopted_link_pkg_dir.is_some()
        || !super::integrity::is_real_directory(object_dir)
    {
        return false;
    }
    let needs_name =
        expected_record.manifest_name.is_none() && manifest_name.is_some_and(|n| !n.is_empty());
    let needs_version = expected_record.manifest_version.is_none()
        && manifest_version.is_some_and(|v| !v.is_empty());
    if !needs_name && !needs_version {
        return false;
    }
    let Some(current) = read_object_record(object_dir) else {
        return false;
    };
    if current != *expected_record || current.adopted_link_pkg_dir.is_some() {
        return false;
    }
    let mut updated = current;
    if updated.manifest_name.is_none()
        && let Some(name) = manifest_name
    {
        updated = updated.with_manifest_name(Some(name.to_string()));
    }
    if updated.manifest_version.is_none()
        && let Some(version) = manifest_version
    {
        updated = updated.with_manifest_version(Some(version.to_string()));
    }
    if updated == *expected_record || !updated.is_valid() {
        return false;
    }
    replace_object_record(object_dir, &updated).is_ok()
}

/// Caller must hold both `object_move_lock(sri)` exclusively and the
/// cross-process `adopt-<sri>.lock` exclusively. Appends `name@version` to
/// `verified_for` when the object record is present and does not yet list
/// `(name, version)` in `verified_for` (staying within the entry and byte caps).
/// Returns `Some(new_identity)` when the coordinate is recorded (with `Some(id)`
/// if the sidecar file was replaced atomically), or `None` if persistence failed.
pub(crate) fn append_verified_for_if_needed(
    object_dir: &Path,
    expected_sri: &str,
    name: &str,
    version: &str,
) -> Option<Option<RecordFileIdentity>> {
    let mut current = read_object_record(object_dir)?;
    if current.source_sri != expected_sri {
        return None;
    }
    let entry = format_verified_for_entry(name, version)?;
    if current
        .verified_for
        .iter()
        .any(|existing| existing == &entry)
    {
        return Some(None);
    }
    if !current.add_verified_for(name, version) || !current.is_valid() {
        return None;
    }
    replace_object_record_with_identity(object_dir, &current).ok()
}

pub(crate) const VERIFIED_FOR_SIDECAR_EXTENSION: &str = ".verified.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VerifiedForSidecar {
    source_sri: String,
    #[serde(default)]
    verified_for: Vec<String>,
}

fn verified_for_sidecar_path(object_dir: &Path) -> Result<PathBuf, LpmError> {
    let (Some(parent), Some(name)) = (object_dir.parent(), object_dir.file_name()) else {
        return Err(LpmError::Store(format!(
            "virtual-store object dir has no parent or name for its verified-for sidecar: {}",
            object_dir.display()
        )));
    };
    let mut file_name = OsString::with_capacity(name.len() + VERIFIED_FOR_SIDECAR_EXTENSION.len());
    file_name.push(name);
    file_name.push(VERIFIED_FOR_SIDECAR_EXTENSION);
    let mut path = PathBuf::with_capacity(
        parent.as_os_str().len() + OBJECT_METADATA_DIR.len() + file_name.len() + 2,
    );
    path.push(parent);
    path.push(OBJECT_METADATA_DIR);
    path.push(file_name);
    Ok(path)
}

/// Read the external `verified_for` sidecar written for v3 file-CAS objects.
pub(crate) fn read_verified_for_sidecar(object_dir: &Path, expected_sri: &str) -> Vec<String> {
    let Ok(path) = verified_for_sidecar_path(object_dir) else {
        return Vec::new();
    };
    if !parent_is_real_dir(&path) {
        return Vec::new();
    }
    let Ok((bytes, _)) = lpm_common::read_file_capped_unlinked(&path, OBJECT_RECORD_MAX_BYTES)
    else {
        return Vec::new();
    };
    let Ok(sidecar) = serde_json::from_slice::<VerifiedForSidecar>(&bytes) else {
        return Vec::new();
    };
    if sidecar.source_sri != expected_sri
        || sidecar.verified_for.len() > MAX_VERIFIED_FOR_ENTRIES
        || !sidecar
            .verified_for
            .iter()
            .all(|entry| valid_verified_for_entry(entry))
    {
        return Vec::new();
    }
    sidecar.verified_for
}

/// Atomically append `name@version` to the external `verified_for` sidecar for
/// a v3 file-CAS object (kept outside `objects/<sri>/` so tree hashes and
/// hardlinks remain untouched).
pub(crate) fn append_verified_for_sidecar_if_needed(
    object_dir: &Path,
    expected_sri: &str,
    name: &str,
    version: &str,
) -> bool {
    let Some(entry) = format_verified_for_entry(name, version) else {
        return false;
    };
    let Ok(path) = verified_for_sidecar_path(object_dir) else {
        return false;
    };
    let mut verified_for = read_verified_for_sidecar(object_dir, expected_sri);
    if verified_for.iter().any(|existing| existing == &entry) {
        return true;
    }
    if verified_for.len() >= MAX_VERIFIED_FOR_ENTRIES {
        return false;
    }
    verified_for.push(entry);
    let sidecar = VerifiedForSidecar {
        source_sri: expected_sri.to_string(),
        verified_for,
    };
    let Ok(bytes) = serde_json::to_vec(&sidecar) else {
        return false;
    };
    if (bytes.len() as u64) > OBJECT_RECORD_MAX_BYTES {
        return false;
    }
    if ensure_record_dir(&path).is_err() {
        return false;
    }
    replace_record_bytes(&path, &bytes).is_ok()
}

/// Return `record`'s manifest identity when complete (or already backed by
/// recorded `verified_for` coordinates), or read `object_dir/package.json`
/// without mutating the sidecar so callers holding read locks can drop them
/// before attempting a lock-coordinated backfill.
pub(crate) fn resolve_store_record_manifest_identity_read_only(
    object_dir: &Path,
    record: ObjectRecord,
) -> (
    WarmManifestIdentity,
    Option<PendingManifestIdentityBackfill>,
) {
    if (record.manifest_name.is_some() && record.manifest_version.is_some())
        || !record.verified_for.is_empty()
    {
        return (
            WarmManifestIdentity {
                manifest_name: record.manifest_name,
                manifest_version: record.manifest_version,
                verified_for: record.verified_for,
            },
            None,
        );
    }
    if record.adopted_link_pkg_dir.is_some() || !super::integrity::is_real_directory(object_dir) {
        return (
            WarmManifestIdentity {
                manifest_name: record.manifest_name,
                manifest_version: record.manifest_version,
                verified_for: record.verified_for,
            },
            None,
        );
    }
    let (disk_name, disk_version) = super::store::read_manifest_identity_from_dir(object_dir);
    let resolved_name = record.manifest_name.clone().or(disk_name.clone());
    let resolved_version = record.manifest_version.clone().or(disk_version.clone());
    let needs_backfill = (record.manifest_name.is_none() && disk_name.is_some())
        || (record.manifest_version.is_none() && disk_version.is_some());
    let pending = needs_backfill.then(|| PendingManifestIdentityBackfill {
        expected_record: record.clone(),
        manifest_name: disk_name,
        manifest_version: disk_version,
    });
    (
        WarmManifestIdentity {
            manifest_name: resolved_name,
            manifest_version: resolved_version,
            verified_for: record.verified_for,
        },
        pending,
    )
}

/// Replace the record for `object_dir` atomically and return its on-disk file
/// identity (on Unix) captured from the temporary file before rename so callers
/// holding the adopt lock can verify post-publish presence via one `lstat`
/// without any post-rename TOCTOU window.
pub(crate) fn replace_object_record_with_identity(
    object_dir: &Path,
    record: &ObjectRecord,
) -> Result<Option<RecordFileIdentity>, LpmError> {
    let path = object_record_path(object_dir)?;
    let bytes = record.to_bytes()?;
    ensure_record_dir(&path)?;
    replace_record_bytes_with_identity(&path, &bytes)
}

/// Replace the record for `object_dir` atomically and return a
/// [`PreparedObjectRecord`] armed for post-publish verification and rollback.
pub(crate) fn replace_object_record_prepared(
    object_dir: &Path,
    record: &ObjectRecord,
) -> Result<PreparedObjectRecord, LpmError> {
    let path = object_record_path(object_dir)?;
    let bytes = record.to_bytes()?;
    ensure_record_dir(&path)?;
    let created_identity = replace_record_bytes_with_identity(&path, &bytes)?;
    Ok(PreparedObjectRecord {
        path,
        bytes,
        created: true,
        created_identity,
    })
}

pub(crate) fn remove_object_record_best_effort(object_dir: &Path) {
    if let Ok(path) = object_record_path(object_dir)
        && parent_is_real_dir(&path)
    {
        let _ = std::fs::remove_file(path);
    }
    if let Ok(path) = verified_for_sidecar_path(object_dir)
        && parent_is_real_dir(&path)
    {
        let _ = std::fs::remove_file(path);
    }
}

/// Remove each entry at the root of a freshly extracted object whose name,
/// compared without case, is one the store uses for object metadata, and
/// forget what extraction recorded beneath it. A package never supplies its
/// own: under a record, an entry named `.lpm-object-integrity` would make
/// the object read as one that keeps its identity in its tree, and a
/// `.lpm-security.json` would stand in for the store's analysis.
pub(crate) fn strip_object_metadata_names(
    tmp_dir: &Path,
    tree: &mut ExtractedTree,
) -> Result<(), LpmError> {
    let mut names: Vec<OsString> = Vec::new();
    let mut may_fold = false;
    for file in &tree.files {
        note_object_metadata_root(&file.relative_path, &mut names, &mut may_fold);
    }
    if let Some(directories) = &tree.directories {
        for directory in directories {
            note_object_metadata_root(&directory.relative_path, &mut names, &mut may_fold);
        }
    } else {
        for directory in &tree.directory_paths {
            note_object_metadata_root(directory, &mut names, &mut may_fold);
        }
    }
    for name in &names {
        remove_root_entry(&tmp_dir.join(name))?;
    }
    // A volume that folds names also resolves a name such as
    // `.lpm-ſecurity.json` (or, on Windows, `.lpm-security.json.`) to a store
    // name, which lowercasing misses, so the filesystem is asked whenever a
    // root name could fold, and the records whose entry that removed are
    // forgotten. Extraction refuses two spellings of one entry, so each
    // removal takes exactly one recorded root.
    if may_fold && remove_entries_resolving_to_store_names(tmp_dir)? {
        let mut roots: Vec<&OsStr> = tree
            .files
            .iter()
            .map(|file| file.relative_path.as_path())
            .chain(
                tree.directories
                    .iter()
                    .flatten()
                    .map(|directory| directory.relative_path.as_path()),
            )
            .chain(tree.directory_paths.iter().map(PathBuf::as_path))
            .filter_map(root_name)
            .collect();
        roots.sort_unstable();
        roots.dedup();
        let gone: Vec<OsString> = roots
            .into_iter()
            .filter(|root| {
                matches!(
                    std::fs::symlink_metadata(tmp_dir.join(root)),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound
                )
            })
            .map(OsStr::to_owned)
            .collect();
        names.extend(gone);
    }
    if names.is_empty() {
        return Ok(());
    }
    tree.files
        .retain(|file| !under_any_root(&file.relative_path, &names));
    if let Some(directories) = &mut tree.directories {
        directories.retain(|directory| !under_any_root(&directory.relative_path, &names));
    }
    tree.directory_paths
        .retain(|directory| !under_any_root(directory, &names));
    Ok(())
}

/// Names the store opens in an object's root.
const STORE_METADATA_FILE_NAMES: [&str; 4] = [
    ".integrity",
    ".lpm-security.json",
    OBJECT_INTEGRITY_FILENAME,
    TREE_SNAPSHOT_FILENAME,
];

/// Remove whatever entry at the root of `tmp_dir` the filesystem resolves
/// a store metadata name to. `true` when it removed one.
fn remove_entries_resolving_to_store_names(tmp_dir: &Path) -> Result<bool, LpmError> {
    let mut removed = false;
    for name in STORE_METADATA_FILE_NAMES {
        let path = tmp_dir.join(name);
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {
                remove_root_entry(&path)?;
                removed = true;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(LpmError::Store(format!(
                    "failed to inspect {} in extracted object: {error}",
                    path.display()
                )));
            }
        }
    }
    Ok(removed)
}

fn remove_root_entry(path: &Path) -> Result<(), LpmError> {
    let removed = match lpm_common::remove_path_entry(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    };
    removed.map_err(|error| {
        LpmError::Store(format!(
            "failed to remove {} from extracted object: {error}",
            path.display()
        ))
    })
}

fn root_name(relative: &Path) -> Option<&OsStr> {
    match relative.components().next() {
        Some(Component::Normal(name)) => Some(name),
        _ => None,
    }
}

fn note_object_metadata_root(relative: &Path, names: &mut Vec<OsString>, may_fold: &mut bool) {
    let Some(name) = root_name(relative) else {
        return;
    };
    if is_object_metadata_name_ignoring_case(name) {
        if !names.iter().any(|noted| noted == name) {
            names.push(name.to_owned());
        }
    } else if !*may_fold {
        *may_fold = name_may_fold_to_another(name);
    }
}

/// Whether a volume could resolve `name` to a different ASCII name: case
/// folding and normalization only reach ASCII from non-ASCII characters, and
/// Windows volumes (also FAT, exFAT and SMB mounts elsewhere) drop a trailing
/// dot or space and read `:` as a stream.
#[inline]
pub(crate) fn name_may_fold_to_another(name: &OsStr) -> bool {
    let bytes = name.as_encoded_bytes();
    !bytes.is_ascii() || bytes.ends_with(b".") || bytes.ends_with(b" ") || bytes.contains(&b':')
}

fn under_any_root(relative: &Path, roots: &[OsString]) -> bool {
    root_name(relative).is_some_and(|name| roots.iter().any(|root| root == name))
}

fn ensure_record_dir(record_path: &Path) -> Result<(), LpmError> {
    let Some(dir) = record_path.parent() else {
        return Ok(());
    };
    if let Some(objects_root) = dir.parent() {
        ensure_store_tier_dir_locked_once(objects_root).map_err(|error| {
            LpmError::Store(format!(
                "failed to create virtual-store objects dir at {}: {error}",
                objects_root.display()
            ))
        })?;
    }
    ensure_store_tier_dir_locked_once(dir).map_err(|error| {
        LpmError::Store(format!(
            "failed to create virtual-store object metadata dir at {}: {error}",
            dir.display()
        ))
    })
}

#[cfg(unix)]
type RecordDirCache =
    std::sync::Mutex<Vec<(PathBuf, (u64, u64), std::sync::Arc<cap_std::fs::Dir>)>>;

#[cfg(unix)]
fn record_dir_cache() -> &'static RecordDirCache {
    use std::sync::{Mutex, OnceLock};
    static DIR_CACHE: OnceLock<RecordDirCache> = OnceLock::new();
    DIR_CACHE.get_or_init(|| Mutex::new(Vec::new()))
}

#[cfg(unix)]
fn unix_dir_dev_ino(dir: &Path) -> std::io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "object record metadata dir is not a real directory: {}",
                dir.display()
            ),
        ));
    }
    Ok((meta.dev(), meta.ino()))
}

#[cfg(unix)]
fn cached_record_dir(
    dir: &Path,
) -> std::io::Result<((u64, u64), std::sync::Arc<cap_std::fs::Dir>)> {
    use std::sync::Arc;
    let current_id = unix_dir_dev_ino(dir)?;
    let cache = record_dir_cache();
    if let Some(hit) = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(cached_path, cached_id, _)| cached_path == dir && *cached_id == current_id)
        .map(|(_, _, handle)| Arc::clone(handle))
    {
        return Ok((current_id, hit));
    }
    open_record_dir_fresh(dir)
}

#[cfg(unix)]
fn open_record_dir_fresh(
    dir: &Path,
) -> std::io::Result<((u64, u64), std::sync::Arc<cap_std::fs::Dir>)> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    use std::sync::Arc;
    // Open with O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC so we never follow a
    // final-component symlink, and derive `(dev, ino)` directly from `fstat`
    // on the opened descriptor so a concurrent rename can never poison the
    // cache by pairing path A's identity with fd B.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)?;
    let meta = file.metadata()?;
    if !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "object record metadata dir is not a real directory: {}",
                dir.display()
            ),
        ));
    }
    let opened_id = (meta.dev(), meta.ino());
    let opened = Arc::new(cap_std::fs::Dir::from_std_file(file));
    let mut guard = record_dir_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, existing_id, existing)) = guard
        .iter_mut()
        .find(|(cached_path, _, _)| cached_path == dir)
    {
        *existing_id = opened_id;
        *existing = Arc::clone(&opened);
    } else {
        if guard.len() >= 8 {
            guard.remove(0);
        }
        guard.push((dir.to_path_buf(), opened_id, Arc::clone(&opened)));
    }
    Ok((opened_id, opened))
}

#[cfg(unix)]
fn evict_cached_record_dir(dir: &Path) {
    record_dir_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retain(|(cached_path, _, _)| cached_path != dir);
}

#[cfg(unix)]
fn is_stale_dirfd_error(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::NotFound || err.raw_os_error() == Some(libc::ESTALE)
}

/// Creates the record at `path` with its full contents, never replacing an
/// entry there (`AlreadyExists`): it appears complete or not at all, so a
/// crash leaves no empty record, and a failed write never removes a record
/// another publisher put in its place.
fn create_record(path: &Path, bytes: &[u8]) -> std::io::Result<Option<RecordFileIdentity>> {
    let (Some(dir_path), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "object record path has no parent or name: {}",
                path.display()
            ),
        ));
    };
    let attempt = |dir: &cap_std::fs::Dir| -> std::io::Result<Option<RecordFileIdentity>> {
        #[cfg(any(unix, windows))]
        let mut created_identity: Option<RecordFileIdentity> = None;
        #[cfg(not(any(unix, windows)))]
        let created_identity: Option<RecordFileIdentity> = None;
        match lpm_common::atomic_write::create_file_atomic_in_dir_with_options_ex(
            dir,
            name,
            lpm_common::atomic_write::AtomicWriteOptions::new(),
            |file| {
                file.write_all(bytes)?;
                #[cfg(unix)]
                if let Ok(meta) = file.metadata() {
                    created_identity = Some(RecordFileIdentity::from_cap_metadata(&meta));
                }
                #[cfg(windows)]
                if let Some(stamp) = lpm_common::windows_regular_file_stamp_from_cap_file(file) {
                    created_identity = Some(RecordFileIdentity::from_windows_stamp(stamp));
                }
                Ok::<(), std::io::Error>(())
            },
        )? {
            Some(((), inode_preserved)) => {
                // On Unix, when `rename_without_replacing` or `hard_link`
                // succeeded, `path` carries the exact temp inode whose
                // `fstat` we just captured — skipping 2 extra `lstat`s. Only
                // the `copy_into_new_file` fallback changes the inode.
                // On Windows NTFS, `IRP_MJ_CLEANUP` can bump `LastWriteTime`
                // when the write handle closes, so settle the post-close stamp
                // when file identity and size still match.
                #[cfg(unix)]
                let created_identity = if inode_preserved {
                    created_identity
                } else {
                    created_identity.filter(|id| id.matches_path(path))
                };
                #[cfg(windows)]
                let created_identity = {
                    let _ = inode_preserved;
                    created_identity.and_then(|id| id.settle_after_close(path))
                };
                #[cfg(not(any(unix, windows)))]
                let _ = inode_preserved;
                Ok(created_identity)
            }
            None => Err(std::io::ErrorKind::AlreadyExists.into()),
        }
    };
    #[cfg(unix)]
    {
        let (dir_id, dir) = cached_record_dir(dir_path)?;
        match attempt(&dir) {
            Ok(id) => {
                // Re-verify `dir_path` still resolves to the exact `(dev, ino)`
                // we wrote into; if `.lpm-object-meta` was replaced mid-call,
                // evict and retry once against the current directory.
                if unix_dir_dev_ino(dir_path).ok() == Some(dir_id) {
                    Ok(id)
                } else {
                    evict_cached_record_dir(dir_path);
                    let (_fresh_id, fresh) = open_record_dir_fresh(dir_path)?;
                    attempt(&fresh)
                }
            }
            Err(err)
                if is_stale_dirfd_error(&err)
                    || (err.kind() == std::io::ErrorKind::AlreadyExists
                        && unix_dir_dev_ino(dir_path).ok() != Some(dir_id)) =>
            {
                // Directory may have been removed or replaced at the same path
                // (e.g. store clean or NFS ESTALE); evict and retry once fresh.
                evict_cached_record_dir(dir_path);
                let (_fresh_id, fresh) = open_record_dir_fresh(dir_path)?;
                attempt(&fresh)
            }
            other => other,
        }
    }
    #[cfg(not(unix))]
    {
        // Never pin open directory HANDLEs in a global static on Windows: an
        // open handle prevents `remove_dir_all` / `TempDir` deletion with
        // `ERROR_DIR_NOT_EMPTY` / `STATUS_DELETE_PENDING`.
        let dir = cap_std::fs::Dir::open_ambient_dir(dir_path, cap_std::ambient_authority())?;
        attempt(&dir)
    }
}

/// Whether the record file at `path` is what a torn write leaves: empty, or
/// not JSON. A well-formed record this release can't use (another schema)
/// is not.
fn record_is_torn(path: &Path) -> bool {
    lpm_common::read_file_capped_unlinked(path, OBJECT_RECORD_MAX_BYTES)
        .is_ok_and(|(bytes, _)| serde_json::from_slice::<serde::de::IgnoredAny>(&bytes).is_err())
}

fn replace_record_bytes(path: &Path, bytes: &[u8]) -> Result<(), LpmError> {
    write_file_atomic(path, bytes).map_err(|error| {
        LpmError::Store(format!(
            "failed to replace virtual-store object record at {}: {error}",
            path.display()
        ))
    })
}

fn replace_record_bytes_with_identity(
    path: &Path,
    bytes: &[u8],
) -> Result<Option<RecordFileIdentity>, LpmError> {
    #[cfg(any(unix, windows))]
    let mut replaced_identity: Option<RecordFileIdentity> = None;
    #[cfg(not(any(unix, windows)))]
    let replaced_identity: Option<RecordFileIdentity> = None;
    lpm_common::atomic_write::write_file_atomic_with(
        path,
        lpm_common::atomic_write::AtomicWriteOptions::new(),
        |file| {
            file.write_all(bytes)?;
            #[cfg(unix)]
            if let Ok(meta) = file.metadata() {
                replaced_identity = Some(RecordFileIdentity::from_std_metadata(&meta));
            }
            #[cfg(windows)]
            if let Some(stamp) = lpm_common::windows_regular_file_stamp_from_open_file(file) {
                replaced_identity = Some(RecordFileIdentity::from_windows_stamp(stamp));
            }
            Ok::<(), std::io::Error>(())
        },
    )
    .map_err(|error| {
        LpmError::Store(format!(
            "failed to replace virtual-store object record at {}: {error}",
            path.display()
        ))
    })?;
    #[cfg(windows)]
    let replaced_identity = replaced_identity.and_then(|id| id.settle_after_close(path));
    Ok(replaced_identity)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot() -> TreeSnapshot {
        TreeSnapshot::for_object_tree(
            super::super::tree_hash::TreeContentSchema::EntryDigestV2,
            &format!("sha256-{}", "a".repeat(64)),
            &format!("sha256-{}", "b".repeat(64)),
            &format!("sha256-{}", "c".repeat(64)),
        )
    }

    fn record(sri: &str) -> ObjectRecord {
        ObjectRecord::new(sri, format!("sha256-{}", "d".repeat(64)), snapshot())
    }

    fn object_dir(root: &Path) -> PathBuf {
        let objects = root.join("objects");
        std::fs::create_dir_all(&objects).unwrap();
        objects.join("sha512-00ff")
    }

    #[test]
    fn a_record_lives_beside_the_object_under_the_metadata_dir() {
        let root = tempfile::tempdir().unwrap();
        let object = object_dir(root.path());

        assert_eq!(
            object_record_path(&object).unwrap(),
            root.path()
                .join("objects")
                .join(".lpm-object-meta")
                .join("sha512-00ff.json")
        );
    }

    #[test]
    fn a_written_record_reads_back_unchanged() {
        let root = tempfile::tempdir().unwrap();
        let object = object_dir(root.path());
        let written = record("sha512-AAAA");

        write_object_record_before_publish(&object, &written).unwrap();

        assert!(has_object_record(&object));
        assert_eq!(read_object_record(&object), Some(written));
    }

    #[test]
    fn a_record_left_without_its_object_is_replaced_once_the_next_publish_wins() {
        let root = tempfile::tempdir().unwrap();
        let object = object_dir(root.path());
        let leftover = record("sha512-OLD");
        write_object_record_before_publish(&object, &leftover).unwrap();

        let fresh = record("sha512-NEW");
        write_object_record_before_publish(&object, &fresh).unwrap();
        assert_eq!(read_object_record(&object), Some(leftover));
        std::fs::create_dir(&object).unwrap();
        settle_object_record_after_publish(&object, &fresh).unwrap();

        assert_eq!(read_object_record(&object), Some(fresh));
    }

    #[test]
    fn settling_a_record_restores_one_another_process_removed() {
        let root = tempfile::tempdir().unwrap();
        let object = object_dir(root.path());
        let published = record("sha512-AAAA");
        write_object_record_before_publish(&object, &published).unwrap();
        std::fs::create_dir(&object).unwrap();
        remove_object_record_best_effort(&object);

        settle_object_record_after_publish(&object, &published).unwrap();

        assert_eq!(read_object_record(&object), Some(published));
    }

    #[test]
    fn a_record_an_interrupted_publish_left_unreadable_is_replaced_before_the_next_publish() {
        let root = tempfile::tempdir().unwrap();
        let object = object_dir(root.path());
        let path = object_record_path(&object).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let fresh = record("sha512-NEW");
        for leftover in [&b""[..], b"{\"schema\":1,\"source_sri\":"] {
            std::fs::write(&path, leftover).unwrap();

            write_object_record_before_publish(&object, &fresh).unwrap();

            assert_eq!(read_object_record(&object), Some(fresh.clone()));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_publish_keeps_a_record_it_cannot_replace_only_when_it_describes_the_same_object() {
        use std::os::unix::ffi::OsStrExt as _;

        let mine = record("sha512-MINE");
        let mut same_object = mine.clone();
        same_object.tree_snapshot.metadata_integrity = format!("sha256-{}", "e".repeat(64));
        let mut other_identity = mine.clone();
        other_identity.object_integrity = format!("sha256-{}", "f".repeat(64));
        for (kept, keeps_publish) in [
            (same_object, true),
            (other_identity, false),
            (record("sha512-OTHER"), false),
        ] {
            let root = tempfile::tempdir().unwrap();
            let object = object_dir(root.path());
            write_object_record_before_publish(&object, &kept).unwrap();
            let path = object_record_path(&object).unwrap();
            let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
            // SAFETY: a NUL-terminated path that outlives both calls.
            assert_eq!(
                unsafe { libc::chflags(c_path.as_ptr(), libc::UF_IMMUTABLE) },
                0
            );

            let settled = settle_object_record_after_publish(&object, &mine);

            // SAFETY: as above.
            assert_eq!(unsafe { libc::chflags(c_path.as_ptr(), 0) }, 0);
            assert_eq!(settled.is_ok(), keeps_publish, "{kept:?}");
            assert_eq!(read_object_record(&object), Some(kept));
        }
    }

    #[test]
    fn a_record_another_release_wrote_is_left_alone_before_the_rename() {
        let root = tempfile::tempdir().unwrap();
        let object = object_dir(root.path());
        let path = object_record_path(&object).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let newer = br#"{"schema":2,"source_sri":"sha512-NEWER"}"#;
        std::fs::write(&path, newer).unwrap();

        write_object_record_before_publish(&object, &record("sha512-MINE")).unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), newer);
    }

    #[test]
    fn a_record_beside_a_published_object_is_left_to_that_object() {
        let root = tempfile::tempdir().unwrap();
        let object = object_dir(root.path());
        let winner = record("sha512-WINNER");
        write_object_record_before_publish(&object, &winner).unwrap();
        std::fs::create_dir(&object).unwrap();

        write_object_record_before_publish(&object, &record("sha512-LOSER")).unwrap();

        assert_eq!(read_object_record(&object), Some(winner));
    }

    #[test]
    fn a_record_with_values_no_writer_produces_is_ignored() {
        let root = tempfile::tempdir().unwrap();
        let object = object_dir(root.path());
        let path = object_record_path(&object).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();

        for text in [
            "not json".to_owned(),
            serde_json::to_string(&ObjectRecord {
                schema: OBJECT_RECORD_SCHEMA + 1,
                ..record("sha512-AAAA")
            })
            .unwrap(),
            serde_json::to_string(&ObjectRecord {
                object_integrity: "sha256-short".into(),
                ..record("sha512-AAAA")
            })
            .unwrap(),
            serde_json::to_string(&record("")).unwrap(),
            serde_json::to_string(&record(" sha512-AAAA")).unwrap(),
        ] {
            std::fs::write(&path, text).unwrap();
            assert_eq!(read_object_record(&object), None);
        }
    }

    #[test]
    fn removing_a_record_leaves_no_file_behind() {
        let root = tempfile::tempdir().unwrap();
        let object = object_dir(root.path());
        write_object_record_before_publish(&object, &record("sha512-AAAA")).unwrap();

        remove_object_record_best_effort(&object);

        assert!(!has_object_record(&object));
        assert_eq!(read_object_record(&object), None);
    }

    #[test]
    fn prepared_settle_replaces_record_overwritten_between_write_and_settle() {
        let root = tempfile::tempdir().unwrap();
        let object = object_dir(root.path());
        let expected = record("sha512-AAAA");
        let other = record("sha512-BBBB");
        let prepared = write_object_record_before_publish(&object, &expected).unwrap();

        let path = object_record_path(&object).unwrap();
        std::fs::write(&path, other.to_bytes().unwrap()).unwrap();
        assert_eq!(read_object_record(&object), Some(other));

        settle_object_record_after_publish_prepared(&object, &expected, &prepared).unwrap();
        assert_eq!(read_object_record(&object), Some(expected));
    }

    #[test]
    fn prepared_settle_recreates_externally_removed_record() {
        let root = tempfile::tempdir().unwrap();
        let object = object_dir(root.path());
        let expected = record("sha512-AAAA");
        let prepared = write_object_record_before_publish(&object, &expected).unwrap();

        remove_object_record_best_effort(&object);
        assert!(!has_object_record(&object));

        settle_object_record_after_publish_prepared(&object, &expected, &prepared).unwrap();
        assert_eq!(read_object_record(&object), Some(expected));
    }

    #[test]
    fn to_bytes_drops_optional_manifest_hints_if_serialized_record_exceeds_max_bytes() {
        let mut oversized = record("sha512-AAAA");
        oversized.optional_peer_names = Some(
            (0..64)
                .map(|i| format!("@scope-{i:02}/{}", "x".repeat(130)))
                .collect(),
        );
        oversized.has_bin = Some(true);

        let bytes = oversized
            .to_bytes()
            .expect("to_bytes must drop optional hints rather than emitting an unreadable record");
        assert!(
            (bytes.len() as u64) <= OBJECT_RECORD_MAX_BYTES,
            "trimmed ObjectRecord must fit within {OBJECT_RECORD_MAX_BYTES} bytes (got {})",
            bytes.len()
        );
        let parsed: ObjectRecord = serde_json::from_slice(&bytes).unwrap();
        assert!(parsed.is_valid());
        assert_eq!(parsed.optional_peer_names, None);
        assert_eq!(parsed.has_bin, None);
        assert_eq!(parsed.source_sri, "sha512-AAAA");
    }
}
